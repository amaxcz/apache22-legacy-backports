/* Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * See also support/check_forensic.
 * Relate the forensic log to the transfer log by including
 * %{forensic-id}n in the custom log format, for example:
 * CustomLog logs/custom "%h %l %u %t \"%r\" %>s %b %{forensic-id}n"
 *
 * Credit is due to Tina Bird <tbird precision-guesswork.com>, whose
 * idea this module was.
 *
 *   Ben Laurie 29/12/2003
 */

#include "httpd.h"
#include "http_config.h"
#include "http_log.h"
#include "apr_strings.h"
#include "apr_atomic.h"
#include "apr_global_mutex.h"
#ifdef AP_NEED_SET_MUTEX_PERMS
#include "unixd.h"
#endif
#include "http_protocol.h"
#include "test_char.h"
#if APR_HAVE_UNISTD_H
#include <unistd.h>
#endif

module AP_MODULE_DECLARE_DATA log_forensic_module;

typedef struct fcfg {
    const char *logname;
    apr_file_t *fd;
} fcfg;

static apr_uint32_t next_id;
static apr_global_mutex_t *forensic_mutex;

static void *make_forensic_log_scfg(apr_pool_t *p, server_rec *s)
{
    fcfg *cfg = apr_pcalloc(p, sizeof *cfg);

    cfg->logname = NULL;
    cfg->fd = NULL;

    return cfg;
}

static void *merge_forensic_log_scfg(apr_pool_t *p, void *parent, void *new)
{
    fcfg *cfg = apr_pcalloc(p, sizeof *cfg);
    fcfg *pc = parent;
    fcfg *nc = new;

    cfg->logname = apr_pstrdup(p, nc->logname ? nc->logname : pc->logname);
    cfg->fd = NULL;

    return cfg;
}

static int open_log(server_rec *s, apr_pool_t *p)
{
    fcfg *cfg = ap_get_module_config(s->module_config, &log_forensic_module);

    if (!cfg->logname || cfg->fd)
        return 1;

    if (*cfg->logname == '|') {
        piped_log *pl;
        const char *pname = ap_server_root_relative(p, cfg->logname + 1);

        pl = ap_open_piped_log(p, pname);
        if (pl == NULL) {
            ap_log_error(APLOG_MARK, APLOG_ERR, 0, s,
                         "couldn't spawn forensic log pipe %s", cfg->logname);
            return 0;
        }
        cfg->fd = ap_piped_log_write_fd(pl);
    }
    else {
        const char *fname = ap_server_root_relative(p, cfg->logname);
        apr_status_t rv;

        if ((rv = apr_file_open(&cfg->fd, fname,
                                APR_WRITE | APR_APPEND | APR_CREATE,
                                APR_OS_DEFAULT, p)) != APR_SUCCESS) {
            ap_log_error(APLOG_MARK, APLOG_ERR, rv, s,
                         "could not open forensic log file %s.", fname);
            return 0;
        }
    }

    return 1;
}

static int log_init(apr_pool_t *pc, apr_pool_t *p, apr_pool_t *pt,
                    server_rec *s)
{
    server_rec *server;
    apr_status_t rv;

    apr_pool_userdata_get((void **)&forensic_mutex,
                          "mod_log_forensic_mutex", s->process->pool);

    for (server = s; server; server = server->next) {
        fcfg *cfg = ap_get_module_config(server->module_config,
                                        &log_forensic_module);
        if (!open_log(server, p)) {
            return HTTP_INTERNAL_SERVER_ERROR;
        }
        if (cfg->fd && !forensic_mutex) {
            rv = apr_global_mutex_create(&forensic_mutex, NULL,
                                         APR_LOCK_DEFAULT, s->process->pool);
#ifdef AP_NEED_SET_MUTEX_PERMS
            if (rv == APR_SUCCESS) {
                rv = unixd_set_global_mutex_perms(forensic_mutex);
            }
#endif
            if (rv != APR_SUCCESS) {
                ap_log_error(APLOG_MARK, APLOG_CRIT, rv, s,
                             "could not initialize forensic log mutex");
                return HTTP_INTERNAL_SERVER_ERROR;
            }
            apr_pool_userdata_setn(forensic_mutex, "mod_log_forensic_mutex",
                                   apr_pool_cleanup_null, s->process->pool);
        }
    }

    return OK;
}

static void forensic_child_init(apr_pool_t *p, server_rec *s)
{
    if (forensic_mutex) {
        apr_status_t rv = apr_global_mutex_child_init(&forensic_mutex, NULL, p);
        if (rv != APR_SUCCESS) {
            forensic_mutex = NULL;
            ap_log_error(APLOG_MARK, APLOG_CRIT, rv, s,
                         "could not attach forensic log mutex");
        }
    }
}

static apr_status_t write_forensic_record(apr_file_t *fd, const char *data,
                                          apr_size_t length)
{
    apr_status_t rv, unlock_rv;
    apr_size_t written;

    if (!forensic_mutex) {
        return APR_EGENERAL;
    }
    rv = apr_global_mutex_lock(forensic_mutex);
    if (rv != APR_SUCCESS) {
        return rv;
    }
    rv = apr_file_write_full(fd, data, length, &written);
    if (rv == APR_SUCCESS && written != length) {
        rv = APR_EGENERAL;
    }
    unlock_rv = apr_global_mutex_unlock(forensic_mutex);
    return rv == APR_SUCCESS ? unlock_rv : rv;
}

typedef struct hlog {
    char *log;
    char *pos;
    char *end;
    apr_pool_t *p;
    apr_size_t count;
    apr_status_t status;
} hlog;

static apr_status_t count_string(const char *p, apr_size_t *count)
{
    apr_size_t n = 0;

    if (!p || !count) {
        return APR_EINVAL;
    }

    for ( ; *p ; ++p) {
        apr_size_t add = (test_char_table[*(unsigned char *)p]
                          & T_ESCAPE_FORENSIC) ? 3 : 1;
        if (n > APR_SIZE_MAX - add) {
            return APR_ENOSPC;
        }
        n += add;
    }
    *count = n;
    return APR_SUCCESS;
}

static int add_count(hlog *h, apr_size_t add)
{
    if (h->count > APR_SIZE_MAX - add) {
        h->status = APR_ENOSPC;
        return 0;
    }
    h->count += add;
    return 1;
}

/* e is the first invalid location in q. Returns NULL if the escape would
 * exceed the buffer; otherwise returns the terminating NUL location.
 */
static char *log_escape(char *q, const char *e, const char *p)
{
    static const char hex[] = "0123456789abcdef";

    for ( ; *p ; ++p) {
        unsigned char c = (unsigned char)*p;
        if (test_char_table[c] & T_ESCAPE_FORENSIC) {
            if ((apr_size_t)(e - q) < 4) {
                return NULL;
            }
            *q++ = '%';
            *q++ = hex[c >> 4];
            *q++ = hex[c & 0x0f];
        }
        else {
            if (q >= e - 1) {
                return NULL;
            }
            *q++ = *p;
        }
    }
    if (q >= e) {
        return NULL;
    }
    *q = '\0';
    return q;
}

static int count_headers(void *h_, const char *key, const char *value)
{
    hlog *h = h_;
    apr_size_t key_len, value_len;

    h->status = count_string(key, &key_len);
    if (h->status != APR_SUCCESS) {
        return 0;
    }
    h->status = count_string(value, &value_len);
    if (h->status != APR_SUCCESS || key_len > APR_SIZE_MAX - value_len ||
        key_len + value_len > APR_SIZE_MAX - 2) {
        h->status = APR_ENOSPC;
        return 0;
    }
    return add_count(h, key_len + value_len + 2);

}

static int log_headers(void *h_, const char *key, const char *value)
{
    hlog *h = h_;

    if (!h->pos || h->pos >= h->end - 1) {
        h->pos = NULL;
        return 0;
    }
    *h->pos++ = '|';
    h->pos = log_escape(h->pos, h->end, key);
    if (!h->pos || h->pos >= h->end - 1) {
        h->pos = NULL;
        return 0;
    }
    *h->pos++ = ':';
    h->pos = log_escape(h->pos, h->end, value);
    if (!h->pos) {
        return 0;
    }

    return 1;
}

static int log_before(request_rec *r)
{
    fcfg *cfg = ap_get_module_config(r->server->module_config,
                                     &log_forensic_module);
    const char *id;
    hlog h;
    apr_status_t rv;

    if (!cfg->fd || r->prev) {
        return DECLINED;
    }

    if (!(id = apr_table_get(r->subprocess_env, "UNIQUE_ID"))) {
        /* we make the assumption that we can't go through all the PIDs in
           under 1 second */
        id = apr_psprintf(r->pool, "%" APR_PID_T_FMT ":%lx:%x", getpid(), 
                          time(NULL), apr_atomic_inc32(&next_id));
    }

    h.p = r->pool;
    h.count = 0;
    h.status = APR_SUCCESS;

    apr_table_do(count_headers, &h, r->headers_in, NULL);
    if (h.status != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, h.status, r,
                      "could not size forensic request record");
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    {
        apr_size_t request_len;
        h.status = count_string(r->the_request, &request_len);
        if (h.status != APR_SUCCESS ||
            strlen(id) > APR_SIZE_MAX - request_len ||
            strlen(id) + request_len > APR_SIZE_MAX - 4 ||
            !add_count(&h, strlen(id) + request_len + 4)) {
            ap_log_rerror(APLOG_MARK, APLOG_ERR, APR_ENOSPC, r,
                          "forensic request record is too large");
            return HTTP_INTERNAL_SERVER_ERROR;
        }
    }
    h.log = apr_palloc(r->pool, h.count);
    h.pos = h.log;
    h.end = h.log+h.count;

    *h.pos++ = '+';
    strcpy(h.pos, id);
    h.pos += strlen(h.pos);
    *h.pos++ = '|';
    h.pos = log_escape(h.pos, h.end, r->the_request);
    if (!h.pos || h.pos >= h.end - 1) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "could not format forensic request record");
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    apr_table_do(log_headers, &h, r->headers_in, NULL);

    if (!h.pos || h.pos >= h.end - 1) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, 0, r,
                      "forensic request record exceeded its buffer");
        return HTTP_INTERNAL_SERVER_ERROR;
    }
    *h.pos++ = '\n';

    rv = write_forensic_record(cfg->fd, h.log, h.pos - h.log);
    if (rv != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, rv, r,
                      "could not write forensic request record");
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    ap_set_module_config(r->request_config, &log_forensic_module, (char *)id);
    apr_table_setn(r->notes, "forensic-id", id);

    return OK;
}

static int log_after(request_rec *r)
{
    fcfg *cfg = ap_get_module_config(r->server->module_config,
                                     &log_forensic_module);
    const char *id = ap_get_module_config(r->request_config,
                                          &log_forensic_module);
    char *s;
    apr_status_t rv;

    if (!cfg->fd || id == NULL) {
        return DECLINED;
    }

    s = apr_pstrcat(r->pool, "-", id, "\n", NULL);
    rv = write_forensic_record(cfg->fd, s, strlen(s));
    if (rv != APR_SUCCESS) {
        ap_log_rerror(APLOG_MARK, APLOG_ERR, rv, r,
                      "could not write forensic completion record");
        return DECLINED;
    }

    return OK;
}

static const char *set_forensic_log(cmd_parms *cmd, void *dummy, const char *fn)
{
    fcfg *cfg = ap_get_module_config(cmd->server->module_config,
                                     &log_forensic_module);

    cfg->logname = fn;
    return NULL;
}

static const command_rec forensic_log_cmds[] =
{
    AP_INIT_TAKE1("ForensicLog",  set_forensic_log,  NULL,  RSRC_CONF,
                  "the filename of the forensic log"),
    { NULL }
};

static void register_hooks(apr_pool_t *p)
{
    static const char * const pre[] = { "mod_unique_id.c", NULL };

    ap_hook_open_logs(log_init,NULL,NULL,APR_HOOK_MIDDLE);
    ap_hook_child_init(forensic_child_init,NULL,NULL,APR_HOOK_MIDDLE);
    ap_hook_post_read_request(log_before,pre,NULL,APR_HOOK_REALLY_FIRST);
    ap_hook_log_transaction(log_after,NULL,NULL,APR_HOOK_REALLY_LAST);
}

module AP_MODULE_DECLARE_DATA log_forensic_module =
{
    STANDARD20_MODULE_STUFF,
    NULL,                       /* create per-dir config */
    NULL,                       /* merge per-dir config */
    make_forensic_log_scfg,     /* server config */
    merge_forensic_log_scfg,    /* merge server config */
    forensic_log_cmds,          /* command apr_table_t */
    register_hooks              /* register hooks */
};
