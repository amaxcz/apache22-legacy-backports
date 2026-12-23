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
 * mod_substitute.c: Perform content rewriting on the fly
 */

#include "httpd.h"
#include "http_config.h"
#include "http_core.h"
#include "apr_general.h"
#include "apr_strings.h"
#include "apr_strmatch.h"
#include "apr_lib.h"
#include "util_filter.h"
#include "apr_buckets.h"
#include "http_request.h"
#define APR_WANT_STRFUNC
#include "apr_want.h"

static const char substitute_filter_name[] = "SUBSTITUTE";

module AP_MODULE_DECLARE_DATA substitute_module;

typedef struct subst_pattern_t {
    const apr_strmatch_pattern *pattern;
    const ap_regex_t *regexp;
    const char *replacement;
    apr_size_t replen;
    apr_size_t patlen;
    int flatten;
} subst_pattern_t;

typedef struct {
    apr_array_header_t *patterns;
} subst_dir_conf;

#define AP_SUBST_MAX_LINE_LEN (1024 * 1024)

typedef struct {
    apr_bucket_brigade *linebb;
    apr_bucket_brigade *linesbb;
    apr_bucket_brigade *passbb;
    apr_bucket_brigade *pattbb;
    apr_pool_t *tpool;
    apr_size_t line_len;
} substitute_module_ctx;

static void *create_substitute_dcfg(apr_pool_t *p, char *d)
{
    subst_dir_conf *dcfg =
    (subst_dir_conf *) apr_pcalloc(p, sizeof(subst_dir_conf));

    dcfg->patterns = apr_array_make(p, 10, sizeof(subst_pattern_t));
    return dcfg;
}

static void *merge_substitute_dcfg(apr_pool_t *p, void *basev, void *overv)
{
    subst_dir_conf *a =
    (subst_dir_conf *) apr_pcalloc(p, sizeof(subst_dir_conf));
    subst_dir_conf *base = (subst_dir_conf *) basev;
    subst_dir_conf *over = (subst_dir_conf *) overv;

    a->patterns = apr_array_append(p, over->patterns,
                                                  base->patterns);
    return a;
}

#define AP_MAX_BUCKETS 1000

/* Reuse the scratch buffer and grow geometrically while flattening. */
static void subst_append(apr_pool_t *pool, char **buf, apr_size_t *capacity,
                         apr_size_t *used, const char *src, apr_size_t len)
{
    if (*used + len > *capacity) {
        char *next;
        apr_size_t size = *capacity ? *capacity : 256;

        while (size < *used + len) {
            size *= 2;
        }
        next = apr_palloc(pool, size);
        if (*used) {
            memcpy(next, *buf, *used);
        }
        *buf = next;
        *capacity = size;
    }
    if (len && *buf) {
        memcpy(*buf + *used, src, len);
        *used += len;
    }
}

/* Mirror ap_pregsub's replacement grammar to cap its allocation. */
static int subst_regex_fits(const char *replacement, const ap_regmatch_t *match,
                            apr_size_t available)
{
    while (*replacement) {
        char c = *replacement++;
        apr_size_t len = 1;
        int n = -1;

        if (c == '&') {
            n = 0;
        }
        else if (c == '$' && apr_isdigit(*replacement)) {
            n = *replacement++ - '0';
        }
        else if (c == '\\' && (*replacement == '$' || *replacement == '&')) {
            ++replacement;
        }

        if (n >= 0) {
            len = n < AP_MAX_REG_MATCH && match[n].rm_so >= 0 &&
                  match[n].rm_eo >= match[n].rm_so
                  ? (apr_size_t)(match[n].rm_eo - match[n].rm_so) : 0;
        }
        if (len > available) {
            return 0;
        }
        available -= len;
    }
    return 1;
}

static apr_status_t do_pattmatch(ap_filter_t *f, apr_bucket *inb,
                                 apr_bucket_brigade *mybb,
                                 apr_pool_t *tmp_pool)
{
    int i;
    apr_size_t line_len;
    unsigned int buckets = 1;
    const char *input;
    apr_size_t scratch_size = 0, flat_size = 0;
    char *scratch = NULL, *flat = NULL;
    apr_pool_t *tpool, *replacement_pool;
    apr_status_t rv;
    subst_dir_conf *cfg = ap_get_module_config(f->r->per_dir_config,
                                              &substitute_module);
    subst_pattern_t *script = (subst_pattern_t *)cfg->patterns->elts;

    APR_BRIGADE_INSERT_TAIL(mybb, inb);
    rv = apr_pool_create(&tpool, tmp_pool);
    if (rv != APR_SUCCESS) {
        return rv;
    }

    rv = apr_pool_create(&replacement_pool, tpool);
    if (rv != APR_SUCCESS) {
        goto finished;
    }
    rv = apr_bucket_read(inb, &input, &line_len, APR_BLOCK_READ);
    if (rv != APR_SUCCESS) {
        goto finished;
    }
    if (line_len > AP_SUBST_MAX_LINE_LEN) {
        rv = APR_ENOSPC;
        goto finished;
    }

    for (i = 0; i < cfg->patterns->nelts; ++i, ++script) {
        apr_bucket *b;
        int flatten = script->flatten;

        for (b = APR_BRIGADE_FIRST(mybb); b != APR_BRIGADE_SENTINEL(mybb);
             b = APR_BUCKET_NEXT(b)) {
            const char *data, *cursor;
            apr_size_t bytes, remaining, used = 0, pending = 0;
            int matched = 0;

            if (APR_BUCKET_IS_METADATA(b)) {
                continue;
            }
            rv = apr_bucket_read(b, &data, &bytes, APR_BLOCK_READ);
            if (rv != APR_SUCCESS) {
                goto finished;
            }
            if (bytes > line_len) {
                rv = APR_ENOSPC;
                goto finished;
            }
            cursor = data;
            remaining = bytes;
            if (script->regexp) {
                if (scratch_size < bytes + 1) {
                    scratch_size = scratch_size ? scratch_size : 256;
                    while (scratch_size < bytes + 1) {
                        scratch_size *= 2;
                    }
                    scratch = apr_palloc(tpool, scratch_size);
                }
                memcpy(scratch, data, bytes);
                scratch[bytes] = '\0';
                cursor = scratch;
            }

            for (;;) {
                apr_size_t prefix, match_len, repl_len;
                const char *replacement;

                if (script->pattern) {
                    const char *match = apr_strmatch(script->pattern,
                                                     cursor, remaining);
                    if (!match) {
                        break;
                    }
                    prefix = match - cursor;
                    match_len = script->patlen;
                    replacement = script->replacement;
                    repl_len = script->replen;
                }
                else {
                    ap_regmatch_t regm[AP_MAX_REG_MATCH];

                    int regex_status = ap_regexec(script->regexp, cursor,
                                                  AP_MAX_REG_MATCH, regm,
                                                  cursor == scratch
                                                  ? 0 : AP_REG_NOTBOL);
                    if (regex_status == AP_REG_NOMATCH) {
                        break;
                    }
                    if (regex_status != 0) {
                        rv = APR_EGENERAL;
                        goto finished;
                    }
                    prefix = regm[0].rm_so;
                    match_len = regm[0].rm_eo - regm[0].rm_so;
                    if (prefix > remaining || match_len > remaining - prefix ||
                            match_len > line_len) {
                        rv = APR_EGENERAL;
                        goto finished;
                    }
                    if (!subst_regex_fits(script->replacement, regm,
                                          AP_SUBST_MAX_LINE_LEN -
                                          (line_len - match_len))) {
                        rv = APR_ENOSPC;
                        goto finished;
                    }
                    if (flatten) {
                        apr_pool_clear(replacement_pool);
                    }
                    replacement = ap_pregsub(flatten ? replacement_pool : tmp_pool,
                                             script->replacement,
                                             cursor, AP_MAX_REG_MATCH, regm);
                    if (!replacement) {
                        rv = APR_ENOSPC;
                        goto finished;
                    }
                    repl_len = strlen(replacement);
                }

                if (match_len > line_len ||
                    repl_len > AP_SUBST_MAX_LINE_LEN - (line_len - match_len)) {
                    rv = APR_ENOSPC;
                    goto finished;
                }
                line_len = line_len - match_len + repl_len;
                matched = 1;

                if (flatten) {
                    subst_append(tpool, &flat, &flat_size, &used, cursor, prefix);
                    subst_append(tpool, &flat, &flat_size, &used,
                                 replacement, repl_len);
                }
                else {
                    apr_bucket *replacement_bucket;
                    unsigned int added = repl_len ? 2 : 1;

                    if (added > AP_MAX_BUCKETS - buckets) {
                        rv = APR_ENOSPC;
                        goto finished;
                    }
                    buckets += added;
                    rv = apr_bucket_split(b, pending + prefix);
                    pending = 0;
                    if (rv != APR_SUCCESS) {
                        goto finished;
                    }
                    replacement_bucket = APR_BUCKET_NEXT(b);
                    rv = apr_bucket_split(replacement_bucket, match_len);
                    if (rv != APR_SUCCESS) {
                        goto finished;
                    }
                    b = APR_BUCKET_NEXT(replacement_bucket);
                    apr_bucket_delete(replacement_bucket);
                    if (repl_len) {
                        replacement_bucket = apr_bucket_transient_create(
                            replacement, repl_len, f->c->bucket_alloc);
                        APR_BUCKET_INSERT_BEFORE(b, replacement_bucket);
                    }
                }

                cursor += prefix + match_len;
                remaining -= prefix + match_len;
                if (!match_len) {
                    /* A zero-width match consumes no input. Preserve the byte
                     * at this position but start the next search after it. */
                    if (!remaining || !cursor || !*cursor) {
                        break;
                    }
                    if (flatten) {
                        subst_append(tpool, &flat, &flat_size, &used, cursor, 1);
                    }
                    else {
                        pending = 1;
                    }
                    ++cursor;
                    --remaining;
                }
            }

            if (flatten && matched) {
                apr_bucket *result;
                subst_append(tpool, &flat, &flat_size, &used, cursor, remaining);
                result = apr_bucket_transient_create(
                    used ? apr_pmemdup(tmp_pool, flat, used) : "", used,
                    f->c->bucket_alloc);
                APR_BUCKET_INSERT_BEFORE(b, result);
                apr_bucket_delete(b);
                b = result;
            }
        }
    }

    rv = APR_SUCCESS;
finished:
    apr_pool_destroy(tpool);
    return rv;
}

static void subst_cleanup_on_err(substitute_module_ctx *ctx)
{
    apr_brigade_cleanup(ctx->linebb);
    apr_brigade_cleanup(ctx->pattbb);
    apr_brigade_cleanup(ctx->passbb);
    ctx->line_len = 0;
    apr_pool_clear(ctx->tpool);
}

static apr_status_t substitute_filter(ap_filter_t *f, apr_bucket_brigade *bb)
{
    apr_size_t bytes;
    apr_size_t len;
    apr_size_t fbytes = 0;
    const char *buff;
    const char *nl = NULL;
    char *bflat = NULL;
    apr_bucket *b;
    apr_bucket *tmp_b;
    apr_bucket_brigade *tmp_bb = NULL;
    apr_status_t rv;

    substitute_module_ctx *ctx = f->ctx;
    
    /*
     * First time around? Create the saved bb that we used for each pass
     * through. Note that we can also get here when we explicitly clear ctx,
     * for error handling
     */
    if (!ctx) {
        f->ctx = ctx = apr_pcalloc(f->r->pool, sizeof(*ctx));
        /*
         * Create all the temporary brigades we need and reuse them to avoid
         * creating them over and over again from r->pool which would cost a
         * lot of memory in some cases.
         */
        ctx->linebb = apr_brigade_create(f->r->pool, f->c->bucket_alloc);
        ctx->linesbb = apr_brigade_create(f->r->pool, f->c->bucket_alloc);
        ctx->pattbb = apr_brigade_create(f->r->pool, f->c->bucket_alloc);
        /*
         * Everything to be passed to the next filter goes in
         * here, our pass brigade.
         */
        ctx->passbb = apr_brigade_create(f->r->pool, f->c->bucket_alloc);
        /* Create our temporary pool only once */
        rv = apr_pool_create(&(ctx->tpool), f->r->pool);
        if (rv != APR_SUCCESS) {
            f->ctx = NULL;
            return rv;
        }
        apr_table_unset(f->r->headers_out, "Content-Length");
    }

    /*
     * Shortcircuit processing
     */
    if (APR_BRIGADE_EMPTY(bb))
        return APR_SUCCESS;

    /*
     * Here's the concept:
     *  Read in the data and look for newlines. Once we
     *  find a full "line", add it to our working brigade.
     *  If we've finished reading the brigade and we have
     *  any left over data (not a "full" line), store that
     *  for the next pass.
     *
     * Note: anything stored in ctx->linebb for sure does not have
     * a newline char, so we don't concat that bb with the
     * new bb, since we would spending time searching for the newline
     * in data we know it doesn't exist. So instead, we simply scan
     * our current bb and, if we see a newline, prepend ctx->linebb
     * to the front of it. This makes the code much less straight-
     * forward (otherwise we could APR_BRIGADE_CONCAT(ctx->linebb, bb)
     * and just scan for newlines and not bother with needing to know
     * when ctx->linebb needs to be reset) but also faster. We'll take
     * the speed.
     *
     * Note: apr_brigade_split_line would be nice here, but we
     * really can't use it since we need more control and we want
     * to re-use already read bucket data.
     *
     * See mod_include if still confused :)
     */

    while ((b = APR_BRIGADE_FIRST(bb)) && (b != APR_BRIGADE_SENTINEL(bb))) {
        if (APR_BUCKET_IS_EOS(b)) {
            /*
             * if we see the EOS, then we need to pass along everything we
             * have. But if the ctx->linebb isn't empty, then we need to add
             * that to the end of what we'll be passing.
             */
            if (!APR_BRIGADE_EMPTY(ctx->linebb)) {
                rv = apr_brigade_pflatten(ctx->linebb, &bflat,
                                          &fbytes, ctx->tpool);
                if (rv != APR_SUCCESS) {
                    subst_cleanup_on_err(ctx);
                    return rv;
                }
                tmp_b = apr_bucket_transient_create(bflat, fbytes,
                                                f->r->connection->bucket_alloc);
                rv = do_pattmatch(f, tmp_b, ctx->pattbb, ctx->tpool);
                if (rv != APR_SUCCESS) {
                    subst_cleanup_on_err(ctx);
                    return rv;
                }
                APR_BRIGADE_CONCAT(ctx->passbb, ctx->pattbb);
            }
            apr_brigade_cleanup(ctx->linebb);
            ctx->line_len = 0;
            APR_BUCKET_REMOVE(b);
            APR_BRIGADE_INSERT_TAIL(ctx->passbb, b);
        }
        /*
         * No need to handle FLUSH buckets separately as we call
         * ap_pass_brigade anyway at the end of the loop.
         */
        else if (APR_BUCKET_IS_METADATA(b)) {
            APR_BUCKET_REMOVE(b);
            APR_BRIGADE_INSERT_TAIL(ctx->passbb, b);
        }
        else {
            /*
             * We have actual "data" so read in as much as we can and start
             * scanning and splitting from our read buffer
             */
            rv = apr_bucket_read(b, &buff, &bytes, APR_BLOCK_READ);
            if (rv != APR_SUCCESS) {
                apr_bucket_delete(b);
                subst_cleanup_on_err(ctx);
                return rv;
            }
            if (bytes == 0) {
                apr_bucket_delete(b);
            }
            else {
                int num = 0;
                while (bytes > 0) {
                    nl = memchr(buff, APR_ASCII_LF, bytes);
                    if (nl) {
                        len = (apr_size_t) (nl - buff) + 1;
                        /* split *after* the newline */
                        rv = apr_bucket_split(b, len);
                        if (rv != APR_SUCCESS) {
                            subst_cleanup_on_err(ctx);
                            return rv;
                        }
                        /*
                         * We've likely read more data, so bypass rereading
                         * bucket data and continue scanning through this
                         * buffer
                         */
                        bytes -= len;
                        buff += len;
                        /*
                         * we need b to be updated for future potential
                         * splitting
                         */
                        tmp_b = APR_BUCKET_NEXT(b);
                        APR_BUCKET_REMOVE(b);
                        /*
                         * Hey, we found a newline! Don't forget the old
                         * stuff that needs to be added to the front. So we
                         * add the split bucket to the end, flatten the whole
                         * bb, morph the whole shebang into a bucket which is
                         * then added to the tail of the newline bb.
                         */
                        if (!APR_BRIGADE_EMPTY(ctx->linebb)) {
                            if (len > AP_SUBST_MAX_LINE_LEN - ctx->line_len) {
                                apr_bucket_destroy(b);
                                subst_cleanup_on_err(ctx);
                                return APR_ENOSPC;
                            }
                            APR_BRIGADE_INSERT_TAIL(ctx->linebb, b);
                            rv = apr_brigade_pflatten(ctx->linebb, &bflat,
                                                      &fbytes, ctx->tpool);
                            if (rv != APR_SUCCESS) {
                                subst_cleanup_on_err(ctx);
                                return rv;
                            }
                            b = apr_bucket_transient_create(bflat, fbytes,
                                            f->r->connection->bucket_alloc);
                            apr_brigade_cleanup(ctx->linebb);
                            ctx->line_len = 0;
                        }
                        else if (len > AP_SUBST_MAX_LINE_LEN) {
                            apr_bucket_destroy(b);
                            subst_cleanup_on_err(ctx);
                            return APR_ENOSPC;
                        }
                        rv = do_pattmatch(f, b, ctx->pattbb, ctx->tpool);
                        if (rv != APR_SUCCESS) {
                            subst_cleanup_on_err(ctx);
                            return rv;
                        }
                        /*
                         * Count how many buckets we have in ctx->passbb
                         * so far. Yes, this is correct we count ctx->passbb
                         * and not ctx->pattbb as we do not reset num on every
                         * iteration.
                         */
                        for (b = APR_BRIGADE_FIRST(ctx->pattbb);
                             b != APR_BRIGADE_SENTINEL(ctx->pattbb);
                             b = APR_BUCKET_NEXT(b)) {
                            num++;
                        }
                        APR_BRIGADE_CONCAT(ctx->passbb, ctx->pattbb);
                        /*
                         * If the number of buckets in ctx->passbb reaches an
                         * "insane" level, we consume much memory for all the
                         * buckets as such. So lets flush them down the chain
                         * in this case and thus clear ctx->passbb. This frees
                         * the buckets memory for further processing.
                         * Usually this condition should not become true, but
                         * it is a safety measure for edge cases.
                         */
                        if (num > AP_MAX_BUCKETS) {
                            b = apr_bucket_flush_create(
                                                f->r->connection->bucket_alloc);
                            APR_BRIGADE_INSERT_TAIL(ctx->passbb, b);
                            rv = ap_pass_brigade(f->next, ctx->passbb);
                            apr_brigade_cleanup(ctx->passbb);
                            num = 0;
                            apr_pool_clear(ctx->tpool);
                            if (rv != APR_SUCCESS) {
                                subst_cleanup_on_err(ctx);
                                return rv;
                            }
                        }
                        b = tmp_b;
                    }
                    else {
                        /*
                         * no newline in whatever is left of this buffer so
                         * tuck data away and get next bucket
                         */
                        if (bytes > AP_SUBST_MAX_LINE_LEN - ctx->line_len) {
                            subst_cleanup_on_err(ctx);
                            return APR_ENOSPC;
                        }
                        ctx->line_len += bytes;
                        APR_BUCKET_REMOVE(b);
                        APR_BRIGADE_INSERT_TAIL(ctx->linebb, b);
                        bytes = 0;
                    }
                }
            }
        }
        if (!APR_BRIGADE_EMPTY(ctx->passbb)) {
            rv = ap_pass_brigade(f->next, ctx->passbb);
            apr_brigade_cleanup(ctx->passbb);
            if (rv != APR_SUCCESS) {
                subst_cleanup_on_err(ctx);
                return rv;
            }
        }
        apr_pool_clear(ctx->tpool);
    }

    /* Anything left we want to save/setaside for the next go-around */
    if (!APR_BRIGADE_EMPTY(ctx->linebb)) {
        /*
         * Provide ap_save_brigade with an existing empty brigade
         * (ctx->linesbb) to avoid creating a new one.
         */
        rv = ap_save_brigade(f, &(ctx->linesbb), &(ctx->linebb), f->r->pool);
        if (rv != APR_SUCCESS) {
            subst_cleanup_on_err(ctx);
            return rv;
        }
        tmp_bb = ctx->linebb;
        ctx->linebb = ctx->linesbb;
        ctx->linesbb = tmp_bb;
    }

    return APR_SUCCESS;
}

static const char *set_pattern(cmd_parms *cmd, void *cfg, const char *line)
{
    char *from = NULL;
    char *to = NULL;
    char *flags = NULL;
    char *ourline;
    char delim;
    subst_pattern_t *nscript;
    int is_pattern = 0;
    int ignore_case = 0;
    int flatten = 1;
    ap_regex_t *r = NULL;

    if (apr_tolower(*line) != 's') {
        return "Bad Substitute format, must be an s/// pattern";
    }
    ourline = apr_pstrdup(cmd->pool, line);
    delim = *++ourline;
    if (delim)
        from = ++ourline;
    if (from) {
        if (*ourline != delim) {
            while (*ourline && *ourline != delim) {
                ++ourline;
            }
        }
        if (*ourline) {
            *ourline = '\0';
            to = ++ourline;
        }
    }
    if (to) {
        if (*ourline != delim) {
            while (*ourline && *ourline != delim) {
                ++ourline;
            }
        }
        if (*ourline) {
            *ourline = '\0';
            flags = ++ourline;
        }
    }

    if (!delim || !from || !*from || !to) {
        return "Bad Substitute format, must be a complete s/// pattern";
    }

    if (flags) {
        while (*flags) {
            delim = apr_tolower(*flags);    /* re-use */
            if (delim == 'i')
                ignore_case = 1;
            else if (delim == 'n')
                is_pattern = 1;
            else if (delim == 'f')
                flatten = 1;
            else if (delim == 'q')
                flatten = 0;
            else
                return "Bad Substitute flag, only s///[infq] are supported";
            flags++;
        }
    }

    /* first see if we can compile the regex */
    if (!is_pattern) {
        r = ap_pregcomp(cmd->pool, from, AP_REG_EXTENDED |
                        (ignore_case ? AP_REG_ICASE : 0));
        if (!r)
            return "Substitute could not compile regex";
    }
    nscript = apr_array_push(((subst_dir_conf *) cfg)->patterns);
    /* init the new entries */
    nscript->pattern = NULL;
    nscript->regexp = NULL;
    nscript->replacement = NULL;
    nscript->patlen = 0;

    if (is_pattern) {
        nscript->patlen = strlen(from);
        nscript->pattern = apr_strmatch_precompile(cmd->pool, from, 
                                                   !ignore_case);
    }
    else {
        nscript->regexp = r;
    }

    nscript->replacement = to;
    nscript->replen = strlen(to);
    nscript->flatten = flatten;

    return NULL;
}

#define PROTO_FLAGS AP_FILTER_PROTO_CHANGE|AP_FILTER_PROTO_CHANGE_LENGTH
static void register_hooks(apr_pool_t *pool)
{
    ap_register_output_filter(substitute_filter_name, substitute_filter,
                              NULL, AP_FTYPE_RESOURCE);
}

static const command_rec substitute_cmds[] = {
    AP_INIT_TAKE1("Substitute", set_pattern, NULL, OR_ALL,
                  "Pattern to filter the response content (s/foo/bar/[inf])"),
    {NULL}
};

module AP_MODULE_DECLARE_DATA substitute_module = {
    STANDARD20_MODULE_STUFF,
    create_substitute_dcfg,     /* dir config creater */
    merge_substitute_dcfg,      /* dir merger --- default is to override */
    NULL,                       /* server config */
    NULL,                       /* merge server config */
    substitute_cmds,            /* command table */
    register_hooks              /* register hooks */
};
