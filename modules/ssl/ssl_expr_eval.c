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

/*                      _             _
 *  _ __ ___   ___   __| |    ___ ___| |  mod_ssl
 * | '_ ` _ \ / _ \ / _` |   / __/ __| |  Apache Interface to OpenSSL
 * | | | | | | (_) | (_| |   \__ \__ \ |
 * |_| |_| |_|\___/ \__,_|___|___/___/_|
 *                      |_____|
 *  ssl_expr_eval.c
 *  Expression Evaluation
 */
                             /* ``Make love,
                                  not software!''
                                        -- Unknown */
#include "ssl_private.h"
#ifdef __linux__
#include "apr_portable.h"
#include <fcntl.h>
#include <unistd.h>
#endif

/*  _________________________________________________________________
**
**  Expression Evaluation
**  _________________________________________________________________
*/

static BOOL  ssl_expr_eval_comp(request_rec *, ssl_expr *, const char **error);
static char *ssl_expr_eval_word(request_rec *, ssl_expr *, const char **error);
static BOOL  ssl_expr_eval_oid(request_rec *r, const char *word, const char *oidstr);
static char *ssl_expr_eval_func_file(request_rec *, char *, const char **error);
static int   ssl_expr_eval_strcmplex(char *, char *);

BOOL ssl_expr_eval(request_rec *r, ssl_expr *node, const char **error)
{
    switch (node->node_op) {
        case op_True: {
            return TRUE;
        }
        case op_False: {
            return FALSE;
        }
        case op_Not: {
            ssl_expr *e = (ssl_expr *)node->node_arg1;
            BOOL result = ssl_expr_eval(r, e, error);
            return !*error && !result;
        }
        case op_Or: {
            ssl_expr *e1 = (ssl_expr *)node->node_arg1;
            ssl_expr *e2 = (ssl_expr *)node->node_arg2;
            BOOL result = ssl_expr_eval(r, e1, error);
            return !*error && (result || ssl_expr_eval(r, e2, error));
        }
        case op_And: {
            ssl_expr *e1 = (ssl_expr *)node->node_arg1;
            ssl_expr *e2 = (ssl_expr *)node->node_arg2;
            BOOL result = ssl_expr_eval(r, e1, error);
            return !*error && result && ssl_expr_eval(r, e2, error);
        }
        case op_Comp: {
            ssl_expr *e = (ssl_expr *)node->node_arg1;
            return ssl_expr_eval_comp(r, e, error);
        }
        default: {
            *error = "Internal evaluation error: Unknown expression node";
            return FALSE;
        }
    }
}

static BOOL ssl_expr_eval_comp(request_rec *r, ssl_expr *node, const char **error)
{
    switch (node->node_op) {
        case op_EQ: {
            ssl_expr *e1 = (ssl_expr *)node->node_arg1;
            ssl_expr *e2 = (ssl_expr *)node->node_arg2;
            const char *w1 = ssl_expr_eval_word(r, e1, error);
            const char *w2 = ssl_expr_eval_word(r, e2, error);
            if (*error || !w1 || !w2) {
                return FALSE;
            }
            return (strcmp(w1, w2) == 0);
        }
        case op_NE: {
            ssl_expr *e1 = (ssl_expr *)node->node_arg1;
            ssl_expr *e2 = (ssl_expr *)node->node_arg2;
            const char *w1 = ssl_expr_eval_word(r, e1, error);
            const char *w2 = ssl_expr_eval_word(r, e2, error);
            if (*error || !w1 || !w2) {
                return FALSE;
            }
            return (strcmp(w1, w2) != 0);
        }
        case op_LT: {
            ssl_expr *e1 = (ssl_expr *)node->node_arg1;
            ssl_expr *e2 = (ssl_expr *)node->node_arg2;
            return (ssl_expr_eval_strcmplex(ssl_expr_eval_word(r, e1, error), ssl_expr_eval_word(r, e2, error)) <  0);
        }
        case op_LE: {
            ssl_expr *e1 = (ssl_expr *)node->node_arg1;
            ssl_expr *e2 = (ssl_expr *)node->node_arg2;
            return (ssl_expr_eval_strcmplex(ssl_expr_eval_word(r, e1, error), ssl_expr_eval_word(r, e2, error)) <= 0);
        }
        case op_GT: {
            ssl_expr *e1 = (ssl_expr *)node->node_arg1;
            ssl_expr *e2 = (ssl_expr *)node->node_arg2;
            return (ssl_expr_eval_strcmplex(ssl_expr_eval_word(r, e1, error), ssl_expr_eval_word(r, e2, error)) >  0);
        }
        case op_GE: {
            ssl_expr *e1 = (ssl_expr *)node->node_arg1;
            ssl_expr *e2 = (ssl_expr *)node->node_arg2;
            return (ssl_expr_eval_strcmplex(ssl_expr_eval_word(r, e1, error), ssl_expr_eval_word(r, e2, error)) >= 0);
        }
        case op_IN: {
            ssl_expr *e1 = (ssl_expr *)node->node_arg1;
            ssl_expr *e2 = (ssl_expr *)node->node_arg2;
            ssl_expr *e3;
            char *w1 = ssl_expr_eval_word(r, e1, error);
            BOOL found = FALSE;
            do {
                ssl_expr_node_op op = e2->node_op;
                e3 = (ssl_expr *)e2->node_arg1;
                e2 = (ssl_expr *)e2->node_arg2;

                if (op == op_OidListElement) {
                    char *w3 = ssl_expr_eval_word(r, e3, error);

                    found = ssl_expr_eval_oid(r, w1, w3);

                    /* There will be no more nodes on the list, so the result is authoritative */
                    break;
                }

                const char *w2 = ssl_expr_eval_word(r, e3, error);
                if (*error || !w1 || !w2) {
                    return FALSE;
                }
                if (strcmp(w1, w2) == 0) {
                    found = TRUE;
                    break;
                }
            } while (e2 != NULL);
            return found;
        }
        case op_REG:
        case op_NRE: {
            ssl_expr *e1 = node->node_arg1;
            ssl_expr *e2 = node->node_arg2;
            const char *word = ssl_expr_eval_word(r, e1, error);
            int rc;

            if (*error) {
                return FALSE;
            }
            rc = ap_regexec(e2->node_arg1, word, 0, NULL, 0);
            if (rc == 0) {
                return node->node_op == op_REG;
            }
            if (rc == AP_REG_NOMATCH) {
                return node->node_op == op_NRE;
            }
            *error = "SSL expression regular expression evaluation failed";
            return FALSE;
        }
        default: {
            *error = "Internal evaluation error: Unknown expression node";
            return FALSE;
        }
    }
}

static char *ssl_expr_eval_word(request_rec *r, ssl_expr *node, const char **error)
{
    switch (node->node_op) {
        case op_Digit: {
            char *string = (char *)node->node_arg1;
            return string;
        }
        case op_String: {
            char *string = (char *)node->node_arg1;
            return string;
        }
        case op_Var: {
            char *var = (char *)node->node_arg1;
            char *val = ssl_var_lookup(r->pool, r->server, r->connection, r, var);
            return (val == NULL ? "" : val);
        }
        case op_Func: {
            char *name = (char *)node->node_arg1;
            ssl_expr *args = (ssl_expr *)node->node_arg2;
            if (strEQ(name, "file"))
                return ssl_expr_eval_func_file(r, (char *)(args->node_arg1), error);
            else {
                *error = "Internal evaluation error: Unknown function name";
                return "";
            }
        }
        default: {
            *error = "Internal evaluation error: Unknown expression node";
            return "";
        }
    }
}

#define NUM_OID_ELTS 8 /* start with 8 oid slots, resize when needed */

apr_array_header_t *ssl_extlist_by_oid(request_rec *r, const char *oidstr)
{
    int count = 0, j;
    X509 *xs = NULL;
    ASN1_OBJECT *oid;
    apr_array_header_t *val_array;
    SSLConnRec *sslconn = myConnConfig(r->connection);

    /* trivia */
    if (oidstr == NULL || sslconn == NULL || sslconn->ssl == NULL)
        return NULL;

    /* Determine the oid we are looking for */
    if ((oid = OBJ_txt2obj(oidstr, 1)) == NULL) {
        ERR_clear_error();
        return NULL;
    }

    /* are there any extensions in the cert? */
    if ((xs = SSL_get_peer_certificate(sslconn->ssl)) == NULL ||
        (count = X509_get_ext_count(xs)) <= 0) {
        X509_free(xs);
        ASN1_OBJECT_free(oid);
        return NULL;
    }

    val_array = apr_array_make(r->pool, NUM_OID_ELTS, sizeof(char *));

    /* Loop over all extensions, extract the desired oids */
    for (j = 0; j < count; j++) {
        X509_EXTENSION *ext = X509_get_ext(xs, j);

        if (OBJ_cmp(X509_EXTENSION_get_object(ext), oid) == 0) {
            BIO *bio = BIO_new(BIO_s_mem());

            if (bio && X509V3_EXT_print(bio, ext, 0, 0) == 1) {
                BUF_MEM *buf;

                if (BIO_get_mem_ptr(bio, &buf) > 0 && buf != NULL &&
                    (buf->data != NULL || buf->length == 0)) {
                    char **new = apr_array_push(val_array);
                    *new = apr_pstrmemdup(r->pool, buf->data, buf->length);
                }
            }

            BIO_vfree(bio);
        }
    }

    X509_free(xs);
    ASN1_OBJECT_free(oid);
    ERR_clear_error();

    if (val_array->nelts == 0)
        return NULL;
    else
        return val_array;
}

static BOOL ssl_expr_eval_oid(request_rec *r, const char *word, const char *oidstr)
{
    int j;
    BOOL result = FALSE;
    apr_array_header_t *oid_array;
    char **oid_value;

    if (NULL == (oid_array = ssl_extlist_by_oid(r, oidstr))) {
        return FALSE;
    }

    oid_value = (char **) oid_array->elts;
    for (j = 0; j < oid_array->nelts; j++) {
        if (strcmp(word, oid_value[j]) == 0) {
            result = TRUE;
            break;
        }
    }
    return result;
}


/* Keep configuration file lookups bounded even when evaluated per request. */
#define SSL_EXPR_MAX_FILE_SIZE (1024 * 1024)

static char *ssl_expr_eval_func_file(request_rec *r, char *filename, const char **error)
{
    apr_file_t *fp;
    char *buf;
    apr_size_t len;
    apr_finfo_t finfo;

#ifdef __linux__
    /* Older APR releases lack APR_FOPEN_NONBLOCK. Open before inspecting
     * type, so replacement of the path with a FIFO cannot block open(). */
    apr_os_file_t fd = open(filename, O_RDONLY | O_NONBLOCK | O_CLOEXEC);

    if (fd < 0) {
        *error = "Cannot open file";
        return "";
    }
    if (apr_os_file_put(&fp, &fd, APR_READ | APR_BINARY, r->pool) != APR_SUCCESS) {
        close(fd);
        *error = "Cannot wrap expression file descriptor";
        return "";
    }
#else
    if (apr_stat(&finfo, filename, APR_FINFO_TYPE, r->pool) != APR_SUCCESS ||
        finfo.filetype != APR_REG) {
        *error = "Expression file is not a regular file";
        return "";
    }
    if (apr_file_open(&fp, filename, APR_READ | APR_BINARY,
                      APR_OS_DEFAULT, r->pool) != APR_SUCCESS) {
        *error = "Cannot open file";
        return "";
    }
#endif
    if (apr_file_info_get(&finfo, APR_FINFO_SIZE|APR_FINFO_TYPE, fp)
            != APR_SUCCESS || finfo.filetype != APR_REG || finfo.size < 0 ||
            finfo.size > SSL_EXPR_MAX_FILE_SIZE) {
        *error = "Cannot read expression file type or size";
        apr_file_close(fp);
        return "";
    }

    len = (apr_size_t)finfo.size;
    buf = apr_palloc(r->pool, len + 1);
    if (!buf || (len && apr_file_read_full(fp, buf, len, NULL) != APR_SUCCESS)) {
        *error = "Cannot read from file";
        apr_file_close(fp);
        return "";
    }

    buf[len] = NUL;
    apr_file_close(fp);
    return buf;
}

/* a variant of strcmp(3) which works correctly also for number strings */
static int ssl_expr_eval_strcmplex(char *cpNum1, char *cpNum2)
{
    int i, n1, n2;

    if (cpNum1 == NULL)
        return -1;
    if (cpNum2 == NULL)
        return +1;
    n1 = strlen(cpNum1);
    n2 = strlen(cpNum2);
    if (n1 > n2)
        return 1;
    if (n1 < n2)
        return -1;
    for (i = 0; i < n1; i++) {
        if (cpNum1[i] > cpNum2[i])
            return 1;
        if (cpNum1[i] < cpNum2[i])
            return -1;
    }
    return 0;
}
