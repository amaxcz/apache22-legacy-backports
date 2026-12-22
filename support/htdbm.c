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
 * htdbm.c: simple program for manipulating DBM
 * password databases for the Apache HTTP server
 *
 * Contributed by Mladen Turk <mturk mappingsoft.com>
 * 12 Oct 2001
 */

#include "apr.h"
#include "apr_lib.h"
#include "apr_strings.h"
#include "apr_file_io.h"
#include "apr_file_info.h"
#include "apr_pools.h"
#include "apr_signal.h"
#include "apr_md5.h"
#include "apr_sha1.h"
#include "apr_dbm.h"

#if APR_HAVE_STDLIB_H
#include <stdlib.h>
#endif
#if APR_HAVE_STRING_H
#include <string.h>
#endif
#if APR_HAVE_STRINGS_H
#include <strings.h>
#endif
#include <time.h>
#include <signal.h>

#if APR_CHARSET_EBCDIC
#include "apr_xlate.h"
#endif /*APR_CHARSET_EBCDIC*/

#if APR_HAVE_UNISTD_H
#include <unistd.h>
#endif
#if APR_HAVE_CRYPT_H
#include <crypt.h>
#endif


#if !APR_CHARSET_EBCDIC
#define LF 10
#define CR 13
#else /*APR_CHARSET_EBCDIC*/
#define LF '\n'
#define CR '\r'
#endif /*APR_CHARSET_EBCDIC*/

#define MAX_STRING_LEN 256
#define ALG_PLAIN 0
#define ALG_APMD5 1
#define ALG_APSHA 2

#if (!(defined(WIN32) || defined(TPF) || defined(NETWARE)))
#define ALG_CRYPT 3
#endif


#define ERR_FILEPERM    1
#define ERR_SYNTAX      2
#define ERR_PWMISMATCH  3
#define ERR_INTERRUPTED 4
#define ERR_OVERFLOW    5
#define ERR_BADUSER     6
#define ERR_EMPTY       7


typedef struct htdbm_t htdbm_t;

struct htdbm_t {
    apr_dbm_t               *dbm;
    apr_pool_t              *pool;
#if APR_CHARSET_EBCDIC
    apr_xlate_t             *to_ascii;
#endif
    char                    *filename;
    char                    *username;
    char                    *userpass;
    char                    *comment;
    char                    *type;
    int                     create;
    int                     rdonly;
    int                     alg;
};


#define HTDBM_MAKE   0
#define HTDBM_DELETE 1
#define HTDBM_VERIFY 2
#define HTDBM_LIST   3
#define HTDBM_NOFILE 4
#define HTDBM_STDIN  5

static htdbm_t *h;
static void secure_zero(void *p, size_t len);

static void terminate(void)
{
    if (h && h->userpass) {
        secure_zero(h->userpass, strlen(h->userpass));
    }
    apr_terminate();
#ifdef NETWARE
    pressanykey();
#endif
}

static void htdbm_terminate(htdbm_t *htdbm)
{
    if (htdbm->dbm)
        apr_dbm_close(htdbm->dbm);
    htdbm->dbm = NULL;
}

static volatile sig_atomic_t interrupted;

static void htdbm_interrupted(int sig)
{
    (void)sig;
    interrupted = 1;
}

static apr_status_t htdbm_init(apr_pool_t **pool, htdbm_t **hdbm)
{

#if APR_CHARSET_EBCDIC
    apr_status_t rv;
#endif

    apr_pool_create( pool, NULL);
    apr_signal(SIGINT, htdbm_interrupted);

    (*hdbm) = (htdbm_t *)apr_pcalloc(*pool, sizeof(htdbm_t));
    (*hdbm)->pool = *pool;

#if APR_CHARSET_EBCDIC
    rv = apr_xlate_open(&((*hdbm)->to_ascii), "ISO-8859-1", APR_DEFAULT_CHARSET, (*hdbm)->pool);
    if (rv) {
        fprintf(stderr, "apr_xlate_open(to ASCII)->%d\n", rv);
        return APR_EGENERAL;
    }
    rv = apr_SHA1InitEBCDIC((*hdbm)->to_ascii);
    if (rv) {
        fprintf(stderr, "apr_SHA1InitEBCDIC()->%d\n", rv);
        return APR_EGENERAL;
    }
    rv = apr_MD5InitEBCDIC((*hdbm)->to_ascii);
    if (rv) {
        fprintf(stderr, "apr_MD5InitEBCDIC()->%d\n", rv);
        return APR_EGENERAL;
    }
#endif /*APR_CHARSET_EBCDIC*/

    /* Set MD5 as default */
    (*hdbm)->alg = ALG_APMD5;
    (*hdbm)->type = "default";
    return APR_SUCCESS;
}

static apr_status_t htdbm_open(htdbm_t *htdbm)
{
    if (htdbm->create)
        return apr_dbm_open_ex(&htdbm->dbm, htdbm->type, htdbm->filename, APR_DBM_RWCREATE,
                            APR_OS_DEFAULT, htdbm->pool);
    else
        return apr_dbm_open_ex(&htdbm->dbm, htdbm->type, htdbm->filename,
                            htdbm->rdonly ? APR_DBM_READONLY : APR_DBM_READWRITE,
                            APR_OS_DEFAULT, htdbm->pool);
}

static apr_status_t htdbm_save(htdbm_t *htdbm, int *changed)
{
    apr_datum_t key, val;

    if (!htdbm->username)
        return APR_SUCCESS;

    key.dptr = htdbm->username;
    key.dsize = strlen(htdbm->username);
    if (apr_dbm_exists(htdbm->dbm, key))
        *changed = 1;

    val.dsize = strlen(htdbm->userpass);
    if (!htdbm->comment)
        val.dptr  = htdbm->userpass;
    else {
        val.dptr = apr_pstrcat(htdbm->pool, htdbm->userpass, ":",
                               htdbm->comment, NULL);
        val.dsize += (strlen(htdbm->comment) + 1);
    }
    return apr_dbm_store(htdbm->dbm, key, val);
}

static apr_status_t htdbm_del(htdbm_t *htdbm)
{
    apr_datum_t key;

    key.dptr = htdbm->username;
    key.dsize = strlen(htdbm->username);
    if (!apr_dbm_exists(htdbm->dbm, key))
        return APR_ENOENT;

    return apr_dbm_delete(htdbm->dbm, key);
}

static apr_status_t htdbm_verify(htdbm_t *htdbm)
{
    apr_datum_t key, val;
    char *rec, *cmnt;
    apr_size_t rec_len;
    apr_status_t rv = APR_ENOENT;

    key.dptr = htdbm->username;
    key.dsize = strlen(htdbm->username);
    if (!apr_dbm_exists(htdbm->dbm, key))
        goto cleanup;
    if (apr_dbm_fetch(htdbm->dbm, key, &val) != APR_SUCCESS || !val.dptr)
        goto cleanup;
    rec = apr_pstrndup(htdbm->pool, val.dptr, val.dsize);
    apr_dbm_freedatum(htdbm->dbm, val);
    rec_len = strlen(rec);
    cmnt = strchr(rec, ':');
    if (cmnt) {
        *cmnt = '\0';
    }
    rv = apr_password_validate(htdbm->userpass, rec);
    secure_zero(rec, rec_len);

cleanup:
    if (htdbm->userpass) {
        secure_zero(htdbm->userpass, strlen(htdbm->userpass));
        htdbm->userpass = NULL;
    }
    return rv;
}

static apr_status_t htdbm_list(htdbm_t *htdbm)
{
    apr_status_t rv;
    apr_datum_t key, val;
    char *cmnt;
    int i = 0;

    rv = apr_dbm_firstkey(htdbm->dbm, &key);
    if (rv != APR_SUCCESS) {
        fprintf(stderr, "Empty database -- %s\n", htdbm->filename);
        return APR_ENOENT;
    }
    fprintf(stderr, "Dumping records from database -- %s\n", htdbm->filename);
    fprintf(stderr, "    %-32s Comment\n", "Username");
    while (key.dptr != NULL) {
        apr_datum_t prevkey;

        val.dptr = NULL;
        rv = apr_dbm_fetch(htdbm->dbm, key, &val);
        if (rv != APR_SUCCESS) {
            if (val.dptr != NULL)
                apr_dbm_freedatum(htdbm->dbm, val);
            apr_dbm_freedatum(htdbm->dbm, key);
            fprintf(stderr, "Failed getting data from %s\n", htdbm->filename);
            return APR_EGENERAL;
        }
        /* Note: we don't store \0-terminators on our dbm data */
        if (!val.dptr) {
            apr_dbm_freedatum(htdbm->dbm, key);
            fprintf(stderr, "Missing data for a DBM key in %s\n",
                    htdbm->filename);
            return APR_EGENERAL;
        }
        fprintf(stderr, "    %-32.*s", (int)key.dsize, key.dptr);
        cmnt = memchr(val.dptr, ':', val.dsize);
        if (cmnt)
            fprintf(stderr, " %.*s", (int)(val.dptr+val.dsize - (cmnt+1)), cmnt + 1);
        fprintf(stderr, "\n");
        apr_dbm_freedatum(htdbm->dbm, val);
        prevkey = key;
        key.dptr = NULL;
        key.dsize = 0;
        rv = apr_dbm_nextkey(htdbm->dbm, &key);
        apr_dbm_freedatum(htdbm->dbm, prevkey);
        if (rv != APR_SUCCESS) {
            if (key.dptr)
                apr_dbm_freedatum(htdbm->dbm, key);
            fprintf(stderr, "Failed getting NextKey\n");
            return APR_EGENERAL;
        }
        ++i;
    }

    fprintf(stderr, "Total #records : %d\n", i);
    return APR_SUCCESS;
}

static void secure_zero(void *p, size_t len)
{
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (len--) {
        *vp++ = 0;
    }
}

static apr_status_t generate_salt(char *s, size_t size)
{
    static const unsigned char tbl[] =
        "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    unsigned char rnd[32];
    size_t i;
    apr_status_t rv;

    if (size > sizeof(rnd)) {
        return APR_EINVAL;
    }
    rv = apr_generate_random_bytes(rnd, size);
    if (rv != APR_SUCCESS) {
        return rv;
    }
    for (i = 0; i < size; ++i) {
        s[i] = tbl[rnd[i] & 63];
    }
    secure_zero(rnd, sizeof(rnd));
    return APR_SUCCESS;
}

static apr_status_t htdbm_make(htdbm_t *htdbm)
{
    char cpw[MAX_STRING_LEN];
    char salt[9];
    apr_status_t rv;

    if (htdbm == NULL || htdbm->userpass == NULL) {
        return APR_EINVAL;
    }

    memset(cpw, '\0', sizeof(cpw));
    switch (htdbm->alg) {
        case ALG_APSHA:
            /* XXX cpw >= 28 + strlen(sha1) chars - fixed len SHA */
            apr_sha1_base64(htdbm->userpass,strlen(htdbm->userpass),cpw);
        break;

        case ALG_APMD5:
            if (generate_salt(&salt[0], 8) != APR_SUCCESS) {
                fprintf(stderr, "Unable to generate random salt\n");
                goto error;
            }
            salt[8] = '\0';
            rv = apr_md5_encode(htdbm->userpass, salt, cpw, sizeof(cpw));
            if (rv != APR_SUCCESS) {
                goto error;
            }
        break;
        case ALG_PLAIN:
            /* XXX this len limitation is not in sync with any HTTPd len. */
            apr_cpystrn(cpw,htdbm->userpass,sizeof(cpw));
#if (!(defined(WIN32) || defined(TPF) || defined(NETWARE)))
            fprintf(stderr, "Warning: Plain text passwords aren't supported by the "
                    "server on this platform!\n");
#endif
        break;
#if (!(defined(WIN32) || defined(TPF) || defined(NETWARE)))
        case ALG_CRYPT: {
            const char *crypted;
            if (generate_salt(&salt[0], 8) != APR_SUCCESS) {
                fprintf(stderr, "Unable to generate random salt\n");
                goto error;
            }
            salt[8] = '\0';
            crypted = crypt(htdbm->userpass, salt);
            if (!crypted) {
                fprintf(stderr, "crypt() failed\n");
                goto error;
            }
            apr_cpystrn(cpw, crypted, sizeof(cpw));
            fprintf(stderr, "CRYPT is now deprecated, use MD5 instead!\n");
            break;
        }
#endif
        default:
        break;
    }
    secure_zero(htdbm->userpass, strlen(htdbm->userpass));
    htdbm->userpass = apr_pstrdup(htdbm->pool, cpw);
    secure_zero(cpw, sizeof(cpw));
    return APR_SUCCESS;

error:
    secure_zero(htdbm->userpass, strlen(htdbm->userpass));
    secure_zero(cpw, sizeof(cpw));
    return APR_EGENERAL;
}

static apr_status_t htdbm_valid_username(htdbm_t *htdbm)
{
    if (!htdbm->username || (strlen(htdbm->username) > 64) || (strlen(htdbm->username) < 1)) {
        fprintf(stderr, "Invalid username length\n");
        return APR_EINVAL;
    }
    if (strchr(htdbm->username, ':')) {
        fprintf(stderr, "Username contains invalid characters\n");
        return APR_EINVAL;
    }
    return APR_SUCCESS;
}

static void htdbm_usage(void)
{

#if (!(defined(WIN32) || defined(TPF) || defined(NETWARE)))
#define CRYPT_OPTION "d"
#else
#define CRYPT_OPTION ""
#endif
    fprintf(stderr, "htdbm -- program for manipulating DBM password databases.\n\n");
    fprintf(stderr, "Usage: htdbm    [-cm"CRYPT_OPTION"pstvx] [-TDBTYPE] database username\n");
    fprintf(stderr, "                -b[cm"CRYPT_OPTION"ptsv] [-TDBTYPE] database username password\n");
    fprintf(stderr, "                -n[m"CRYPT_OPTION"pst]   username\n");
    fprintf(stderr, "                -nb[m"CRYPT_OPTION"pst]  username password\n");
    fprintf(stderr, "                -v[m"CRYPT_OPTION"ps]    [-TDBTYPE] database username\n");
    fprintf(stderr, "                -vb[m"CRYPT_OPTION"ps]   [-TDBTYPE] database username password\n");
    fprintf(stderr, "                -x[m"CRYPT_OPTION"ps]    [-TDBTYPE] database username\n");
    fprintf(stderr, "                -l                       [-TDBTYPE] database\n");
    fprintf(stderr, "Options:\n");
    fprintf(stderr, "   -b   Use the password from the command line rather "
                    "than prompting for it.\n");
    fprintf(stderr, "   -c   Create a new database.\n");
    fprintf(stderr, "   -n   Don't update database; display results on stdout.\n");
    fprintf(stderr, "   -m   Force MD5 encryption of the password (default).\n");
#if (!(defined(WIN32) || defined(TPF) || defined(NETWARE)))
    fprintf(stderr, "   -d   Force CRYPT encryption of the password (now deprecated).\n");
#endif
    fprintf(stderr, "   -p   Do not encrypt the password (plaintext).\n");
    fprintf(stderr, "   -s   Force SHA encryption of the password.\n");
    fprintf(stderr, "   -T   DBM Type (SDBM|GDBM|DB|default).\n");
    fprintf(stderr, "   -l   Display usernames from database on stdout.\n");
    fprintf(stderr, "   -t   The last param is username comment.\n");
    fprintf(stderr, "   -v   Verify the username/password.\n");
    fprintf(stderr, "   -x   Remove the username record from database.\n");
    exit(ERR_SYNTAX);

}


int main(int argc, const char * const argv[])
{
    apr_pool_t *pool;
    apr_status_t rv;
    apr_size_t l;
    char pwi[MAX_STRING_LEN];
    char pwc[MAX_STRING_LEN];
    char errbuf[MAX_STRING_LEN];
    const char *arg;
    int  need_file = 1;
    int  need_user = 1;
    int  need_pwd  = 1;
    int  need_cmnt = 0;
    int  pwd_supplied = 0;
    int  changed = 0;
    int  cmd = HTDBM_MAKE;
    int  mode_set = 0;
    int  i;
    int args_left = 2;

    apr_app_initialize(&argc, &argv, NULL);
    atexit(terminate);

    if ((rv = htdbm_init(&pool, &h)) != APR_SUCCESS) {
        fprintf(stderr, "Unable to initialize htdbm terminating!\n");
        apr_strerror(rv, errbuf, sizeof(errbuf));
        exit(1);
    }
    /*
     * Preliminary check to make sure they provided at least
     * three arguments, we'll do better argument checking as
     * we parse the command line.
     */
    if (argc < 3)
       htdbm_usage();
    /*
     * Go through the argument list and pick out any options.  They
     * have to precede any other arguments.
     */
    for (i = 1; i < argc; i++) {
        arg = argv[i];
        if (*arg != '-')
            break;

        while (*++arg != '\0') {
            switch (*arg) {
            case 'b':
                if (pwd_supplied)
                    htdbm_usage();
                pwd_supplied = 1;
                need_pwd = 0;
                args_left++;
                break;
            case 'c':
                if (h->create)
                    htdbm_usage();
                h->create = 1;
                break;
            case 'n':
                if (mode_set)
                    htdbm_usage();
                mode_set = 1;
                need_file = 0;
                cmd = HTDBM_NOFILE;
                args_left--;
                break;
            case 'l':
                if (mode_set)
                    htdbm_usage();
                mode_set = 1;
                need_pwd = 0;
                need_user = 0;
                cmd = HTDBM_LIST;
                h->rdonly = 1;
                args_left--;
                break;
            case 't':
                if (need_cmnt)
                    htdbm_usage();
                need_cmnt = 1;
                args_left++;
                break;
            case 'T':
                h->type = apr_pstrdup(h->pool, ++arg);
                while (*arg != '\0')
                    ++arg;
                --arg; /* so incrementing this in the loop with find a null */
                break;
            case 'v':
                if (mode_set)
                    htdbm_usage();
                mode_set = 1;
                h->rdonly = 1;
                cmd = HTDBM_VERIFY;
                break;
            case 'x':
                if (mode_set)
                    htdbm_usage();
                mode_set = 1;
                need_pwd = 0;
                cmd = HTDBM_DELETE;
                break;
            case 'm':
                h->alg = ALG_APMD5;
                break;
            case 'p':
                h->alg = ALG_PLAIN;
                break;
            case 's':
                h->alg = ALG_APSHA;
                break;
#if (!(defined(WIN32) || defined(TPF) || defined(NETWARE)))
            case 'd':
                h->alg = ALG_CRYPT;
                break;
#endif
            default:
                htdbm_usage();
                break;
            }
        }
    }
    /* These modes do not consume a password or comment argument. Rejecting
     * incompatible switches here keeps the positional count and the later
     * argv[] accesses governed by the same mode.
     */
    if ((cmd == HTDBM_LIST || cmd == HTDBM_DELETE) &&
        (pwd_supplied || need_cmnt || h->create))
        htdbm_usage();
    if (cmd == HTDBM_VERIFY && (need_cmnt || h->create))
        htdbm_usage();
    if (cmd == HTDBM_NOFILE && h->create)
        htdbm_usage();

    /*
     * Make sure we still have exactly the right number of arguments left
     * (the filename, the username, and possibly the password if -b was
     * specified).
     */
    if ((argc - i) != args_left)
        htdbm_usage();

    if (!need_file)
        i--;
    else {
        h->filename = apr_pstrdup(h->pool, argv[i]);
    }
    if (need_user) {
        h->username = apr_pstrdup(pool, argv[i+1]);
        if (htdbm_valid_username(h) != APR_SUCCESS)
            exit(ERR_BADUSER);
    }
    if (pwd_supplied) {
        if (strlen(argv[i+2]) > MAX_STRING_LEN - 1) {
            fprintf(stderr, "Password too long\n");
            return ERR_OVERFLOW;
        }
        h->userpass = apr_pstrdup(pool, argv[i+2]);
    }

    if (cmd == HTDBM_NOFILE && (!h->username || (!h->userpass && !need_pwd)))
        htdbm_usage();

    if (need_pwd) {
        l = sizeof(pwi);
        if (apr_password_get("Enter password        : ", pwi, &l) != APR_SUCCESS) {
            secure_zero(pwi, sizeof(pwi));
            fprintf(stderr, "Password too long\n");
            exit(ERR_OVERFLOW);
        }
        l = sizeof(pwc);
        if (apr_password_get("Re-type password      : ", pwc, &l) != APR_SUCCESS) {
            secure_zero(pwi, sizeof(pwi));
            secure_zero(pwc, sizeof(pwc));
            fprintf(stderr, "Password too long\n");
            exit(ERR_OVERFLOW);
        }
        rv = strcmp(pwi, pwc) == 0 ? APR_SUCCESS : APR_EGENERAL;
        secure_zero(pwc, sizeof(pwc));
        if (rv != APR_SUCCESS) {
            secure_zero(pwi, sizeof(pwi));
            fprintf(stderr, "Password verification error\n");
            exit(ERR_PWMISMATCH);
        }

        h->userpass = apr_pstrdup(pool,  pwi);
        secure_zero(pwi, sizeof(pwi));
    }
    if (need_cmnt && pwd_supplied)
        h->comment = apr_pstrdup(pool, argv[i+3]);
    else if (need_cmnt)
        h->comment = apr_pstrdup(pool, argv[i+2]);

    if (cmd == HTDBM_MAKE || cmd == HTDBM_NOFILE) {
        rv = htdbm_make(h);
        if (rv != APR_SUCCESS) {
            fprintf(stderr, "Unable to hash password: %s\n",
                    apr_strerror(rv, errbuf, sizeof(errbuf)));
            htdbm_terminate(h);
            return ERR_FILEPERM;
        }
    }
    if (need_file && (rv = htdbm_open(h)) != APR_SUCCESS) {
        fprintf(stderr, "Error opening database %s: %s\n", h->filename,
                apr_strerror(rv, errbuf, sizeof(errbuf)));
        htdbm_terminate(h);
        return ERR_FILEPERM;
    }

    switch (cmd) {
        case HTDBM_VERIFY:
            if ((rv = htdbm_verify(h)) != APR_SUCCESS) {
                if(rv == APR_ENOENT) {
                    fprintf(stderr, "The user '%s' could not be found in database\n", h->username);
                    exit(ERR_BADUSER);
                }
                else {
                    fprintf(stderr, "Password mismatch for user '%s'\n", h->username);
                    exit(ERR_PWMISMATCH);
                }
            }
            else
                fprintf(stderr, "Password validated for user '%s'\n", h->username);
            break;
        case HTDBM_DELETE:
            if (htdbm_del(h) != APR_SUCCESS) {
                fprintf(stderr, "Cannot find user '%s' in database\n", h->username);
                exit(ERR_BADUSER);
            }
            h->username = NULL;
            changed = 1;
            break;
        case HTDBM_LIST:
            if ((rv = htdbm_list(h)) != APR_SUCCESS) {
                fprintf(stderr, "Error listing database %s: %s\n", h->filename,
                        apr_strerror(rv, errbuf, sizeof(errbuf)));
                htdbm_terminate(h);
                return ERR_FILEPERM;
            }
            break;
        default:
            break;

    }
    if (need_file && !h->rdonly) {
        if ((rv = htdbm_save(h, &changed)) != APR_SUCCESS) {
            apr_strerror(rv, errbuf, sizeof(errbuf));
            fprintf(stderr, "%s: %s\n", h->filename, errbuf);
            htdbm_terminate(h);
            exit(ERR_FILEPERM);
        }
        fprintf(stdout, "Database %s %s.\n", h->filename,
                h->create ? "created" : (changed ? "modified" : "updated"));
    }
    if (cmd == HTDBM_NOFILE) {
        if (!need_cmnt) {
            fprintf(stderr, "%s:%s\n", h->username, h->userpass);
        }
        else {
            fprintf(stderr, "%s:%s:%s\n", h->username, h->userpass,
                    h->comment);
        }
    }
    htdbm_terminate(h);
    if (interrupted) {
        fprintf(stderr, "htdbm Interrupted !\n");
        return ERR_INTERRUPTED;
    }

    return 0; /* Suppress compiler warning. */
}
