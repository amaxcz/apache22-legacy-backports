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

/******************************************************************************
 ******************************************************************************
 * NOTE! This program is not safe as a setuid executable!  Do not make it
 * setuid!
 ******************************************************************************
 *****************************************************************************/
/*
 * htpasswd.c: simple program for manipulating password file for
 * the Apache HTTP server
 *
 * Originally by Rob McCool
 *
 * Exit values:
 *  0: Success
 *  1: Failure; file access/permission problem
 *  2: Failure; command line syntax problem (usage message issued)
 *  3: Failure; password verification failure
 *  4: Failure; operation interrupted (such as with CTRL/C)
 *  5: Failure; buffer would overflow (username, filename, or computed
 *     record too long)
 *  6: Failure; username contains illegal or reserved characters
 *  7: Failure; file is not a valid htpasswd file
 */

#include "apr.h"
#include "apr_lib.h"
#include "apr_strings.h"
#include "apr_errno.h"
#include "apr_file_io.h"
#include "apr_general.h"
#include "apr_signal.h"
#include "apr_portable.h"
#include <signal.h>
#ifdef __linux__
#include <unistd.h>
#include <sys/stat.h>
#include <errno.h>

static mode_t apr_perms_to_mode(apr_fileperms_t perms)
{
    mode_t mode = 0;

    if (perms & APR_FPROT_UREAD)  mode |= S_IRUSR;
    if (perms & APR_FPROT_UWRITE) mode |= S_IWUSR;
    if (perms & APR_FPROT_UEXECUTE) mode |= S_IXUSR;
    if (perms & APR_FPROT_GREAD)  mode |= S_IRGRP;
    if (perms & APR_FPROT_GWRITE) mode |= S_IWGRP;
    if (perms & APR_FPROT_GEXECUTE) mode |= S_IXGRP;
    if (perms & APR_FPROT_WREAD)  mode |= S_IROTH;
    if (perms & APR_FPROT_WWRITE) mode |= S_IWOTH;
    if (perms & APR_FPROT_WEXECUTE) mode |= S_IXOTH;
    if (perms & APR_FPROT_USETID) mode |= S_ISUID;
    if (perms & APR_FPROT_GSETID) mode |= S_ISGID;
    if (perms & APR_FPROT_WSTICKY) mode |= S_ISVTX;
    return mode;
}
#endif

#if APR_HAVE_STDIO_H
#include <stdio.h>
#endif

#include "apr_md5.h"
#include "apr_sha1.h"
#include <time.h>

#if APR_HAVE_CRYPT_H
#include <crypt.h>
#endif
#if APR_HAVE_STDLIB_H
#include <stdlib.h>
#endif
#if APR_HAVE_STRING_H
#include <string.h>
#endif
#if APR_HAVE_UNISTD_H
#include <unistd.h>
#endif

#ifdef WIN32
#include <conio.h>
#define unlink _unlink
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
#define ALG_CRYPT 1
#define ALG_APMD5 2
#define ALG_APSHA 3

#define ERR_FILEPERM 1
#define ERR_SYNTAX 2
#define ERR_PWMISMATCH 3
#define ERR_INTERRUPTED 4
#define ERR_OVERFLOW 5
#define ERR_BADUSER 6
#define ERR_INVALID 7

#define APHTP_NEWFILE        1
#define APHTP_NOFILE         2
#define APHTP_NONINTERACTIVE 4
#define APHTP_DELUSER        8

apr_file_t *errfile;
apr_file_t *ftemp = NULL;

#define NL APR_EOL_STR

static void secure_zero(void *p, size_t len)
{
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (len--) {
        *vp++ = 0;
    }
}

static volatile sig_atomic_t interrupted;

static void interrupt_handler(int sig)
{
    (void)sig;
    interrupted = 1;
}

static apr_status_t clear_password(void *data)
{
    char *password = data;
    secure_zero(password, strlen(password));
    return APR_SUCCESS;
}

typedef struct {
    apr_pool_t *pool;
    const char *path;
} temp_password_file;

static apr_status_t remove_temp_file(void *data)
{
    temp_password_file *temp = data;
    return apr_file_remove(temp->path, temp->pool);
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

static apr_status_t putline(apr_file_t *f, const char *l)
{
    apr_status_t rc;
    rc = apr_file_puts(l, f);
    if (rc != APR_SUCCESS) {
        char errstr[MAX_STRING_LEN];
        apr_strerror(rc, errstr, MAX_STRING_LEN);
        apr_file_printf(errfile, "Error writing temp file: %s" NL, errstr);
    }
    return rc;
}

static char *sensitive_buffers[3];

static void clear_sensitive_buffers(void)
{
    int i;
    for (i = 0; i < sizeof(sensitive_buffers) / sizeof(sensitive_buffers[0]); ++i) {
        if (sensitive_buffers[i] != NULL) {
            secure_zero(sensitive_buffers[i], i == 0 ? MAX_STRING_LEN :
                        (2 * MAX_STRING_LEN));
        }
    }
}

/*
 * Make a password record from the given information.  A zero return
 * indicates success; failure means that the output buffer contains an
 * error message instead.
 */
static int mkrecord(char *user, char *record, apr_size_t rlen, char *passwd,
                    int alg)
{
    char *pw;
    char cpw[120];
    char pwin[MAX_STRING_LEN];
    char pwv[MAX_STRING_LEN];
    char salt[9];
    apr_size_t bufsize;

    if (rlen < 2) {
        return ERR_OVERFLOW;
    }
    if (passwd != NULL) {
        pw = passwd;
    }
    else {
        bufsize = sizeof(pwin);
        if (apr_password_get("New password: ", pwin, &bufsize) != 0) {
            secure_zero(pwin, sizeof(pwin));
            apr_snprintf(record, (rlen - 1), "password too long (>%"
                         APR_SIZE_T_FMT ")", sizeof(pwin) - 1);
            return ERR_OVERFLOW;
        }
        bufsize = sizeof(pwv);
        if (apr_password_get("Re-type new password: ", pwv, &bufsize) != APR_SUCCESS ||
            strcmp(pwin, pwv) != 0) {
            secure_zero(pwin, sizeof(pwin));
            secure_zero(pwv, sizeof(pwv));
            apr_cpystrn(record, "password verification error", (rlen - 1));
            return ERR_PWMISMATCH;
        }
        pw = pwin;
        secure_zero(pwv, sizeof(pwv));
    }
    memset(cpw, '\0', sizeof(cpw));
    switch (alg) {

    case ALG_APSHA:
        /* XXX cpw >= 28 + strlen(sha1) chars - fixed len SHA */
        apr_sha1_base64(pw,strlen(pw),cpw);
        break;

    case ALG_APMD5:
        if (generate_salt(&salt[0], 8) != APR_SUCCESS) {
            secure_zero(pw, strlen(pw));
            apr_cpystrn(record, "unable to generate random salt", (rlen - 1));
            return ERR_INVALID;
        }
        salt[8] = '\0';

        if (apr_md5_encode((const char *)pw, (const char *)salt,
                           cpw, sizeof(cpw)) != APR_SUCCESS) {
            secure_zero(pw, strlen(pw));
            apr_cpystrn(record, "password encoding failed", (rlen - 1));
            return ERR_INVALID;
        }
        break;

    case ALG_PLAIN:
        /* XXX this len limitation is not in sync with any HTTPd len. */
        apr_cpystrn(cpw,pw,sizeof(cpw));
        break;

#if (!(defined(WIN32) || defined(NETWARE)))
    case ALG_CRYPT:
    default: {
        const char *crypted;
        if (generate_salt(&salt[0], 8) != APR_SUCCESS) {
            secure_zero(pw, strlen(pw));
            apr_cpystrn(record, "unable to generate random salt", (rlen - 1));
            return ERR_INVALID;
        }
        salt[8] = '\0';

        crypted = crypt(pw, salt);
        if (!crypted) {
            secure_zero(pw, strlen(pw));
            apr_cpystrn(record, "crypt() failed", (rlen - 1));
            return ERR_INVALID;
        }
        apr_cpystrn(cpw, crypted, sizeof(cpw));
        if (strlen(pw) > 8) {
            char *truncpw = strdup(pw);
            apr_size_t truncpw_len;
            if (!truncpw) {
                secure_zero(pw, strlen(pw));
                apr_cpystrn(record, "out of memory", (rlen - 1));
                return ERR_OVERFLOW;
            }
            truncpw_len = strlen(truncpw);
            truncpw[8] = '\0';
            crypted = crypt(truncpw, salt);
            if (crypted && !strcmp(cpw, crypted)) {
                apr_file_printf(errfile, "Warning: Password truncated to 8 characters "
                                "by CRYPT algorithm." NL);
            }
            secure_zero(truncpw, truncpw_len);
            free(truncpw);
        }
        break;
    }
#endif
    }
    secure_zero(pw, strlen(pw));

    /*
     * Check to see if the buffer is large enough to hold the username,
     * hash, and delimiters ("user:cpw\n\0" = strlen(user) + strlen(cpw) + 3).
     */
    if (rlen < 3 || (strlen(user) + strlen(cpw) + 3) > rlen) {
        secure_zero(cpw, sizeof(cpw));
        apr_cpystrn(record, "resultant record too long", (rlen - 1));
        return ERR_OVERFLOW;
    }
    apr_snprintf(record, rlen, "%s:%s\n", user, cpw);
    secure_zero(cpw, sizeof(cpw));
    return 0;
}

static void usage(void)
{
    apr_file_printf(errfile, "Usage:" NL);
    apr_file_printf(errfile, "\thtpasswd [-cmdpsD] passwordfile username" NL);
    apr_file_printf(errfile, "\thtpasswd -b[cmdpsD] passwordfile username "
                    "password" NL NL);
    apr_file_printf(errfile, "\thtpasswd -n[mdps] username" NL);
    apr_file_printf(errfile, "\thtpasswd -nb[mdps] username password" NL);
    apr_file_printf(errfile, " -c  Create a new file." NL);
    apr_file_printf(errfile, " -n  Don't update file; display results on "
                    "stdout." NL);
    apr_file_printf(errfile, " -m  Force MD5 encryption of the password"
        " (default)"
        "." NL);
    apr_file_printf(errfile, " -d  Force CRYPT encryption of the password"
            "." NL);
    apr_file_printf(errfile, " -p  Do not encrypt the password (plaintext)." NL);
    apr_file_printf(errfile, " -s  Force SHA encryption of the password." NL);
    apr_file_printf(errfile, " -b  Use the password from the command line "
            "rather than prompting for it." NL);
    apr_file_printf(errfile, " -D  Delete the specified user." NL);
    apr_file_printf(errfile,
            "On other systems than Windows, NetWare and TPF the '-p' flag will "
            "probably not work." NL);
    apr_file_printf(errfile,
            "The SHA algorithm does not use a salt and is less secure than "
            "the MD5 algorithm." NL);
    exit(ERR_SYNTAX);
}

/*
 * Check to see if the specified file can be opened for the given
 * access.
 */
static int accessible(apr_pool_t *pool, char *fname, int mode)
{
    apr_file_t *f = NULL;

    if (apr_file_open(&f, fname, mode, APR_OS_DEFAULT, pool) != APR_SUCCESS) {
        return 0;
    }
    apr_file_close(f);
    return 1;
}

static void terminate(void)
{
    apr_terminate();
#ifdef NETWARE
    pressanykey();
#endif
}

static void check_args(apr_pool_t *pool, int argc, const char *const argv[],
                       int *alg, int *mask, char **user, char **pwfilename,
                       char **password)
{
    const char *arg;
    int args_left = 2;
    int i;

    /*
     * Preliminary check to make sure they provided at least
     * three arguments, we'll do better argument checking as
     * we parse the command line.
     */
    if (argc < 3) {
        usage();
    }

    /*
     * Go through the argument list and pick out any options.  They
     * have to precede any other arguments.
     */
    for (i = 1; i < argc; i++) {
        arg = argv[i];
        if (*arg != '-') {
            break;
        }
        while (*++arg != '\0') {
            if (*arg == 'c') {
                *mask |= APHTP_NEWFILE;
            }
            else if (*arg == 'n') {
                if (*mask & APHTP_NOFILE) {
                    usage();
                }
                *mask |= APHTP_NOFILE;
                args_left--;
            }
            else if (*arg == 'm') {
                *alg = ALG_APMD5;
            }
            else if (*arg == 's') {
                *alg = ALG_APSHA;
            }
            else if (*arg == 'p') {
                *alg = ALG_PLAIN;
            }
            else if (*arg == 'd') {
                *alg = ALG_CRYPT;
            }
            else if (*arg == 'b') {
                if (*mask & APHTP_NONINTERACTIVE) {
                    usage();
                }
                *mask |= APHTP_NONINTERACTIVE;
                args_left++;
            }
            else if (*arg == 'D') {
                *mask |= APHTP_DELUSER;
            }
            else {
                usage();
            }
        }
    }

    if ((*mask & APHTP_NEWFILE) && (*mask & APHTP_NOFILE)) {
        apr_file_printf(errfile, "%s: -c and -n options conflict" NL, argv[0]);
        exit(ERR_SYNTAX);
    }
    if ((*mask & APHTP_NEWFILE) && (*mask & APHTP_DELUSER)) {
        apr_file_printf(errfile, "%s: -c and -D options conflict" NL, argv[0]);
        exit(ERR_SYNTAX);
    }
    if ((*mask & APHTP_NOFILE) && (*mask & APHTP_DELUSER)) {
        apr_file_printf(errfile, "%s: -n and -D options conflict" NL, argv[0]);
        exit(ERR_SYNTAX);
    }
    /*
     * Make sure we still have exactly the right number of arguments left
     * (the filename, the username, and possibly the password if -b was
     * specified).
     */
    if ((argc - i) != args_left) {
        usage();
    }

    if (*mask & APHTP_NOFILE) {
        i--;
    }
    else {
        if (strlen(argv[i]) > (APR_PATH_MAX - 1)) {
            apr_file_printf(errfile, "%s: filename too long" NL, argv[0]);
            exit(ERR_OVERFLOW);
        }
        *pwfilename = apr_pstrdup(pool, argv[i]);
    }
    if (strlen(argv[i + 1]) > MAX_STRING_LEN - 1) {
        apr_file_printf(errfile, "%s: username too long (> %d)" NL,
                        argv[0], MAX_STRING_LEN - 1);
        exit(ERR_OVERFLOW);
    }
    *user = apr_pstrdup(pool, argv[i + 1]);
    if (!**user) {
        apr_file_printf(errfile, "%s: empty username" NL, argv[0]);
        exit(ERR_BADUSER);
    }
    if ((arg = strpbrk(*user, ":\r\n")) != NULL) {
        apr_file_printf(errfile, "%s: username contains illegal "
                        "character '%c'" NL, argv[0], *arg);
        exit(ERR_BADUSER);
    }
    if (*mask & APHTP_NONINTERACTIVE) {
        if (strlen(argv[i + 2]) > (MAX_STRING_LEN - 1)) {
            apr_file_printf(errfile, "%s: password too long (> %d)" NL,
                argv[0], MAX_STRING_LEN);
            exit(ERR_OVERFLOW);
        }
        *password = apr_pstrdup(pool, argv[i + 2]);
        apr_pool_cleanup_register(pool, *password, clear_password,
                                  apr_pool_cleanup_null);
    }
}

/*
 * Let's do it.  We end up doing a lot of file opening and closing,
 * but what do we care?  This application isn't run constantly.
 */
int main(int argc, const char * const argv[])
{
    apr_file_t *fpw = NULL;
    char record[MAX_STRING_LEN];
    char line[2 * MAX_STRING_LEN];
    char *password = NULL;
    char *pwfilename = NULL;
    char *user = NULL;
    char *temp_path;
    char *scratch, cp[sizeof(line)];
    temp_password_file *temp_cleanup = NULL;
    apr_finfo_t original;
    apr_status_t rv;
    int ends_with_newline = 1;
    int found = 0;
    int i;
    int alg = ALG_APMD5;
    int mask = 0;
    apr_pool_t *pool;
    int existing_file = 0;
    int result = 0;
#if APR_CHARSET_EBCDIC
    apr_xlate_t *to_ascii;
#endif

    apr_app_initialize(&argc, &argv, NULL);
    atexit(terminate);
    sensitive_buffers[0] = record;
    sensitive_buffers[1] = line;
    sensitive_buffers[2] = cp;
    atexit(clear_sensitive_buffers);
    apr_pool_create(&pool, NULL);
    apr_file_open_stderr(&errfile, pool);

#if APR_CHARSET_EBCDIC
    rv = apr_xlate_open(&to_ascii, "ISO-8859-1", APR_DEFAULT_CHARSET, pool);
    if (rv) {
        apr_file_printf(errfile, "apr_xlate_open(to ASCII)->%d" NL, rv);
        result = 1;
        goto cleanup;
    }
    rv = apr_SHA1InitEBCDIC(to_ascii);
    if (rv) {
        apr_file_printf(errfile, "apr_SHA1InitEBCDIC()->%d" NL, rv);
        result = 1;
        goto cleanup;
    }
    rv = apr_MD5InitEBCDIC(to_ascii);
    if (rv) {
        apr_file_printf(errfile, "apr_MD5InitEBCDIC()->%d" NL, rv);
        result = 1;
        goto cleanup;
    }
#endif /*APR_CHARSET_EBCDIC*/

    check_args(pool, argc, argv, &alg, &mask, &user, &pwfilename, &password);


#if defined(WIN32) || defined(NETWARE)
    if (alg == ALG_CRYPT) {
        alg = ALG_APMD5;
        apr_file_printf(errfile, "Automatically using MD5 format." NL);
    }
#endif

#if (!(defined(WIN32) || defined(TPF) || defined(NETWARE)))
    if (alg == ALG_PLAIN) {
        apr_file_printf(errfile,"Warning: storing passwords as plain text "
                        "might just not work on this platform." NL);
    }
#endif

    /*
     * This administrative tool assumes a trusted parent directory and
     * serialized updates. The temporary-file replacement avoids publishing
     * partially written contents, but does not lock concurrent writers.
     */
    if (!(mask & APHTP_NOFILE)) {
        apr_signal(SIGINT, interrupt_handler);
        rv = apr_stat(&original, pwfilename, APR_FINFO_TYPE | APR_FINFO_OWNER |
                      APR_FINFO_PROT | APR_FINFO_LINK, pool);
        if (rv == APR_SUCCESS && original.filetype == APR_REG) {
            existing_file = 1;
            if (!accessible(pool, pwfilename, APR_READ | APR_WRITE)) {
                apr_file_printf(errfile, "%s: cannot open file %s for read/write access" NL,
                                argv[0], pwfilename);
                result = ERR_FILEPERM;
                goto cleanup;
            }
        }
        else if (!(mask & APHTP_NEWFILE) || !APR_STATUS_IS_ENOENT(rv)) {
            apr_file_printf(errfile, "%s: cannot update password file %s" NL,
                            argv[0], pwfilename);
            result = ERR_FILEPERM;
            goto cleanup;
        }
    }

    /*
     * All the file access checks (if any) have been made.  Time to go to work;
     * try to create the record for the username in question.  If that
     * fails, there's no need to waste any time on file manipulations.
     * Any error message text is returned in the record buffer, since
     * the mkrecord() routine doesn't have access to argv[].
     */
    if (!(mask & APHTP_DELUSER)) {
        i = mkrecord(user, record, sizeof(record) - 1,
                     password, alg);
        if (i != 0) {
            apr_file_printf(errfile, "%s: %s" NL, argv[0], record);
            result = i;
            goto cleanup;
        }
        if (mask & APHTP_NOFILE) {
            printf("%s" NL, record);
            goto cleanup;
        }
    }

    /*
     * We can access the files the right way, and we have a record
     * to add or update.  Let's do it..
     */
    temp_path = apr_pstrcat(pool, pwfilename, ".tmp.XXXXXX", NULL);
    if (apr_file_mktemp(&ftemp, temp_path, APR_CREATE | APR_WRITE | APR_EXCL,
                        pool) != APR_SUCCESS) {
        apr_file_printf(errfile, "%s: unable to create temporary file %s" NL,
                        argv[0], temp_path);
        result = ERR_FILEPERM;
        goto cleanup;
    }
    temp_cleanup = apr_palloc(pool, sizeof(*temp_cleanup));
    temp_cleanup->pool = pool;
    temp_cleanup->path = temp_path;
    apr_pool_cleanup_register(pool, temp_cleanup, remove_temp_file,
                              apr_pool_cleanup_null);

    /*
     * If we're not creating a new file, copy records from the existing
     * one to the temporary file until we find the specified user.
     */
    if (existing_file && !(mask & APHTP_NEWFILE)) {
        if (apr_file_open(&fpw, pwfilename, APR_READ | APR_BUFFERED,
                          APR_OS_DEFAULT, pool) != APR_SUCCESS) {
            apr_file_printf(errfile, "%s: unable to read file %s" NL,
                            argv[0], pwfilename);
            result = ERR_FILEPERM;
            goto cleanup;
        }
        while (!interrupted &&
               (rv = apr_file_gets(line, sizeof(line), fpw)) == APR_SUCCESS) {
            char *colon;
            apr_size_t length = strlen(line);

            if (length == sizeof(line) - 1 && line[length - 1] != '\n') {
                apr_file_printf(errfile, "%s: overlong password file entry" NL,
                                argv[0]);
                result = ERR_INVALID;
                goto cleanup;
            }

            strcpy(cp, line);
            scratch = cp;
            while (apr_isspace(*scratch)) {
                ++scratch;
            }

            if (!*scratch || (*scratch == '#')) {
                if (putline(ftemp, line) != APR_SUCCESS) {
                    result = ERR_FILEPERM;
                    goto cleanup;
                }
                ends_with_newline = length && line[length - 1] == '\n';
                continue;
            }
            /*
             * See if this is our user.
             */
            colon = strchr(scratch, ':');
            if (colon != NULL) {
                *colon = '\0';
            }
            else {
                /*
                 * If we've not got a colon on the line, this could well
                 * not be a valid htpasswd file.
                 * We should bail at this point.
                 */
                apr_file_printf(errfile, "%s: The file %s does not appear "
                                         "to be a valid htpasswd file." NL,
                                argv[0], pwfilename);
                result = ERR_INVALID;
                goto cleanup;
            }
            if (strcmp(user, scratch) != 0) {
                if (putline(ftemp, line) != APR_SUCCESS) {
                    result = ERR_FILEPERM;
                    goto cleanup;
                }
                ends_with_newline = length && line[length - 1] == '\n';
                continue;
            }
            else {
                if (!(mask & APHTP_DELUSER)) {
                    /* We found the user we were looking for.
                     * Add him to the file.
                    */
                    apr_file_printf(errfile, "Updating ");
                    if (putline(ftemp, record) != APR_SUCCESS) {
                        result = ERR_FILEPERM;
                        goto cleanup;
                    }
                    ends_with_newline = 1;
                    found++;
                }
                else {
                    /* We found the user we were looking for.
                     * Delete them from the file.
                     */
                    apr_file_printf(errfile, "Deleting ");
                    found++;
                }
            }
        }
        if (!interrupted && !APR_STATUS_IS_EOF(rv)) {
            apr_file_printf(errfile, "%s: unable to finish reading %s" NL,
                            argv[0], pwfilename);
            result = ERR_FILEPERM;
            goto cleanup;
        }
        if (apr_file_close(fpw) != APR_SUCCESS) {
            fpw = NULL;
            apr_file_printf(errfile, "%s: unable to finish reading %s" NL,
                            argv[0], pwfilename);
            result = ERR_FILEPERM;
            goto cleanup;
        }
        fpw = NULL;
    }
    if (interrupted) {
        result = ERR_INTERRUPTED;
        goto cleanup;
    }
    if (!found && !(mask & APHTP_DELUSER)) {
        apr_file_printf(errfile, "Adding ");
        if (!ends_with_newline) {
            if (putline(ftemp, "\n") != APR_SUCCESS) {
                result = ERR_FILEPERM;
                goto cleanup;
            }
        }
        if (putline(ftemp, record) != APR_SUCCESS) {
            result = ERR_FILEPERM;
            goto cleanup;
        }
    }
    else if (!found && (mask & APHTP_DELUSER)) {
        apr_file_printf(errfile, "User %s not found" NL, user);
        goto cleanup;
    }
    apr_file_printf(errfile, "password for user %s" NL, user);

#ifdef __linux__
    if (existing_file) {
        apr_finfo_t temp_info;
        rv = apr_file_info_get(&temp_info, APR_FINFO_OWNER, ftemp);
        if (rv == APR_SUCCESS &&
            (temp_info.user != original.user || temp_info.group != original.group)) {
            apr_os_file_t fd;
            rv = apr_os_file_get(&fd, ftemp);
            if (rv == APR_SUCCESS && fchown(fd, original.user, original.group) != 0) {
                rv = APR_FROM_OS_ERROR(errno);
            }
        }
        if (rv != APR_SUCCESS) {
            apr_file_printf(errfile, "%s: unable to preserve file ownership" NL,
                            argv[0]);
            result = ERR_FILEPERM;
            goto cleanup;
        }
    }
#else
    if (existing_file &&
        apr_file_perms_set(temp_path, original.protection) != APR_SUCCESS) {
        apr_file_printf(errfile, "%s: unable to preserve file permissions" NL,
                        argv[0]);
        result = ERR_FILEPERM;
        goto cleanup;
    }
#endif
    if (apr_file_sync(ftemp) != APR_SUCCESS) {
        apr_file_printf(errfile, "%s: unable to sync temporary password file" NL,
                        argv[0]);
        result = ERR_FILEPERM;
        goto cleanup;
    }
#ifdef __linux__
    if (existing_file) {
        apr_os_file_t fd;
        rv = apr_os_file_get(&fd, ftemp);
        if (rv == APR_SUCCESS && fchmod(fd, apr_perms_to_mode(original.protection)) != 0) {
            rv = APR_FROM_OS_ERROR(errno);
        }
        if (rv != APR_SUCCESS) {
            apr_file_printf(errfile, "%s: unable to preserve file permissions" NL,
                            argv[0]);
            result = ERR_FILEPERM;
            goto cleanup;
        }
    }
#endif
    if (apr_file_close(ftemp) != APR_SUCCESS) {
        ftemp = NULL;
        apr_file_printf(errfile, "%s: unable to finalize temporary file" NL,
                        argv[0]);
        result = ERR_FILEPERM;
        goto cleanup;
    }
    ftemp = NULL;
    if (interrupted) {
        result = ERR_INTERRUPTED;
        goto cleanup;
    }
    if (apr_file_rename(temp_path, pwfilename, pool) != APR_SUCCESS) {
        apr_file_printf(errfile, "%s: unable to update file %s" NL,
                        argv[0], pwfilename);
        result = ERR_FILEPERM;
        goto cleanup;
    }
    apr_pool_cleanup_kill(pool, temp_cleanup, remove_temp_file);
    temp_cleanup = NULL;
cleanup:
    if (fpw != NULL) {
        apr_file_close(fpw);
    }
    if (ftemp != NULL) {
        apr_file_close(ftemp);
        ftemp = NULL;
    }
    if (temp_cleanup != NULL) {
        apr_pool_cleanup_kill(pool, temp_cleanup, remove_temp_file);
        remove_temp_file(temp_cleanup);
        temp_cleanup = NULL;
    }
    secure_zero(record, sizeof(record));
    secure_zero(line, sizeof(line));
    secure_zero(cp, sizeof(cp));
    sensitive_buffers[0] = sensitive_buffers[1] = sensitive_buffers[2] = NULL;
    apr_pool_destroy(pool);
    return result;
}
