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
 * htdigest.c: simple program for manipulating digest passwd file for Apache
 *
 * by Alexei Kosut, based on htpasswd.c, by Rob McCool
 */

#include "apr.h"
#include "apr_file_io.h"
#include "apr_md5.h"
#include "apr_lib.h"            /* for apr_getpass() */
#include "apr_general.h"
#include "apr_file_info.h"
#include "apr_portable.h"
#include "apr_signal.h"
#include <signal.h>
#include "apr_strings.h"

#define APR_WANT_STDIO
#define APR_WANT_STRFUNC
#include "apr_want.h"

#if APR_HAVE_SYS_TYPES_H
#include <sys/types.h>
#endif
#if APR_HAVE_STDLIB_H
#include <stdlib.h>
#endif
#ifdef __linux__
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#ifdef WIN32
#include <conio.h>
#endif

#ifdef __linux__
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


#define MAX_STRING_LEN 256

static apr_file_t *errfile;
static apr_pool_t *cntxt;
static volatile sig_atomic_t interrupted;
#if APR_CHARSET_EBCDIC
static apr_xlate_t *to_ascii;
#endif

static void secure_zero(void *data, apr_size_t len)
{
    volatile unsigned char *p = data;

    while (len--) {
        *p++ = 0;
    }
}

static apr_status_t read_entry(apr_file_t *file, char *line, apr_size_t capacity)
{
    char ch;
    apr_size_t len = 0;
    apr_status_t rv;

    while (!interrupted && (rv = apr_file_getc(&ch, file)) == APR_SUCCESS) {
        if (ch == '\0' || len == capacity - 1) {
            return APR_EINVAL;
        }
        line[len++] = ch;
        if (ch == '\n') {
            break;
        }
    }
    line[len] = '\0';
    if (interrupted) {
        return APR_EINTR;
    }
    if (APR_STATUS_IS_EOF(rv) && len) {
        return APR_SUCCESS;
    }
    return rv;
}

static int entry_matches(const char *line, const char *user, const char *realm)
{
    const char *first;
    const char *second;

    if (*line == '#') {
        return 0;
    }
    first = strchr(line, ':');
    second = first ? strchr(first + 1, ':') : NULL;
    return second && (apr_size_t)(first - line) == strlen(user)
        && (apr_size_t)(second - first - 1) == strlen(realm)
        && !memcmp(line, user, first - line)
        && !memcmp(first + 1, realm, second - first - 1);
}

static apr_status_t add_password(const char *user, const char *realm,
                                 apr_file_t *f)
{
    apr_md5_ctx_t context;
    unsigned char digest[16];
    char string[3 * MAX_STRING_LEN];
    char pwin[MAX_STRING_LEN];
    char pwv[MAX_STRING_LEN];
    char hex[33];
    unsigned int i;
    apr_size_t len = sizeof(pwin);
    apr_status_t rv = APR_EGENERAL;

    if (apr_password_get("New password: ", pwin, &len) != APR_SUCCESS) {
        goto done;
    }
    len = sizeof(pwv);
    if (apr_password_get("Re-type new password: ", pwv, &len) != APR_SUCCESS) {
        goto done;
    }
    if (strcmp(pwin, pwv) != 0) {
        apr_file_printf(errfile, "They don't match, sorry.\n");
        goto done;
    }

    apr_snprintf(string, sizeof(string), "%s:%s:%s", user, realm, pwin);
    apr_md5_init(&context);
#if APR_CHARSET_EBCDIC
    apr_md5_set_xlate(&context, to_ascii);
#endif
    apr_md5_update(&context, (unsigned char *)string, strlen(string));
    apr_md5_final(digest, &context);

    for (i = 0; i < sizeof(digest); i++) {
        apr_snprintf(hex + 2 * i, 3, "%02x", (unsigned int)digest[i]);
    }
    if (!interrupted && apr_file_printf(f, "%s:%s:%s\n", user, realm, hex) >= 0) {
        rv = APR_SUCCESS;
    }

done:
    secure_zero(pwin, sizeof(pwin));
    secure_zero(pwv, sizeof(pwv));
    secure_zero(string, sizeof(string));
    secure_zero(digest, sizeof(digest));
    secure_zero(&context, sizeof(context));
    secure_zero(hex, sizeof(hex));
    return rv;
}

static void usage(void)
{
    apr_file_printf(errfile, "Usage: htdigest [-c] passwordfile realm username\n");
    apr_file_printf(errfile, "The -c flag creates a new file.\n");
    exit(1);
}

static void interrupt_handler(int sig)
{
    (void)sig;
    interrupted = 1;
}

static void terminate(void)
{
    apr_terminate();
#ifdef NETWARE
    pressanykey();
#endif
}

int main(int argc, const char * const argv[])
{
    apr_file_t *source = NULL;
    apr_file_t *temp;
    apr_finfo_t info;
    apr_fileperms_t permissions = APR_FPROT_UREAD | APR_FPROT_UWRITE;
    apr_status_t rv;
    const char *target;
    const char *user;
    const char *realm;
    char *temp_path;
    char line[3 * MAX_STRING_LEN];
    int create = argc == 5 && !strcmp(argv[1], "-c");
    int existing = 0;
    int found = 0;
    int ends_with_newline = 1;

    apr_app_initialize(&argc, &argv, NULL);
    atexit(terminate);
    apr_pool_create(&cntxt, NULL);
    apr_file_open_stderr(&errfile, cntxt);

#if APR_CHARSET_EBCDIC
    rv = apr_xlate_open(&to_ascii, "ISO-8859-1", APR_DEFAULT_CHARSET, cntxt);
    if (rv != APR_SUCCESS) {
        apr_file_printf(errfile, "apr_xlate_open(): %s\n",
                        apr_strerror(rv, line, sizeof(line)));
        return 1;
    }
#endif

    if (!create && argc != 4) {
        usage();
    }
    target = argv[create ? 2 : 1];
    realm = argv[create ? 3 : 2];
    user = argv[create ? 4 : 3];
    if (!*user || !*realm || strlen(user) >= MAX_STRING_LEN
        || strlen(realm) >= MAX_STRING_LEN
        || strpbrk(user, ":\r\n") || strpbrk(realm, ":\r\n")) {
        apr_file_printf(errfile, "Invalid username or realm.\n");
        return 1;
    }

    apr_signal(SIGINT, interrupt_handler);
    rv = apr_stat(&info, target,
                  APR_FINFO_TYPE | APR_FINFO_PROT | APR_FINFO_OWNER | APR_FINFO_LINK,
                  cntxt);
    if (rv == APR_SUCCESS && info.filetype == APR_REG) {
        existing = 1;
        permissions = info.protection;
    }
    else if (!create || !APR_STATUS_IS_ENOENT(rv)) {
        apr_file_printf(errfile, "Cannot update password file %s.\n", target);
        return 1;
    }
    if (!create && apr_file_open(&source, target, APR_READ, APR_OS_DEFAULT,
                                 cntxt) != APR_SUCCESS) {
        apr_file_printf(errfile, "Cannot read password file %s.\n", target);
        return 1;
    }
    temp_path = apr_pstrcat(cntxt, target, ".tmp.XXXXXX", NULL);
    rv = apr_file_mktemp(&temp, temp_path,
                         APR_CREATE | APR_WRITE | APR_EXCL, cntxt);
    if (rv != APR_SUCCESS) {
        apr_file_printf(errfile, "Cannot create temporary password file.\n");
        return 1;
    }

    if (source) {
        while (!interrupted &&
               (rv = read_entry(source, line, sizeof(line))) == APR_SUCCESS) {
            apr_size_t len = strlen(line);
            ends_with_newline = len && line[len - 1] == '\n';
            if (!found && entry_matches(line, user, realm)) {
                rv = add_password(user, realm, temp);
                found = 1;
            }
            else {
                rv = apr_file_write_full(temp, line, len, NULL);
            }
            if (rv != APR_SUCCESS) {
                break;
            }
        }
        if (APR_STATUS_IS_EOF(rv)) {
            rv = APR_SUCCESS;
        }
        if (apr_file_close(source) != APR_SUCCESS && rv == APR_SUCCESS) {
            rv = APR_EGENERAL;
        }
    }

    if (!interrupted && rv == APR_SUCCESS && !found) {
        if (!ends_with_newline) {
            rv = apr_file_putc('\n', temp);
        }
        if (rv == APR_SUCCESS) {
            rv = add_password(user, realm, temp);
        }
    }
    secure_zero(line, sizeof(line));
#ifdef __linux__
    if (!interrupted && rv == APR_SUCCESS && existing) {
        apr_finfo_t temp_info;

        rv = apr_file_info_get(&temp_info, APR_FINFO_OWNER, temp);
        if (rv == APR_SUCCESS
            && (temp_info.user != info.user || temp_info.group != info.group)) {
            apr_os_file_t fd;

            rv = apr_os_file_get(&fd, temp);
            if (rv == APR_SUCCESS && fchown(fd, info.user, info.group) != 0) {
                rv = APR_FROM_OS_ERROR(errno);
            }
        }
    }
#endif
    if (!interrupted && rv == APR_SUCCESS && existing) {
#ifdef __linux__
        apr_os_file_t fd;
        rv = apr_os_file_get(&fd, temp);
        if (rv == APR_SUCCESS && fchmod(fd, apr_perms_to_mode(permissions)) != 0) {
            rv = APR_FROM_OS_ERROR(errno);
        }
#else
        rv = apr_file_perms_set(temp_path, permissions);
#endif
    }
    if (!interrupted && rv == APR_SUCCESS) {
        rv = apr_file_sync(temp);
    }
    if (apr_file_close(temp) != APR_SUCCESS && rv == APR_SUCCESS) {
        rv = APR_EGENERAL;
    }
    if (!interrupted && rv == APR_SUCCESS) {
        if (!interrupted && rv == APR_SUCCESS) {
            rv = apr_file_rename(temp_path, target, cntxt);
            if (rv == APR_SUCCESS) {
                return 0;
            }
        }
    }

    apr_file_remove(temp_path, cntxt);
    apr_file_printf(errfile, "Unable to update password file %s: %s\n",
                    target, interrupted ? "interrupted" :
                    apr_strerror(rv, line, sizeof(line)));
    return 1;
}
