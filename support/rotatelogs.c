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
 * Simple program to rotate Apache logs without having to kill the server.
 *
 * Contributed by Ben Laurie <ben algroup.co.uk>
 *
 * 12 Mar 1996
 *
 * Ported to APR by Mladen Turk <mturk mappingsoft.com>
 *
 * 23 Sep 2001
 *
 * -l option added 2004-06-11
 *
 * -l causes the use of local time rather than GMT as the base for the
 * interval.  NB: Using -l in an environment which changes the GMT offset
 * (such as for BST or DST) can lead to unpredictable results!
 *
 * -f option added Feb, 2008. This causes rotatelog to open/create
 *    the logfile as soon as it's started, not as soon as it sees
 *    data.
 */


#include "apr.h"
#include "apr_lib.h"
#include "apr_strings.h"
#include "apr_errno.h"
#include "apr_file_io.h"
#include "apr_file_info.h"
#include "apr_general.h"
#include "apr_time.h"
#include "apr_getopt.h"

#if APR_HAVE_STDLIB_H
#include <stdlib.h>
#endif
#if APR_HAVE_STRING_H
#include <string.h>
#endif
#if APR_HAVE_STRINGS_H
#include <strings.h>
#endif

#define BUFSIZE         65536
#define ERRMSGSZ        256

#ifndef MAX_PATH
#define MAX_PATH        1024
#endif

static apr_status_t write_all(apr_file_t *file, const char *data,
                              apr_size_t length, apr_size_t *written)
{
    apr_size_t offset = 0;
    apr_status_t rv = APR_SUCCESS;

    while (offset < length) {
        apr_size_t count = length - offset;

        rv = apr_file_write(file, data + offset, &count);
        if (APR_STATUS_IS_EINTR(rv)) {
            continue;
        }
        offset += count;
        if (rv != APR_SUCCESS) {
            break;
        }
        if (count == 0) {
            rv = APR_EGENERAL;
            break;
        }
    }
    *written = offset;
    return offset == length ? APR_SUCCESS : rv;
}

static void usage(const char *argv0, const char *reason)
{
    if (reason) {
        fprintf(stderr, "%s\n", reason);
    }
    fprintf(stderr,
            "Usage: %s [-l] [-f] <logfile> "
            "{<rotation time in seconds>|<rotation size in megabytes>} "
            "[offset minutes from UTC]\n\n",
            argv0);
#ifdef OS2
    fprintf(stderr,
            "Add this:\n\nTransferLog \"|%s.exe /some/where 86400\"\n\n",
            argv0);
#else
    fprintf(stderr,
            "Add this:\n\nTransferLog \"|%s /some/where 86400\"\n\n",
            argv0);
    fprintf(stderr,
            "or \n\nTransferLog \"|%s /some/where 5M\"\n\n", argv0);
#endif
    fprintf(stderr,
            "to httpd.conf. The generated name will be /some/where.nnnn "
            "where nnnn is the\nsystem time at which the log nominally "
            "starts (N.B. if using a rotation time,\nthe time will always "
            "be a multiple of the rotation time, so you can synchronize\n"
            "cron scripts with it). At the end of each rotation time or "
            "when the file size\nis reached a new log is started.\n");
    exit(1);
}

static apr_int64_t get_now(int use_localtime, apr_int64_t utc_offset)
{
    apr_time_t tNow = apr_time_now();
    if (use_localtime) {
        /* Check for our UTC offset before using it, since it might
         * change if there's a switch between standard and daylight
         * savings time.
         */
        apr_time_exp_t lt;
        if (apr_time_exp_lt(&lt, tNow) != APR_SUCCESS) {
            fprintf(stderr, "rotatelogs: could not determine local time\n");
            exit(2);
        }
        utc_offset = lt.tm_gmtoff;
    }
    return apr_time_sec(tNow) + utc_offset;
}

int main (int argc, const char * const argv[])
{
    char buf[BUFSIZE], buf2[MAX_PATH], errbuf[ERRMSGSZ];
    apr_int64_t tLogEnd = 0, tRotation = 0, utc_offset = 0;
    apr_off_t sRotation = 0;
    apr_uint64_t nMessCount = 0;
    apr_size_t nRead, nWrite;
    int use_strftime = 0;
    int use_localtime = 0;
    int bypass_io = 0;
    apr_int64_t now = 0;
    const char *szLogRoot;
    apr_file_t *f_stdin, *nLogFD = NULL, *nLogFDprev = NULL;
    apr_pool_t *pool;
    apr_pool_t *pfile = NULL;
    apr_pool_t *pfile_prev = NULL;
    apr_getopt_t *opt;
    apr_status_t rv;
    char c;
    const char *optarg;
    const char *ptr = NULL;

    apr_app_initialize(&argc, &argv, NULL);
    atexit(apr_terminate);

    if (apr_pool_create(&pool, NULL) != APR_SUCCESS) {
        fprintf(stderr, "rotatelogs: could not create memory pool\n");
        return 2;
    }
    apr_getopt_init(&opt, pool, argc, argv);
    while ((rv = apr_getopt(opt, "lf", &c, &optarg)) == APR_SUCCESS) {
        switch (c) {
        case 'l':
            use_localtime = 1;
            break;
        case 'f':
            bypass_io = 1;
            break;
        }
    }

    if (rv != APR_EOF) {
        usage(argv[0], NULL /* specific error message already issued */ );
    }

    if (opt->ind + 2 != argc && opt->ind + 3 != argc) {
        usage(argv[0], "Incorrect number of arguments");
    }

    szLogRoot = argv[opt->ind++];

    ptr = strchr(argv[opt->ind], 'M');
    if (ptr) { /* rotation based on file size */
        if (*(ptr+1) == '\0') {
            char *endp = NULL;
            apr_int64_t mval;
            errno = 0;
            mval = apr_strtoi64(argv[opt->ind], &endp, 10);
            if (errno == 0 && endp == ptr && mval > 0 &&
                mval <= APR_INT64_C(0x7fffffffffffffff) / 1048576) {
                sRotation = (apr_off_t)(mval * 1048576);
            }
        }
        if (sRotation == 0) {
            usage(argv[0], "Invalid rotation size parameter");
        }
    }
    else { /* rotation based on elapsed time */
        char *endp = NULL;
        apr_int64_t val;
        errno = 0;
        val = apr_strtoi64(argv[opt->ind], &endp, 10);
        if (errno != 0 || endp == argv[opt->ind] || *endp != '\0'
            || val <= 0 || val > APR_INT32_MAX) {
            usage(argv[0], "Invalid rotation time parameter");
        }
        tRotation = (int)val;
    }
    opt->ind++;

    if (opt->ind < argc) { /* have UTC offset */
        char *endp = NULL;
        apr_int64_t uval;
        if (use_localtime) {
            usage(argv[0], "UTC offset parameter is not valid with -l");
        }
        errno = 0;
        uval = apr_strtoi64(argv[opt->ind], &endp, 10);
        if (errno != 0 || endp == argv[opt->ind] || *endp != '\0' ||
            uval < -1440 || uval > 1440) {
            usage(argv[0], "Invalid UTC offset parameter");
        }
        utc_offset = uval * 60;
    }

    use_strftime = (strchr(szLogRoot, '%') != NULL);
    if (apr_file_open_stdin(&f_stdin, pool) != APR_SUCCESS) {
        fprintf(stderr, "Unable to open stdin\n");
        exit(1);
    }

    for (;;) {
        nRead = sizeof(buf);
        /*
         * Bypass reading stdin if we are forcing the logfile
         * to be opened as soon as we start. Since we won't be
         * writing anything, we just want to open the file.
         * First time through is the only time we do this
         * since we reset bypass_io after the 1st loop
         */
        if (!bypass_io) {
            do {
                nRead = sizeof(buf);
                rv = apr_file_read(f_stdin, buf, &nRead);
            } while (APR_STATUS_IS_EINTR(rv));
            if (rv != APR_SUCCESS) {
                exit(3);
            }
        }
        if (tRotation) {
            now = get_now(use_localtime, utc_offset);
            if (nLogFD != NULL && now >= tLogEnd) {
                nLogFDprev = nLogFD;
                nLogFD = NULL;
            }
        }
        else if (sRotation) {
            apr_finfo_t finfo;
            apr_off_t current_size = -1;

            if ((nLogFD != NULL) &&
                (apr_file_info_get(&finfo, APR_FINFO_SIZE, nLogFD) == APR_SUCCESS)) {
                current_size = finfo.size;
            }

            if (current_size > sRotation) {
                nLogFDprev = nLogFD;
                nLogFD = NULL;
            }
        }
        else {
            fprintf(stderr, "No rotation time or size specified\n");
            exit(2);
        }

        if (nLogFD == NULL) {
            apr_int64_t tLogStart;
            apr_status_t rv;

            if (tRotation) {
                tLogStart = (now / tRotation) * tRotation;
            }
            else {
                tLogStart = get_now(use_localtime, utc_offset);
            }

            if (use_strftime) {
                apr_time_t tNow = apr_time_from_sec(tLogStart);
                apr_time_exp_t e;
                apr_size_t rs = 0;

                buf2[0] = '\0';
                if (apr_time_exp_gmt(&e, tNow) != APR_SUCCESS ||
                    apr_strftime(buf2, &rs, sizeof(buf2), szLogRoot, &e) != APR_SUCCESS ||
                    rs == 0) {
                    fprintf(stderr, "rotatelogs: formatted path exceeds %d bytes\n",
                            (int)sizeof(buf2));
                    exit(2);
                }
            }
            else {
                int n = apr_snprintf(buf2, sizeof(buf2), "%s.%010" APR_INT64_T_FMT,
                                     szLogRoot, tLogStart);
                if (n < 0 || (apr_size_t)n >= sizeof(buf2) - 1) {
                    fprintf(stderr, "rotatelogs: formatted path exceeds %d bytes\n",
                            (int)sizeof(buf2));
                    exit(2);
                }
            }
            tLogEnd = tLogStart + tRotation;
            pfile_prev = pfile;
            if (apr_pool_create(&pfile, pool) != APR_SUCCESS) {
                fprintf(stderr, "rotatelogs: could not create log file pool\n");
                return 2;
            }
            rv = apr_file_open(&nLogFD, buf2, APR_WRITE | APR_CREATE | APR_APPEND,
                               APR_OS_DEFAULT, pfile);
            if (rv != APR_SUCCESS) {
                char error[120];

                apr_strerror(rv, error, sizeof error);

                /* Uh-oh. Failed to open the new log file. Try to clear
                 * the previous log file, note the lost log entries,
                 * and keep on truckin'. */
                if (nLogFDprev == NULL) {
                    fprintf(stderr, "Could not open log file '%s' (%s)\n", buf2, error);
                    exit(2);
                }
                else {
                    nLogFD = nLogFDprev;
                    nLogFDprev = NULL;
                    apr_pool_destroy(pfile);
                    pfile = pfile_prev;
                    pfile_prev = NULL;
                    /* Try to keep this error message constant length
                     * in case it occurs several times. */
                    apr_snprintf(errbuf, sizeof errbuf,
                                 "Resetting log file due to error opening "
                                 "new log file, %20" APR_UINT64_T_FMT " messages lost: %-25.25s\n",
                                 nMessCount, error);
                    nWrite = strlen(errbuf);
                    rv = apr_file_trunc(nLogFD, 0);
                    if (rv != APR_SUCCESS) {
                        fprintf(stderr, "Error truncating log file %s\n", buf2);
                        exit(2);
                    }
                    if (apr_file_write(nLogFD, errbuf, &nWrite) != APR_SUCCESS) {
                        fprintf(stderr, "Error writing to the file %s\n", buf2);
                        exit(2);
                    }
                }
            }
            else if (nLogFDprev) {
                apr_file_close(nLogFDprev);
                nLogFDprev = NULL;
                if (pfile_prev) {
                    apr_pool_destroy(pfile_prev);
                    pfile_prev = NULL;
                }
            }
            nMessCount = 0;
        }
        /*
         * If we just bypassed reading stdin, due to bypass_io,
         * then we have nothing to write, so skip this.
         */
        if (!bypass_io) {
            rv = write_all(nLogFD, buf, nRead, &nWrite);
            if (nWrite != nRead) {
                char strerrbuf[120];
                apr_off_t cur_offset;
                
                cur_offset = 0;
                if (apr_file_seek(nLogFD, APR_CUR, &cur_offset) != APR_SUCCESS) {
                    cur_offset = -1;
                }
                apr_strerror(rv, strerrbuf, sizeof strerrbuf);
                nMessCount++;
                apr_snprintf(errbuf, sizeof errbuf,
                             "Error %d writing to log file at offset %" APR_OFF_T_FMT ". "
                             "%20" APR_UINT64_T_FMT " messages lost (%s)\n",
                             rv, cur_offset, nMessCount, strerrbuf);
                nWrite = strlen(errbuf);
                rv = apr_file_trunc(nLogFD, 0);
                if (rv != APR_SUCCESS) {
                    fprintf(stderr, "Error truncating log file %s\n", buf2);
                    exit(2);
                }
                if (apr_file_write(nLogFD, errbuf, &nWrite) != APR_SUCCESS) {
                    fprintf(stderr, "Error writing to the file %s\n", buf2);
                exit(2);
                }
            }
            else {
                nMessCount++;
            }
        }
        else {
           /* now worry about reading 'n writing all the time */
           bypass_io = 0;
        }
    }
    /* Of course we never, but prevent compiler warnings */
    return 0;
}
