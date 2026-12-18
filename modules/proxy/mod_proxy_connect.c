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

/* CONNECT method for Apache proxy */

#define CORE_PRIVATE

#include "mod_proxy.h"
#include "apr_poll.h"

module AP_MODULE_DECLARE_DATA proxy_connect_module;

/*
 * This handles Netscape CONNECT method secure proxy requests.
 * A connection is opened to the specified host and data is
 * passed through between the WWW site and the browser.
 *
 * This code is based on the INTERNET-DRAFT document
 * "Tunneling SSL Through a WWW Proxy" currently at
 * http://www.mcom.com/newsref/std/tunneling_ssl.html.
 *
 * If proxyhost and proxyport are set, we send a CONNECT to
 * the specified proxy..
 *
 * FIXME: this doesn't log the number of bytes sent, but
 *        that may be okay, since the data is supposed to
 *        be transparent. In fact, this doesn't log at all
 *        yet. 8^)
 * FIXME: doesn't check any headers initally sent from the
 *        client.
 * FIXME: should allow authentication, but hopefully the
 *        generic proxy authentication is good enough.
 * FIXME: no check for r->assbackwards, whatever that is.
 */

static int allowed_port(proxy_server_conf *conf, int port)
{
    int i;
    int *list = (int *) conf->allowed_connect_ports->elts;

    for(i = 0; i < conf->allowed_connect_ports->nelts; i++) {
    if(port == list[i])
        return 1;
    }
    return 0;
}

/* canonicalise CONNECT URLs. */
static int proxy_connect_canon(request_rec *r, char *url)
{

    if (r->method_number != M_CONNECT) {
    return DECLINED;
    }
    ap_log_error(APLOG_MARK, APLOG_DEBUG, 0, r->server,
         "proxy: CONNECT: canonicalising URL %s", url);

    return OK;
}

static apr_status_t connect_send_all(apr_socket_t *sock, const char *data,
                                     apr_size_t length)
{
    while (length) {
        apr_size_t sent = length;
        apr_status_t rv = apr_socket_send(sock, data, &sent);
        if (rv != APR_SUCCESS || sent == 0) {
            return rv == APR_SUCCESS ? APR_EOF : rv;
        }
        data += sent;
        length -= sent;
    }
    return APR_SUCCESS;
}

typedef struct {
    char data[HUGE_STRING_LEN];
    apr_size_t offset;
    apr_size_t length;
    int eof;
} tunnel_buffer;

static apr_status_t connect_relay(apr_socket_t *client, apr_socket_t *backend,
                                  apr_pool_t *pool,
                                  apr_interval_time_t timeout)
{
    tunnel_buffer traffic[2];
    apr_pollfd_t sockets[2];
    apr_status_t rv;
    int i;

    rv = apr_socket_timeout_set(client, 0);
    if (rv == APR_SUCCESS) {
        rv = apr_socket_timeout_set(backend, 0);
    }
    if (rv != APR_SUCCESS) {
        return rv;
    }

    memset(traffic, 0, sizeof(traffic));
    memset(sockets, 0, sizeof(sockets));
    sockets[0].desc.s = client;
    sockets[1].desc.s = backend;
    for (i = 0; i < 2; ++i) {
        sockets[i].p = pool;
        sockets[i].desc_type = APR_POLL_SOCKET;
    }

    while (!traffic[0].eof || traffic[0].length
           || !traffic[1].eof || traffic[1].length) {
        apr_pollfd_t active[2];
        apr_int32_t ready;
        int nactive = 0;

        for (i = 0; i < 2; ++i) {
            tunnel_buffer *from = &traffic[i];
            tunnel_buffer *to = &traffic[1 - i];
            sockets[i].reqevents =
                (!from->eof && !from->length ? APR_POLLIN : 0) |
                (to->length ? APR_POLLOUT : 0);
            if (sockets[i].reqevents) {
                active[nactive++] = sockets[i];
            }
        }

        if (nactive == 0) {
            return APR_EGENERAL;
        }

        rv = apr_poll(active, nactive, &ready, timeout);
        if (APR_STATUS_IS_EINTR(rv)) {
            continue;
        }
        if (rv != APR_SUCCESS) {
            return rv;
        }

        for (i = 0; i < nactive; ++i) {
            int side = active[i].desc.s == client ? 0 : 1;
            apr_int16_t events = active[i].rtnevents;
            tunnel_buffer *from = &traffic[side];
            tunnel_buffer *to = &traffic[1 - side];
            apr_size_t n;

            if (events & (APR_POLLERR | APR_POLLNVAL)) {
                return APR_EGENERAL;
            }
            if ((events & APR_POLLHUP) && to->length && !(events & APR_POLLOUT)) {
                return APR_EPIPE;
            }
            if ((events & APR_POLLOUT) && to->length) {
                n = to->length;
                rv = apr_socket_send(active[i].desc.s, to->data + to->offset,
                                     &n);
                if (rv == APR_SUCCESS) {
                    if (n == 0) {
                        return APR_EOF;
                    }
                    to->offset += n;
                    to->length -= n;
                    if (to->length == 0 && to->eof) {
                        apr_socket_shutdown(active[i].desc.s,
                                            APR_SHUTDOWN_WRITE);
                    }
                }
                else if (!APR_STATUS_IS_EAGAIN(rv) &&
                         !APR_STATUS_IS_EINTR(rv)) {
                    return rv;
                }
            }
            if ((events & (APR_POLLIN | APR_POLLHUP)) &&
                !from->eof && !from->length) {
                n = 0;
                {
                    apr_size_t capacity = sizeof(from->data);
                    rv = apr_socket_recv(active[i].desc.s, from->data,
                                         &capacity);
                    if (rv == APR_SUCCESS || APR_STATUS_IS_EOF(rv)) {
                        n = capacity;
                    }
                }
                if (APR_STATUS_IS_EOF(rv) ||
                    (rv == APR_SUCCESS && n == 0)) {
                    from->eof = 1;
                    if (n == 0 && !from->length) {
                        apr_socket_shutdown(sockets[1 - side].desc.s,
                                            APR_SHUTDOWN_WRITE);
                    }
                }
                else if (rv != APR_SUCCESS && !APR_STATUS_IS_EAGAIN(rv) &&
                         !APR_STATUS_IS_EINTR(rv)) {
                    return rv;
                }
                from->offset = 0;
                from->length = n;
            }
        }
    }

    return APR_EOF;
}

/* CONNECT handler */
static int proxy_connect_handler(request_rec *r, proxy_worker *worker,
                                 proxy_server_conf *conf,
                                 char *url, const char *proxyname,
                                 apr_port_t proxyport)
{
    apr_pool_t *p = r->pool;
    apr_socket_t *sock;
    apr_status_t err, rv;
    char buffer[HUGE_STRING_LEN];
    apr_socket_t *client_socket = ap_get_module_config(r->connection->conn_config, &core_module);
    int failed;
    apr_sockaddr_t *uri_addr, *connect_addr;

    apr_uri_t uri;
    const char *connectname;
    int connectport = 0;

    /* is this for us? */
    if (r->method_number != M_CONNECT) {
        ap_log_error(APLOG_MARK, APLOG_DEBUG, 0, r->server,
             "proxy: CONNECT: declining URL %s", url);
    return DECLINED;
    }
    ap_log_error(APLOG_MARK, APLOG_DEBUG, 0, r->server,
         "proxy: CONNECT: serving URL %s", url);


    if (ap_proxy_conn_is_https(r->connection)) {
        return ap_proxyerror(r, HTTP_NOT_IMPLEMENTED,
                             "CONNECT over a TLS proxy connection is unsupported");
    }

    /*
     * Step One: Determine Who To Connect To
     *
     * Break up the URL to determine the host to connect to
     */

    /* we break the URL into host, port, uri */
    if (APR_SUCCESS != apr_uri_parse_hostinfo(p, url, &uri)) {
        return ap_proxyerror(r, HTTP_BAD_REQUEST,
                             apr_pstrcat(p, "URI cannot be parsed: ", url,
                                         NULL));
    }
    if (!uri.hostname || !*uri.hostname || !uri.port ||
        uri.hostname[strspn(uri.hostname,
                            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                            "0123456789-._:")] != '\0') {
        return ap_proxyerror(r, HTTP_BAD_REQUEST, "Invalid CONNECT authority");
    }

    /* Check if it is an allowed port before any DNS lookup */
    if (conf->allowed_connect_ports->nelts == 0) {
    /* Default setting if not overridden by AllowCONNECT */
        switch (uri.port) {
            case APR_URI_HTTPS_DEFAULT_PORT:
            case APR_URI_SNEWS_DEFAULT_PORT:
                break;
            default:
                /* XXX can we call ap_proxyerror() here to get a nice log message? */
                return HTTP_FORBIDDEN;
        }
    } else if (!allowed_port(conf, uri.port)) {
        /* XXX can we call ap_proxyerror() here to get a nice log message? */
        return HTTP_FORBIDDEN;
    }

    ap_log_error(APLOG_MARK, APLOG_DEBUG, 0, r->server,
         "proxy: CONNECT: connecting %s to %s:%d", url, uri.hostname, uri.port);

    /* do a DNS lookup for the destination host */
    err = apr_sockaddr_info_get(&uri_addr, uri.hostname, APR_UNSPEC, uri.port,
                                0, p);
    if (APR_SUCCESS != err) {
        return ap_proxyerror(r, HTTP_BAD_GATEWAY,
                             apr_pstrcat(p, "DNS lookup failure for: ",
                                         uri.hostname, NULL));
    }

    /* are we connecting directly, or via a proxy? */
    if (proxyname) {
        connectname = proxyname;
        connectport = proxyport;
        err = apr_sockaddr_info_get(&connect_addr, proxyname, APR_UNSPEC, proxyport, 0, p);
    }
    else {
        connectname = uri.hostname;
        connectport = uri.port;
        connect_addr = uri_addr;
    }
    ap_log_error(APLOG_MARK, APLOG_DEBUG, 0, r->server,
         "proxy: CONNECT: connecting to remote proxy %s on port %d", connectname, connectport);
 
    /* check if ProxyBlock directive on this host */
    if (OK != ap_proxy_checkproxyblock(r, conf, uri_addr)) {
        return ap_proxyerror(r, HTTP_FORBIDDEN,
                             "Connect to remote machine blocked");
    }

    /*
     * Step Two: Make the Connection
     *
     * We have determined who to connect to. Now make the connection.
     */

    /* get all the possible IP addresses for the destname and loop through them
     * until we get a successful connection
     */
    if (APR_SUCCESS != err) {
        return ap_proxyerror(r, HTTP_BAD_GATEWAY,
                             apr_pstrcat(p, "DNS lookup failure for: ",
                                         connectname, NULL));
    }

    /*
     * At this point we have a list of one or more IP addresses of
     * the machine to connect to. If configured, reorder this
     * list so that the "best candidate" is first try. "best
     * candidate" could mean the least loaded server, the fastest
     * responding server, whatever.
     *
     * For now we do nothing, ie we get DNS round robin.
     * XXX FIXME
     */
    failed = ap_proxy_connect_to_backend(&sock, "CONNECT", connect_addr,
                                         connectname, conf, r->server,
                                         r->pool);

    /* handle a permanent error from the above loop */
    if (failed) {
        if (proxyname) {
            return DECLINED;
        }
        else {
            return HTTP_SERVICE_UNAVAILABLE;
        }
    }

    /*
     * Step Three: Send the Request
     *
     * Send the HTTP/1.1 CONNECT request to the remote server
     */

    if (!client_socket) {
        apr_socket_close(sock);
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    if (proxyport) {
        int len = apr_snprintf(buffer, sizeof(buffer),
                               "CONNECT %s%s%s:%u HTTP/1.0" CRLF
                               "Proxy-agent: %s" CRLF CRLF,
                               strchr(uri.hostname, ':') ? "[" : "",
                               uri.hostname,
                               strchr(uri.hostname, ':') ? "]" : "",
                               (unsigned int)uri.port, ap_get_server_banner());
        if (len < 0 || (apr_size_t)len >= sizeof(buffer) - 1) {
            apr_socket_close(sock);
            return HTTP_BAD_REQUEST;
        }
        ap_xlate_proto_to_ascii(buffer, len);
        if (connect_send_all(sock, buffer, len) != APR_SUCCESS) {
            apr_socket_close(sock);
            return HTTP_BAD_GATEWAY;
        }
    }
    else {
        int len = apr_snprintf(buffer, sizeof(buffer),
                               "HTTP/1.0 200 Connection Established" CRLF
                               "Proxy-agent: %s" CRLF CRLF,
                               ap_get_server_banner());
        if (len < 0 || (apr_size_t)len >= sizeof(buffer) - 1) {
            apr_socket_close(sock);
            return HTTP_INTERNAL_SERVER_ERROR;
        }

        /* Once writing raw protocol bytes, only close on failure. */
        r->output_filters = NULL;
        r->connection->output_filters = NULL;
        r->connection->keepalive = AP_CONN_CLOSE;
        ap_xlate_proto_to_ascii(buffer, len);
        if (connect_send_all(client_socket, buffer, len) != APR_SUCCESS) {
            apr_socket_close(sock);
            r->connection->aborted = 1;
            return OK;
        }
    }

    r->output_filters = NULL;
    r->connection->output_filters = NULL;
    r->connection->keepalive = AP_CONN_CLOSE;

    {
        apr_interval_time_t timeout = conf->timeout_set ? conf->timeout : r->server->timeout;
        if (timeout <= 0) {
            timeout = apr_time_from_sec(300);
        }
        rv = connect_relay(client_socket, sock, p, timeout);
    }
    if (!APR_STATUS_IS_EOF(rv)) {
        r->connection->aborted = 1;
        ap_log_rerror(APLOG_MARK, APLOG_DEBUG, rv, r,
                      "proxy: CONNECT: tunnel closed");
    }

    ap_log_error(APLOG_MARK, APLOG_DEBUG, 0, r->server,
         "proxy: CONNECT: finished with poll() - cleaning up");

    /*
     * Step Five: Clean Up
     *
     * Close the socket and clean up
     */

    apr_socket_close(sock);

    return OK;
}

static void ap_proxy_connect_register_hook(apr_pool_t *p)
{
    proxy_hook_scheme_handler(proxy_connect_handler, NULL, NULL, APR_HOOK_MIDDLE);
    proxy_hook_canon_handler(proxy_connect_canon, NULL, NULL, APR_HOOK_MIDDLE);
}

module AP_MODULE_DECLARE_DATA proxy_connect_module = {
    STANDARD20_MODULE_STUFF,
    NULL,       /* create per-directory config structure */
    NULL,       /* merge per-directory config structures */
    NULL,       /* create per-server config structure */
    NULL,       /* merge per-server config structures */
    NULL,       /* command apr_table_t */
    ap_proxy_connect_register_hook  /* register hooks */
};
