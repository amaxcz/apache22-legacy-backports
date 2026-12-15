#!/bin/sh
set -eu

cc -fsyntax-only -x c \
  -I/opt/pcre-static/include -I/opt/zlib-static/include \
  -I/opt/openssl-static/include -I/opt/expat-static/include - <<'C'
#include <pcre.h>
#include <zlib.h>
#include <openssl/opensslv.h>
#include <expat.h>

#if PCRE_MAJOR != 8 || PCRE_MINOR != 45
#error "Expected PCRE 8.45 headers"
#endif
#if ZLIB_VERNUM != 0x1400
#error "Expected zlib 1.4 headers"
#endif
#if OPENSSL_VERSION_NUMBER != 0x1010121fL
#error "Expected OpenSSL 1.1.1zh headers"
#endif
#if XML_MAJOR_VERSION != 2 || XML_MINOR_VERSION != 11 || XML_MICRO_VERSION != 0
#error "Expected Expat 2.11.0 headers"
#endif
C
