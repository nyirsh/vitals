#ifndef VITALS_BROWSER_ABI_H
#define VITALS_BROWSER_ABI_H

#include <stddef.h>
#include <stdint.h>

#define VITALS_BROWSER_START_MAGIC UINT32_C(0x42544c53)
#define VITALS_BROWSER_START_VERSION UINT32_C(1)
/* Where libcurl keeps what the provider reads and writes, in Sony's ScePsp2Compat: two versions,
 * found in docs/browser-sony-module.md. The first five are in its connection, the rest in its easy
 * handle */
typedef struct VitalsCurlLayout {
    uint16_t host, socket, recv, send, ssl;
    uint16_t version, verify_result, verify_peer, verify_host, ctx_callback, ctx_callback_data, certinfo;
    uint16_t cert, cert_type, key, key_type, capath, cafile, ciphers, crl, issuer;
    /* The two verify settings' size in bytes: 4, or 1 with other settings right after them */
    uint16_t verify_size;
} VitalsCurlLayout;

/* 3.60 to 3.65: libcurl 7.24.0 */
#define VITALS_CURL_LAYOUT_360 { \
    .host = 128, .socket = 304, .recv = 316, .send = 324, .ssl = 332, \
    .version = 556, .verify_result = 560, .verify_peer = 564, .verify_host = 568, .ctx_callback = 604, \
    .ctx_callback_data = 608, .certinfo = 613, .cert = 744, .cert_type = 748, .key = 784, \
    .key_type = 792, .capath = 824, .cafile = 828, .ciphers = 832, .crl = 848, .issuer = 852, \
    .verify_size = 4}
/* 3.67 to 3.74: libcurl 7.34.0 */
#define VITALS_CURL_LAYOUT_367 { \
    .host = 136, .socket = 320, .recv = 340, .send = 348, .ssl = 356, \
    .version = 636, .verify_result = 640, .verify_peer = 644, .verify_host = 645, .ctx_callback = 680, \
    .ctx_callback_data = 684, .certinfo = 689, .cert = 816, .cert_type = 820, .key = 856, \
    .key_type = 864, .capath = 896, .cafile = 900, .ciphers = 904, .crl = 920, .issuer = 924, \
    .verify_size = 1}

/* The layout of the engine in this process, which the provider sets once it knows which one it is,
 * before it hooks anything (config.c; 3.60's until then) */
extern const VitalsCurlLayout *vitals_curl;

/* libcurl's connection */
#define VITALS_CURL_EASY_OFFSET ((size_t)0)
#define VITALS_CURL_HOST_OFFSET ((size_t)vitals_curl->host)
#define VITALS_CURL_SOCKET_OFFSET ((size_t)vitals_curl->socket)
#define VITALS_CURL_RECV_OFFSET ((size_t)vitals_curl->recv)
#define VITALS_CURL_SEND_OFFSET ((size_t)vitals_curl->send)
#define VITALS_CURL_SSL_OFFSET ((size_t)vitals_curl->ssl)
/* Inside its SSL part, the same in both */
#define VITALS_CURL_SSL_STRIDE ((size_t)24)
#define VITALS_CURL_SSL_STATE_OFFSET ((size_t)4)
#define VITALS_CURL_SSL_CONTEXT_OFFSET ((size_t)8)
#define VITALS_CURL_SSL_HANDLE_OFFSET ((size_t)12)
#define VITALS_CURL_SSL_CONNECTING_OFFSET ((size_t)20)

/* Its easy handle; CERTINFO is a byte */
#define VITALS_CURL_VERSION_OFFSET ((size_t)vitals_curl->version)
#define VITALS_CURL_VERIFY_RESULT_OFFSET ((size_t)vitals_curl->verify_result)
#define VITALS_CURL_VERIFY_PEER_OFFSET ((size_t)vitals_curl->verify_peer)
#define VITALS_CURL_VERIFY_HOST_OFFSET ((size_t)vitals_curl->verify_host)
#define VITALS_CURL_CTX_CALLBACK_OFFSET ((size_t)vitals_curl->ctx_callback)
#define VITALS_CURL_CTX_CALLBACK_DATA_OFFSET ((size_t)vitals_curl->ctx_callback_data)
#define VITALS_CURL_CERTINFO_OFFSET ((size_t)vitals_curl->certinfo)
#define VITALS_CURL_CAFILE_OFFSET ((size_t)vitals_curl->cafile)
#define VITALS_CURL_CIPHERS_OFFSET ((size_t)vitals_curl->ciphers)

#define VITALS_CURLE_OK 0
#define VITALS_CURLE_NOT_BUILT_IN 4
#define VITALS_CURLE_OUT_OF_MEMORY 27
#define VITALS_CURLE_OPERATION_TIMEDOUT 28
#define VITALS_CURLE_SSL_CONNECT_ERROR 35
#define VITALS_CURLE_ABORTED_BY_CALLBACK 42
#define VITALS_CURLE_BAD_FUNCTION_ARGUMENT 43
#define VITALS_CURLE_PEER_FAILED_VERIFICATION 51
#define VITALS_CURLE_SEND_ERROR 55
#define VITALS_CURLE_RECV_ERROR 56
#define VITALS_CURLE_SSL_CACERT 60
#define VITALS_CURLE_SSL_CACERT_BADFILE 77
#define VITALS_CURLE_AGAIN 81

typedef struct VitalsBrowserStartArgs {
    uint32_t magic;
    uint32_t version;
    int32_t compat_modid;
    uint32_t reserved;
} VitalsBrowserStartArgs;

typedef struct VitalsBrowserOptions {
    void *easy;
    int socket;
    const char *hostname;
    const char *ca_file;
    uint32_t tls12_suites;
    uint8_t verify_peer;
    uint8_t verify_host;
    /* WebKit's request, when the context callback is the browser's default: where a refused
     * certificate is reported, as the engine's own TLS reports it, so the browser asks the user */
    void *ssl_info;
} VitalsBrowserOptions;

/* The engine's own TLS reports a certificate it couldn't verify in WebKit's request (the base
 * part ScePsp2Compat defines): a chain record, which WebKit takes as the cue to ask the user and
 * shows the certificates of, and the OpenSSL verify error (100 when the flag at +20 is clear).
 * Without the record, WebKit retries at once with verification off */
#define VITALS_WEBKIT_SSL_FAILED_CHAIN_OFFSET 12
#define VITALS_WEBKIT_SSL_ERROR_OFFSET 16
#define VITALS_WEBKIT_SSL_REPORT_ERROR_OFFSET 20

typedef int (*VitalsBrowserContextCallbackValidator)(const void *callback,
    const void *userdata);

enum {
    VITALS_BROWSER_CONFIG_OK = 0,
    VITALS_BROWSER_CONFIG_LEGACY = 1,
    VITALS_BROWSER_CONFIG_INVALID = -1,
    VITALS_BROWSER_RSA_GCM128 = 1,
    VITALS_BROWSER_RSA_GCM256 = 2,
    VITALS_BROWSER_ECDSA_GCM128 = 4,
    VITALS_BROWSER_ECDSA_GCM256 = 8
};

/* The connection's host when it asks for no peer or no host verification; NULL otherwise */
const char *vitals_browser_unverified_host(const void *connection);
/* As vitals_browser_read_options, for a retry the user allowed: verification turned off keeps the
 * connection, with the browser's default context callback too */
int vitals_browser_read_unverified_options(const void *connection, unsigned int socket_index,
    const char *browser_default_ciphers, VitalsBrowserContextCallbackValidator callback_validator,
    VitalsBrowserOptions *options);
int vitals_browser_read_options(const void *connection, unsigned int socket_index,
    const char *browser_default_ciphers,
    VitalsBrowserContextCallbackValidator callback_validator,
    VitalsBrowserOptions *options);

#endif
