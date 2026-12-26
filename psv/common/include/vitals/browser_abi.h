#ifndef VITALS_BROWSER_ABI_H
#define VITALS_BROWSER_ABI_H

#include <stddef.h>
#include <stdint.h>

#define VITALS_BROWSER_START_MAGIC UINT32_C(0x42544c53)
#define VITALS_BROWSER_START_VERSION UINT32_C(1)
/* Where things are in Sony's ScePsp2Compat, the same on 3.60 and 3.65, whose libcurl is 7.24.0
 * (docs/browser-sony-module.md). First the functions hooked and called */
#define VITALS_BROWSER_CONNECT_OFFSET ((size_t)0xa3eb0)
#define VITALS_BROWSER_CLOSE_OFFSET ((size_t)0xa13b8)
#define VITALS_BROWSER_PENDING_OFFSET ((size_t)0xa4258)
#define VITALS_BROWSER_CHECK_OFFSET ((size_t)0xa123e)
#define VITALS_BROWSER_TIMELEFT_OFFSET ((size_t)0x932ac)
#define VITALS_BROWSER_WAIT_OFFSET ((size_t)0x973ca)

/* Its module IDs */
#define VITALS_CONSOLE_COMPAT_NID_360 UINT32_C(0xb7a91a44)
#define VITALS_CONSOLE_COMPAT_NID_365 UINT32_C(0xc69549bb)

/* libcurl's connection */
#define VITALS_CURL_EASY_OFFSET ((size_t)0)
#define VITALS_CURL_HOST_OFFSET ((size_t)128)
#define VITALS_CURL_SOCKET_OFFSET ((size_t)304)
#define VITALS_CURL_RECV_OFFSET ((size_t)316)
#define VITALS_CURL_SEND_OFFSET ((size_t)324)
#define VITALS_CURL_SSL_OFFSET ((size_t)332)
#define VITALS_CURL_SSL_STRIDE ((size_t)24)
#define VITALS_CURL_SSL_STATE_OFFSET ((size_t)4)
#define VITALS_CURL_SSL_CONTEXT_OFFSET ((size_t)8)
#define VITALS_CURL_SSL_HANDLE_OFFSET ((size_t)12)
#define VITALS_CURL_SSL_CONNECTING_OFFSET ((size_t)20)

/* Its easy handle. The two verify settings are 32-bit numbers; CERTINFO is a byte */
#define VITALS_CURL_VERSION_OFFSET ((size_t)556)
#define VITALS_CURL_VERIFY_RESULT_OFFSET ((size_t)560)
#define VITALS_CURL_VERIFY_PEER_OFFSET ((size_t)564)
#define VITALS_CURL_VERIFY_HOST_OFFSET ((size_t)568)
#define VITALS_CURL_CTX_CALLBACK_OFFSET ((size_t)604)
#define VITALS_CURL_CTX_CALLBACK_DATA_OFFSET ((size_t)608)
#define VITALS_CURL_CERTINFO_OFFSET ((size_t)613)
#define VITALS_CURL_CERT_OFFSET ((size_t)744)
#define VITALS_CURL_CERT_TYPE_OFFSET ((size_t)748)
#define VITALS_CURL_KEY_OFFSET ((size_t)784)
#define VITALS_CURL_KEY_TYPE_OFFSET ((size_t)792)
#define VITALS_CURL_CAPATH_OFFSET ((size_t)824)
#define VITALS_CURL_CAFILE_OFFSET ((size_t)828)
#define VITALS_CURL_CIPHERS_OFFSET ((size_t)832)
#define VITALS_CURL_CRL_OFFSET ((size_t)848)
#define VITALS_CURL_ISSUER_OFFSET ((size_t)852)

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
/* ScePsp2Compat's d2i_X509 and X509_free (its OpenSSL), for the records' certificates */
#define VITALS_BROWSER_D2I_X509_OFFSET 0x48d58
#define VITALS_BROWSER_X509_FREE_OFFSET 0x48d78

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
