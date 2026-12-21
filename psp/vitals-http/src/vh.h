#ifndef VITALS_PSP_VH_H
#define VITALS_PSP_VH_H

/* vitals-http for the PSP: Sony's libhttp (the sceHttp library, 83 functions) written anew. It is
 * HTTP only, as Sony's is: HTTPS goes through libssl, vitals-ssl (../vitals-ssl) in place of Sony's,
 * whose TLS 1.0 and old CAs no longer reach today's servers. Its internals: the pool, the log, the
 * network, TLS on libssl and the HTTP objects */

#include <stddef.h>
#include <stdint.h>

#include "vitals/log.h"

#define VH_VERSION "0.2"

/* ---- libhttp's errors (as the Vita's, whose libhttp grew out of the PSP's) ---- */
#define VH_ERROR_BEFORE_INIT ((int)0x80431001)
#define VH_ERROR_ALREADY_INITED ((int)0x80431020)
#define VH_ERROR_BUSY ((int)0x80431021)
#define VH_ERROR_OUT_OF_MEMORY ((int)0x80431022)
#define VH_ERROR_NOT_FOUND ((int)0x80431025)
#define VH_ERROR_UNKNOWN_SCHEME ((int)0x80431061)
#define VH_ERROR_NETWORK ((int)0x80431063)
#define VH_ERROR_BAD_RESPONSE ((int)0x80431064)
#define VH_ERROR_BEFORE_SEND ((int)0x80431065)
#define VH_ERROR_AFTER_SEND ((int)0x80431066)
#define VH_ERROR_TIMEOUT ((int)0x80431068)
#define VH_ERROR_UNKNOWN_METHOD ((int)0x8043106B)
#define VH_ERROR_READ_BY_HEAD_METHOD ((int)0x8043106F)
#define VH_ERROR_NOT_IN_COM ((int)0x80431070)
#define VH_ERROR_NO_CONTENT_LENGTH ((int)0x80431071)
#define VH_ERROR_CHUNK_ENC ((int)0x80431072)
#define VH_ERROR_TOO_LARGE_RESPONSE_HEADER ((int)0x80431073)
#define VH_ERROR_SSL ((int)0x80431075)
#define VH_ERROR_ABORTED ((int)0x80431080)
#define VH_ERROR_UNKNOWN ((int)0x80431081)
#define VH_ERROR_INVALID_ID ((int)0x80431100)
#define VH_ERROR_OUT_OF_SIZE ((int)0x80431104)
#define VH_ERROR_INVALID_VALUE ((int)0x804311FE)
#define VH_ERROR_INVALID_URL ((int)0x80433060)
#define VH_ERROR_RESOLVER_ENOHOST ((int)0x80436007)
#define VH_ERROR_RESOLVER_ETIMEDOUT ((int)0x80436003)
/* sceHttpsGetSslError's errors, and its detail's flags */
#define VH_SSL_ERROR_CERT ((int)0x80435060)
#define VH_SSL_ERROR_HANDSHAKE ((int)0x80435061)
#define VH_SSL_ERROR_IO ((int)0x80435062)
#define VH_SSL_ERROR_INTERNAL ((int)0x80435063)
#define VH_SSL_DETAIL_INTERNAL 0x01u
#define VH_SSL_DETAIL_INVALID_CERT 0x02u
#define VH_SSL_DETAIL_CN_CHECK 0x04u
#define VH_SSL_DETAIL_NOT_AFTER 0x08u
#define VH_SSL_DETAIL_NOT_BEFORE 0x10u
#define VH_SSL_DETAIL_UNKNOWN_CA 0x20u
/* sceHttpsEnableOption's: the checks done on a server's certificate */
#define VH_HTTPS_SERVER_VERIFY 0x01u
#define VH_HTTPS_CLIENT_VERIFY 0x02u
#define VH_HTTPS_CN_CHECK 0x04u
#define VH_HTTPS_NOT_AFTER_CHECK 0x08u
#define VH_HTTPS_NOT_BEFORE_CHECK 0x10u
#define VH_HTTPS_KNOWN_CA_CHECK 0x20u
#define VH_HTTPS_DEFAULT (VH_HTTPS_SERVER_VERIFY | VH_HTTPS_CN_CHECK | VH_HTTPS_NOT_AFTER_CHECK | \
                          VH_HTTPS_NOT_BEFORE_CHECK | VH_HTTPS_KNOWN_CA_CHECK)

/* ---- pool.c: the memory sceHttpInit sets up, which everything comes from ---- */
int vh_pool_init(unsigned int app_pool_size);
void vh_pool_term(void);
void *vh_alloc(size_t size);
void *vh_calloc(size_t count, size_t size);
void vh_free(void *pointer);
char *vh_strdup(const char *text);
char *vh_strndup(const char *text, size_t length);
void vh_pool_stats(unsigned int *size, unsigned int *used, unsigned int *peak);
/* The lock every object is under (and the pool's own) */
int vh_lock_init(void);
void vh_lock_term(void);
void vh_lock(void);
void vh_unlock(void);

/* ---- the log: vitals-http.log, at the build's level (vitals/log.h, make DEBUG=<level>) ---- */
#define VH_LOG(...) VITALS_LOG(__VA_ARGS__)
#define VH_VERBOSE(...) VITALS_VERBOSE(__VA_ARGS__)

/* The system clock, in microseconds (net.c) */
uint64_t vh_clock_us(void);

/* ---- net.c: a TCP connection, and the bytes over it ---- */
typedef struct VhSocket {
	int fd;
	volatile int aborted;
	int last_errno;
	unsigned int send_timeout_us, recv_timeout_us;
	/* The resolver, while resolving is set, for an abort to stop */
	int resolver;
	volatile int resolving;
} VhSocket;
/* host:port, resolved and connected within the timeouts: 0, or a libhttp error */
int vh_net_connect(VhSocket *socket, const char *host, unsigned short port, unsigned int resolve_timeout_us,
                   int resolve_retry, unsigned int connect_timeout_us);
/* All of data: 0, or a libhttp error */
int vh_net_send(VhSocket *socket, const void *data, size_t size);
/* Up to size bytes: how many, 0 when the server closed, or a libhttp error */
int vh_net_recv(VhSocket *socket, void *data, size_t size);
/* Ends the connection's blocking calls from another thread */
void vh_net_abort(VhSocket *socket);
void vh_net_close(VhSocket *socket);

/* ---- tls.c ---- */
typedef struct VhTls VhTls;
/* TLS 1.2 or 1.3 to host over socket, through libssl, its certificate checked as options say: 0,
 * or VH_ERROR_SSL with *ssl_error and *ssl_detail (sceHttpsGetSslError's), or another libhttp error */
int vh_tls_start(VhTls **tls, VhSocket *socket, const char *host, unsigned int options, int *ssl_error,
                 unsigned int *ssl_detail);
int vh_tls_send(VhTls *tls, const void *data, size_t size);
int vh_tls_recv(VhTls *tls, void *data, size_t size);
void vh_tls_close(VhTls *tls);
/* Whether vitals' libssl is set up (sceSslInit), so a URL rewrite may take http to https: not on
 * Sony's TLS (the Options' TLS off), as on the Vita */
int vh_tls_upgrade_ready(void);
/* What a server's certificate check found (vitals-ssl's vitalsSslGetCertificateFlags, or
 * tls_sony.c's check), and sceHttpsGetSslError's detail for it, keeping what options check */
#define VH_CERT_INVALID 0x01u
#define VH_CERT_HOSTNAME 0x02u
#define VH_CERT_EXPIRED 0x04u
#define VH_CERT_FUTURE 0x08u
#define VH_CERT_UNKNOWN_CA 0x10u
#define VH_CERT_INTERNAL 0x20u
unsigned int vh_tls_detail(unsigned int found, unsigned int options);

/* ---- tls_sony.c: TLS on Sony's libssl (the Options' TLS off), as Sony's libhttp does it ---- */
typedef struct VhSonyTls VhSonyTls;
/* As vh_tls_start */
int vh_sony_tls_start(VhSonyTls **tls, VhSocket *socket, const char *host, unsigned int options, int *ssl_error,
                      unsigned int *ssl_detail);
int vh_sony_tls_send(VhSonyTls *tls, const void *data, size_t size);
int vh_sony_tls_recv(VhSonyTls *tls, void *data, size_t size);
void vh_sony_tls_close(VhSonyTls *tls);

/* ---- redirect.c: the host redirect list, ms0:/vitals/redirects.txt (as the Vita's) ---- */
/* url as the list sends it (a URL rewrite, else a host pair): a new URL to vh_free, or NULL when
 * none applies or memory ran out. Without the lock held */
char *vh_redirect_url(const char *url);
/* Whether host is one the list sends others to. Without the lock held */
int vh_redirect_is_target(const char *host);
/* Forgets the list, read again on the next sceHttpInit's first request */
void vh_redirect_clear(void);

/* ---- http.c: the objects and the requests ---- */
int vh_http_init(void);
void vh_http_term(void);

#endif
