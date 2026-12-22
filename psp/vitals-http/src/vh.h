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
#define VH_ERROR_INVALID_PARAMETER ((int)0x80431004)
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
/* sceHttpLoadSystemCookie with less than VH_COOKIE_POOL_MIN from sceHttpInit, and
 * sceHttpSaveSystemCookie before any load */
#define VH_ERROR_POOL_TOO_SMALL ((int)0x80431077)
#define VH_ERROR_NOT_LOADED ((int)0x80431078)
#define VH_COOKIE_POOL_MIN 0x20800u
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
/* sceHttpSetMallocFunction's: the app's malloc and free in the pool's place (NULL: the pool again),
 * what the pool gave still freed into it */
void vh_pool_set_functions(void *allocate, void *release);
int vh_pool_is_app(void);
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
/* host:port, resolved and connected within the timeouts (TCP_NODELAY set when nodelay is): 0, or a
 * libhttp error */
int vh_net_connect(VhSocket *socket, const char *host, unsigned short port, unsigned int resolve_timeout_us,
                   int resolve_retry, unsigned int connect_timeout_us, int nodelay);
/* All of data: 0, or a libhttp error */
int vh_net_send(VhSocket *socket, const void *data, size_t size);
/* Up to size bytes: how many, 0 when the server closed, or a libhttp error */
int vh_net_recv(VhSocket *socket, void *data, size_t size);
/* Ends the connection's blocking calls from another thread */
void vh_net_abort(VhSocket *socket);
void vh_net_close(VhSocket *socket);
/* A kept socket about to be used again: its timeouts set, and whether it's still open (nothing
 * waiting to be read on it: an idle server's close, or bytes it shouldn't have sent). 1 or 0 */
int vh_net_reusable(VhSocket *socket);

/* ---- https.c: the app's certificates (sceHttpsInit) ---- */
typedef struct VhHttpsData {
	const char *ptr;
	unsigned int size;
} VhHttpsData;
/* sceHttpsSetSslCallback's: the detail found (0 when all passed), the server's chain as libssl
 * certificates, its own first; >= 0 accepts the server, < 0 refuses it */
typedef int (*VhSslCallback)(unsigned int detail, void *const chain[], int count, void *argument);
/* How a connection's server is checked: the HTTPS options that apply and the app's callback */
typedef struct VhHttpsCheck {
	unsigned int options;
	VhSslCallback callback;
	void *argument;
} VhHttpsCheck;
int vh_https_init(int count, const VhHttpsData *const *roots, const VhHttpsData *client, const VhHttpsData *key);
int vh_https_init_empty(void);
void vh_https_end(void);
int vh_https_ready(void);
void *const *vh_https_ca_list(int *count);
/* vitals' libssl: the app's CAs as a store, NULL without */
void *vh_https_store(void);
int vh_https_has_client(void);
/* libssl's client certificate callback */
int vh_https_client_cert(void *ssl, void **cert, void **key);

/* ---- tls.c ---- */
typedef struct VhTls VhTls;
/* TLS 1.2 or 1.3 to host over socket, through libssl, its certificate checked as check says: 0,
 * or VH_ERROR_SSL with *ssl_error and *ssl_detail (sceHttpsGetSslError's), or another libhttp error */
int vh_tls_start(VhTls **tls, VhSocket *socket, const char *host, const VhHttpsCheck *check, int *ssl_error,
                 unsigned int *ssl_detail);
/* Whether libssl is vitals' (not Sony's: the Options' TLS off) */
int vh_tls_vitals_libssl(void);
int vh_tls_send(VhTls *tls, const void *data, size_t size);
int vh_tls_recv(VhTls *tls, void *data, size_t size);
void vh_tls_close(VhTls *tls);
/* The connection now over the socket at its new place (a kept socket moves between a request and
 * its connection) */
void vh_tls_rebind(VhTls *tls, VhSocket *socket);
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
int vh_sony_tls_start(VhSonyTls **tls, VhSocket *socket, const char *host, const VhHttpsCheck *check,
                      int *ssl_error, unsigned int *ssl_detail);
int vh_sony_tls_send(VhSonyTls *tls, const void *data, size_t size);
int vh_sony_tls_recv(VhSonyTls *tls, void *data, size_t size);
void vh_sony_tls_close(VhSonyTls *tls);
void vh_sony_tls_rebind(VhSonyTls *tls, VhSocket *socket);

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
/* Whether sceHttpInit has run, and the pool the app gave it */
int vh_http_ready(void);
unsigned int vh_http_app_pool(void);

#define VH_HOST_MAX 256u
/* A URL's parts: path points into it ("" for none), and so do user and password, the user:password@
 * it may carry (lengths 0 without) */
typedef struct {
	int https;
	char host[VH_HOST_MAX];
	unsigned short port;
	const char *path;
	const char *user, *password;
	size_t user_length, password_length;
} VhUrl;
int vh_parse_url(const char *url, VhUrl *out);
/* A request's method, as sceHttpCreateRequest's: GET, POST, HEAD */
const char *vh_method_name(int method);

/* ---- store.c: Sony's files of logins and cookies (http_storage.prx's) and the time ---- */
#define VH_STORE_AUTH 0
#define VH_STORE_COOKIE 1
int vh_store_init(void);
/* Takes the store (VH_ERROR_BUSY while another is open) and starts the file anew: 0, or an error */
int vh_store_write_begin(int index);
void vh_store_record(unsigned int tag, const void *data, unsigned int length);
/* Writes the header, closes and gives the store back: 0, or an error */
int vh_store_write_end(void);
/* Takes the store: 1 with the file open at its records (vh_store_read_end after), 0 when there's
 * none or it fails its check, or VH_ERROR_BUSY */
int vh_store_read_begin(int index);
/* The next record: 1 with its tag, its first size bytes in data and its whole length, 0 at the end */
int vh_store_read_next(unsigned int *tag, void *data, unsigned int size, unsigned int *length);
void vh_store_read_end(void);
/* The time, seconds since 1970 (UTC), and as an sceRtc tick */
long long vh_time(void);
long long vh_time_from_tick(unsigned long long tick);
unsigned long long vh_tick_from_time(long long time);
void vh_md5(const void *data, size_t size, unsigned char digest[16]);

/* ---- cookie.c: the cookie store (its exports, sceHttp*Cookie*, are there too) ---- */
/* The Cookie header's value for a request (vh_free it), or NULL when no cookie goes with it. With
 * the lock not held, as all here */
char *vh_cookie_header(const char *host, const char *path, int https);
/* A Set-Cookie's value (length bytes, not NUL-terminated) from host's path: 0, or an error */
int vh_cookie_store(const char *host, const char *path, const char *text, size_t length);
/* sceHttpEnd's: the store emptied, the system's cookies no longer loaded */
void vh_cookie_end(void);

/* ---- auth.c: the logins (sceHttp*AuthList, and the 401 and 407 answers) ---- */
typedef struct VhAuthEntry VhAuthEntry;
/* Sony's two forms of the callback that asks for a login (sceHttpSetAuthInfoCallback, then
 * sceHttpSetAuthInfoCB): type 0 Basic, 1 Digest, 2 and 3 the same from a proxy; username and
 * password 256-byte buffers; save whether the login is kept (sceHttpSaveAuthList). < 0 gives up */
typedef int (*VhAuthCallback)(int request, int type, const char *realm, char *username, char *password,
                              int need_entity, unsigned char **entity, unsigned int *entity_size, int *save,
                              void *argument);
typedef int (*VhAuthCB)(int request, int type, const char *realm, char *username, char *password,
                        int need_entity, unsigned char **entity, unsigned int *entity_size, int *save);
/* Where a request is, for its login: the server's (or the proxy's, for a proxy's login) */
typedef struct {
	int request_id;
	int https;
	const char *host;
	unsigned short port;
	const char *path;   /* the URL's path, its query too */
	const char *method; /* and the request target, as sent, for Digest */
	const char *uri;
	const char *user, *password; /* the URL's own login, if it has one */
	size_t user_length, password_length;
	VhAuthCallback callback;
	void *argument;
	VhAuthCB old_callback;
} VhAuthPlace;
/* One request's login with a server or with a proxy across its sends */
typedef struct {
	VhAuthEntry *entry;
	char *header; /* the next send's Authorization (or Proxy-Authorization) value */
} VhAuthState;
/* For a send without a login of its own: the header value from the best confirmed login (vh_free
 * it), or NULL */
char *vh_auth_preemptive(int proxy, const VhAuthPlace *place);
/* A 401 (proxy 0) or 407 (proxy 1) and its response header: 1 with state->header to send again,
 * or 0 to leave the response to the app */
int vh_auth_challenge(VhAuthState *state, int proxy, const char *response_header, const VhAuthPlace *place);
/* The answer to the send state->header went with: refused (another 401 or 407) or not */
void vh_auth_answered(VhAuthState *state, int refused);
void vh_auth_release(VhAuthState *state);
int vh_auth_init(void);
void vh_auth_end(void);

/* ---- cache.c: the caches (sceHttpInitCache's, sceHttpInitExternalCache's) ---- */
#define VH_CACHE_INTERNAL 1
#define VH_CACHE_EXTERNAL 2
typedef struct VhCacheEntry VhCacheEntry;
int vh_cache_ready(int mode);
unsigned int vh_cache_default_max(int mode);
/* url's entry, pinned (vh_cache_unpin after) with the cache's generation: NULL for none */
VhCacheEntry *vh_cache_find(int mode, const char *url, unsigned int *generation);
/* Whether the cache is still the one of generation (an entry's memory still there) */
int vh_cache_alive(int mode, unsigned int generation);
void vh_cache_unpin(int mode, VhCacheEntry *entry, unsigned int generation);
/* A new entry for url's response (header, and a body of body_size bytes to write), pinned: NULL
 * when there's no room */
VhCacheEntry *vh_cache_begin(int mode, const char *url, const char *header, unsigned int header_size,
                             unsigned int body_size, unsigned int *generation);
void vh_cache_write(VhCacheEntry *entry, const void *data, unsigned int size);
/* Kept when its body was written whole; unpinned */
void vh_cache_end(int mode, VhCacheEntry *entry, unsigned int generation);
const char *vh_cache_header(VhCacheEntry *entry);
unsigned int vh_cache_header_size(VhCacheEntry *entry);
const unsigned char *vh_cache_body(VhCacheEntry *entry);
unsigned int vh_cache_body_size(VhCacheEntry *entry);
/* sceHttpEnd's: the internal cache's block goes with the pool */
void vh_cache_term(void);

#endif
