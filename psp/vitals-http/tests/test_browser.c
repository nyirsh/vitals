/* The browser's side of vitals-http on the host: cookies (cookie.c), logins (auth.c), the caches
 * (cache.c) and the files of both stores (store.c), the PSP's calls under them stood in for here
 * (stubs/). make test, from psp/ */

#include "vh.h"
#include "psp_stub.h"

#include "vitals/md5.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- what the PSP and http.c give ---- */

void *vh_alloc(size_t size) { return malloc(size != 0 ? size : 1); }
void *vh_calloc(size_t count, size_t size) { return calloc(count, size); }
void vh_free(void *pointer) { free(pointer); }
char *vh_strdup(const char *text) { return strdup(text); }
char *vh_strndup(const char *text, size_t length) { return strndup(text, length); }
void vh_lock(void) {}
void vh_unlock(void) {}
void vh_pool_stats(unsigned int *size, unsigned int *used, unsigned int *peak)
{
	*size = 188416;
	*used = *peak = 0;
}
int vh_http_ready(void) { return 1; }
unsigned int vh_http_app_pool(void) { return 153600; }

int vh_parse_url(const char *url, VhUrl *out)
{
	memset(out, 0, sizeof(*out));
	const char *at = url;
	if (strncmp(at, "https://", 8) == 0)
		out->https = 1, at += 8;
	else if (strncmp(at, "http://", 7) == 0)
		at += 7;
	else
		return VH_ERROR_INVALID_URL;
	size_t length = strcspn(at, "/:?#");
	memcpy(out->host, at, length);
	out->port = out->https ? 443 : 80;
	out->path = at + strcspn(at, "/?#");
	return 0;
}

const char *vh_method_name(int method) { return method == 1 ? "POST" : method == 2 ? "HEAD" : "GET"; }

int sceKernelUtilsMd5Digest(u8 *data, u32 size, u8 *digest)
{
	VitalsMd5 md5;
	vitals_md5_init(&md5);
	vitals_md5_update(&md5, data, size);
	vitals_md5_finish(&md5, digest);
	return 0;
}
int sceKernelUtilsMd5BlockInit(SceKernelUtilsMd5Context *context)
{
	vitals_md5_init((VitalsMd5 *)context);
	return 0;
}
int sceKernelUtilsMd5BlockUpdate(SceKernelUtilsMd5Context *context, u8 *data, u32 size)
{
	vitals_md5_update((VitalsMd5 *)context, data, size);
	return 0;
}
int sceKernelUtilsMd5BlockResult(SceKernelUtilsMd5Context *context, u8 *digest)
{
	vitals_md5_finish((VitalsMd5 *)context, digest);
	return 0;
}

/* RFC 2617's example cnonce */
u32 sceKernelGetSystemTimeLow(void) { return 0x0a4f113bu; }

static int sema_count = 1;
SceUID sceKernelCreateSema(const char *name, unsigned int attributes, int initial, int max, void *options)
{
	(void)name, (void)attributes, (void)max, (void)options;
	sema_count = initial;
	return 1;
}
int sceKernelPollSema(SceUID sema, int count)
{
	(void)sema;
	if (sema_count < count)
		return -1;
	sema_count -= count;
	return 0;
}
int sceKernelSignalSema(SceUID sema, int count)
{
	(void)sema;
	sema_count += count;
	return 0;
}

/* The clock: 2026-12-21 12:00 UTC, as an sceRtc tick */
static long long now = 1797854400;
int sceRtcGetCurrentTick(u64 *tick)
{
	*tick = (u64)(now + 62135596800ll) * 1000000ull;
	return 0;
}

/* http_storage.prx's two files, in memory */
typedef struct {
	unsigned char data[65536];
	unsigned int size, at;
	int exists, open;
} File;
static File files[2];

int sceHttpStorageOpen(int index, int flags, int mode)
{
	(void)mode;
	File *file = &files[index];
	if (flags & 0x400) {
		file->size = 0;
		file->exists = 1;
	}
	if (!file->exists)
		return (int)0x80010002;
	file->open = 1;
	file->at = 0;
	return 0;
}
int sceHttpStorageClose(int index)
{
	files[index].open = 0;
	return 0;
}
int sceHttpStorageRead(int index, void *data, unsigned int size)
{
	File *file = &files[index];
	unsigned int count = size < file->size - file->at ? size : file->size - file->at;
	memcpy(data, file->data + file->at, count);
	file->at += count;
	return (int)count;
}
int sceHttpStorageWrite(int index, const void *data, unsigned int size)
{
	File *file = &files[index];
	memcpy(file->data + file->at, data, size);
	file->at += size;
	if (file->at > file->size)
		file->size = file->at;
	return (int)size;
}
SceOff sceHttpStorageLseek(int index, SceOff offset, int whence)
{
	(void)whence;
	files[index].at = (unsigned int)offset;
	return offset;
}
int sceHttpStorageGetstat(int index, SceIoStat *stat)
{
	if (!files[index].exists)
		return (int)0x80010002;
	stat->st_size = files[index].size;
	return 0;
}

/* libssl's, for https.c: a certificate is a copy of its DER, behind its size */
static int x509_live;
void *d2i_X509(void **out, const unsigned char **data, long length)
{
	(void)out;
	if (length < 2 || (*data)[0] != 0x30)
		return NULL;
	unsigned char *copy = malloc((size_t)length + sizeof(long));
	memcpy(copy, &length, sizeof(long));
	memcpy(copy + sizeof(long), *data, (size_t)length);
	*data += length;
	++x509_live;
	return copy;
}
void X509_free(void *cert)
{
	--x509_live;
	free(cert);
}
void *X509_get_issuer_name(void *cert) { return cert; }
int X509_NAME_cmp(const void *a, const void *b) { return a != b; }
void *d2i_PrivateKey(int type, void **out, const unsigned char **data, long length)
{
	(void)type, (void)out, (void)data, (void)length;
	return NULL;
}
void *PEM_ASN1_read_bio(void *d2i, const char *name, void *bio, void **out, void *callback, void *argument)
{
	(void)d2i, (void)name, (void)bio, (void)out, (void)callback, (void)argument;
	return NULL;
}
void EVP_PKEY_free(void *key) { (void)key; }
void *BIO_new_memory(void) { return NULL; }
int BIO_printf(void *bio, const char *format, ...)
{
	(void)bio, (void)format;
	return 0;
}
int BIO_free(void *bio)
{
	(void)bio;
	return 1;
}
int SSL_get_client_CA_count(void *ssl)
{
	(void)ssl;
	return 0;
}
void *SSL_get_client_CA(void *ssl, int index)
{
	(void)ssl, (void)index;
	return NULL;
}
static int store_live, store_added;
void *vitalsSslStoreNew(void)
{
	++store_live;
	return &store_live;
}
int vitalsSslStoreAdd(void *store, const void *data, size_t size)
{
	(void)store, (void)data, (void)size;
	++store_added;
	return 0;
}
void vitalsSslStoreRelease(void *store)
{
	(void)store;
	--store_live;
}
int vh_tls_vitals_libssl(void) { return 1; }

/* ---- the exports under test (cookie.c, auth.c, cache.c) ---- */
int vh_sceHttpGetCookie(const char *url, char *cookie, unsigned int *length, unsigned int size, int secure);
int vh_sceHttpAddCookie(const char *url, const char *cookie, unsigned int length);
int vh_sceHttpFlushCookie(void);
int vh_sceHttpLoadSystemCookie(void);
int vh_sceHttpSaveSystemCookie(void);
int vh_sceHttpLoadAuthList(void);
int vh_sceHttpSaveAuthList(void);
int vh_sceHttpFlushAuthList(void);
int vh_sceHttpInitExternalCache(void *memory, unsigned int size);
int vh_sceHttpEndExternalCache(void);
int vh_sceHttpFlushExternalCache(void);
int vh_sceHttpInitCache(unsigned int size);
int vh_sceHttpEndCache(void);

static int store(const char *host, const char *path, const char *text)
{
	return vh_cookie_store(host, path, text, strlen(text));
}

static int failures;
#define CHECK(condition)                                                                                  \
	do {                                                                                                  \
		if (!(condition)) {                                                                               \
			fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition);                               \
			++failures;                                                                                   \
		}                                                                                                 \
	} while (0)

static void test_cookies(void)
{
	char buffer[256];
	unsigned int length = 0;
	/* None: not found, nothing written */
	length = 77;
	CHECK(vh_sceHttpGetCookie("http://example.com/", buffer, &length, sizeof(buffer), 0) == VH_ERROR_NOT_FOUND);
	CHECK(length == 77);
	CHECK(store("example.com", "/a/b", "sid=1; Path=/; Max-Age=3600") == 0);
	CHECK(store("www.example.com", "/", "lang=en; Domain=.example.com; Expires=Wed, 21 Dec 2033 07:28:00 GMT") == 0);
	CHECK(store("example.com", "/", "token=x; Secure; Max-Age=60") == 0);
	/* Another site's domain: refused */
	CHECK(store("example.com", "/", "evil=1; Domain=other.org") == VH_ERROR_INVALID_VALUE);
	char *header = vh_cookie_header("example.com", "/page", 0);
	CHECK(header != NULL && strcmp(header, "sid=1; lang=en") == 0);
	free(header);
	header = vh_cookie_header("www.example.com", "/", 1);
	/* sid is the host's own; token too, and over https only */
	CHECK(header != NULL && strcmp(header, "lang=en") == 0);
	free(header);
	header = vh_cookie_header("example.com", "/", 1);
	CHECK(header != NULL && strcmp(header, "sid=1; lang=en; token=x") == 0);
	free(header);
	/* Sony's size: the length and 3, so a second call of that size fits */
	CHECK(vh_sceHttpGetCookie("http://example.com/", NULL, &length, 0, 0) == 0);
	CHECK(length == strlen("sid=1; lang=en") + 3);
	CHECK(vh_sceHttpGetCookie("http://example.com/", buffer, NULL, length, 0) == 0);
	CHECK(strcmp(buffer, "sid=1; lang=en") == 0);
	CHECK(vh_sceHttpGetCookie("http://example.com/", buffer, NULL, length - 1, 0) == VH_ERROR_OUT_OF_SIZE);
	CHECK(vh_sceHttpGetCookie("http://example.com/", NULL, NULL, 0, 0) == VH_ERROR_INVALID_VALUE);
	CHECK(vh_sceHttpAddCookie("http://example.com/", "added=yes; Max-Age=10", 9) == 0);
	header = vh_cookie_header("example.com", "/", 0);
	CHECK(header != NULL && strstr(header, "added=yes") != NULL);
	free(header);

	/* Saved before a load: refused, as Sony's */
	CHECK(vh_sceHttpSaveSystemCookie() == VH_ERROR_NOT_LOADED);
	CHECK(vh_sceHttpLoadSystemCookie() == 0); /* none yet: empty */
	header = vh_cookie_header("example.com", "/", 1);
	CHECK(header == NULL);
	CHECK(store("example.com", "/", "keep=1; Max-Age=86400") == 0);
	CHECK(store("www.example.com", "/", "wide=2; Domain=example.com; Max-Age=86400; Secure") == 0);
	CHECK(store("example.com", "/", "session=3") == 0);
	CHECK(vh_sceHttpSaveSystemCookie() == 0);
	CHECK(files[VH_STORE_COOKIE].size > 20);
	/* Its header: the length, then the body's MD5 */
	unsigned int body = files[1].data[0] | files[1].data[1] << 8 | files[1].data[2] << 16 | (unsigned)files[1].data[3] << 24;
	CHECK(body == files[1].size - 20);
	unsigned char digest[16];
	sceKernelUtilsMd5Digest(files[1].data + 20, body, digest);
	CHECK(memcmp(digest, files[1].data + 4, 16) == 0);
	CHECK(vh_sceHttpLoadSystemCookie() == 0);
	header = vh_cookie_header("example.com", "/", 1);
	/* The session's cookie isn't kept; the others come back as they were */
	CHECK(header != NULL && strcmp(header, "keep=1; wide=2") == 0);
	free(header);
	header = vh_cookie_header("sub.example.com", "/", 1);
	CHECK(header != NULL && strcmp(header, "wide=2") == 0);
	free(header);
	header = vh_cookie_header("example.com", "/", 0);
	CHECK(header != NULL && strcmp(header, "keep=1") == 0);
	free(header);
	/* Expired by the next load */
	now += 2 * 86400;
	CHECK(vh_sceHttpLoadSystemCookie() == 0);
	CHECK(vh_cookie_header("example.com", "/", 1) == NULL);
	now -= 2 * 86400;
	/* Flushed, then saved empty: the empty store is 20 bytes */
	CHECK(vh_sceHttpFlushCookie() == 0);
	CHECK(vh_sceHttpSaveSystemCookie() == 0);
	CHECK(files[1].size == 20);
	static const unsigned char empty_md5[16] = {0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04,
	                                            0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8, 0x42, 0x7e};
	CHECK(memcmp(files[1].data + 4, empty_md5, 16) == 0);
	/* A file failing its check: an empty store, and 0 */
	CHECK(store("example.com", "/", "keep=1; Max-Age=86400") == 0);
	CHECK(vh_sceHttpSaveSystemCookie() == 0);
	files[1].data[25] ^= 1;
	CHECK(vh_sceHttpLoadSystemCookie() == 0);
	CHECK(vh_cookie_header("example.com", "/", 1) == NULL);
	vh_cookie_end();
}

static const char *callback_user = "Mufasa", *callback_password = "Circle Of Life";
static int callback_calls, callback_save = 1;

static int ask(int request, int type, const char *realm, char *user, char *password, int need_entity,
               unsigned char **entity, unsigned int *entity_size, int *save, void *argument)
{
	(void)request, (void)type, (void)realm, (void)need_entity, (void)entity, (void)entity_size;
	CHECK(argument == (void *)&callback_calls);
	++callback_calls;
	if (callback_user == NULL)
		return -1;
	strcpy(user, callback_user);
	strcpy(password, callback_password);
	*save = callback_save;
	return 0;
}

static void test_logins(void)
{
	CHECK(vh_auth_init() == 0);
	VhAuthPlace place = {7, 0, "www.nowhere.org", 80, "/dir/index.html", "GET", "/dir/index.html", NULL, NULL, 0, 0,
	                     ask, &callback_calls, NULL};
	VhAuthState state = {NULL, NULL};
	/* RFC 2617's example: its response, with its cnonce */
	const char *challenge = "HTTP/1.1 401 Unauthorized\r\n"
	                        "WWW-Authenticate: Digest realm=\"testrealm@host.com\", qop=\"auth,auth-int\", "
	                        "nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"\r\n\r\n";
	CHECK(vh_auth_challenge(&state, 0, challenge, &place) == 1);
	CHECK(callback_calls == 1);
	CHECK(state.header != NULL && strstr(state.header, "response=\"6629fae49393a05397450978507c4ef1\"") != NULL);
	CHECK(state.header != NULL && strstr(state.header, "qop=auth, nc=00000001, cnonce=\"0a4f113b\"") != NULL);
	CHECK(state.header != NULL && strstr(state.header, "opaque=\"5ccc069c403ebaf9f0171e9517f40e41\"") != NULL);
	vh_auth_answered(&state, 0);
	/* Confirmed: sent first on the next request below its folder, its count moved on */
	VhAuthPlace below = place;
	below.path = below.uri = "/dir/other.html";
	char *first = vh_auth_preemptive(0, &below);
	CHECK(first != NULL && strstr(first, "nc=00000002") != NULL);
	free(first);
	VhAuthPlace outside = place;
	outside.path = outside.uri = "/elsewhere/";
	CHECK(vh_auth_preemptive(0, &outside) == NULL);
	/* The same challenge again: the confirmed login, without asking */
	CHECK(vh_auth_challenge(&state, 0, challenge, &place) == 1);
	CHECK(callback_calls == 1);
	vh_auth_answered(&state, 1);
	/* Refused once: asked again, with it filled in */
	CHECK(vh_auth_challenge(&state, 0, challenge, &place) == 1);
	CHECK(callback_calls == 2);
	vh_auth_release(&state);

	/* Basic, and Digest chosen from a line offering both */
	VhAuthPlace basic = {8, 1, "secure.example.com", 443, "/", "GET", "/", NULL, NULL, 0, 0, ask, &callback_calls, NULL};
	callback_user = "Aladdin";
	callback_password = "open sesame";
	CHECK(vh_auth_challenge(&state, 0, "HTTP/1.1 401 x\r\nWWW-Authenticate: Basic realm=\"WallyWorld\"\r\n\r\n", &basic) == 1);
	CHECK(state.header != NULL && strcmp(state.header, "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==") == 0);
	vh_auth_answered(&state, 0);
	CHECK(vh_auth_challenge(&state, 0,
	                        "HTTP/1.1 401 x\r\nWWW-Authenticate: Basic realm=\"b\", Digest realm=\"d\", nonce=\"n1\"\r\n\r\n",
	                        &basic) == 1);
	CHECK(state.header != NULL && strncmp(state.header, "Digest ", 7) == 0 && strstr(state.header, "realm=\"d\"") != NULL);
	vh_auth_release(&state);
	/* The app gives up: the 401 stays */
	callback_user = NULL;
	CHECK(vh_auth_challenge(&state, 0, "HTTP/1.1 401 x\r\nWWW-Authenticate: Basic realm=\"other\"\r\n\r\n", &basic) == 0);
	CHECK(state.header == NULL && state.entry == NULL);
	/* A URL's own login, without asking */
	VhAuthPlace with_login = basic;
	with_login.user = "u";
	with_login.user_length = 1;
	with_login.password = "p";
	with_login.password_length = 1;
	int calls = callback_calls;
	CHECK(vh_auth_challenge(&state, 0, "HTTP/1.1 401 x\r\nWWW-Authenticate: Basic realm=\"r\"\r\n\r\n", &with_login) == 1);
	CHECK(callback_calls == calls && state.header != NULL && strcmp(state.header, "Basic dTpw") == 0);
	vh_auth_answered(&state, 0);

	/* The list saved and loaded: unconfirmed, the callback's buffers filled from it */
	CHECK(vh_sceHttpSaveAuthList() == 0);
	CHECK(files[VH_STORE_AUTH].size > 20);
	CHECK(vh_sceHttpFlushAuthList() == 0);
	CHECK(vh_auth_preemptive(0, &basic) == NULL);
	CHECK(vh_sceHttpLoadAuthList() == 0);
	/* Unconfirmed: not sent first */
	CHECK(vh_auth_preemptive(0, &basic) == NULL);
	callback_user = "Aladdin";
	calls = callback_calls;
	CHECK(vh_auth_challenge(&state, 0, "HTTP/1.1 401 x\r\nWWW-Authenticate: Basic realm=\"WallyWorld\"\r\n\r\n", &basic) == 1);
	CHECK(callback_calls == calls + 1);
	vh_auth_answered(&state, 0);
	first = vh_auth_preemptive(0, &basic);
	CHECK(first != NULL && strcmp(first, "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==") == 0);
	free(first);
	vh_auth_end();
}

static void test_cache(void)
{
	static unsigned char memory[8192];
	unsigned int generation, other;
	CHECK(vh_cache_find(VH_CACHE_EXTERNAL, "http://a/", &generation) == NULL);
	CHECK(vh_sceHttpInitExternalCache(memory, sizeof(memory)) == 0);
	CHECK(vh_sceHttpInitExternalCache(memory, sizeof(memory)) == VH_ERROR_ALREADY_INITED);
	const char *header = "HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\n";
	char body[2000];
	memset(body, 'x', sizeof(body));
	/* Three of 2000 bytes fit; the fourth takes the least used one's place */
	const char *urls[] = {"http://a/1", "http://a/2", "http://a/3", "http://a/4"};
	for (int i = 0; i < 4; ++i) {
		VhCacheEntry *entry = vh_cache_begin(VH_CACHE_EXTERNAL, urls[i], header, (unsigned)strlen(header), sizeof(body),
		                                     &generation);
		CHECK(entry != NULL);
		if (entry == NULL)
			continue;
		body[0] = (char)('0' + i);
		vh_cache_write(entry, body, 1000);
		vh_cache_write(entry, body + 1000, 1000);
		vh_cache_end(VH_CACHE_EXTERNAL, entry, generation);
		if (i == 1) {
			/* 1 used after 2: 2 goes first */
			VhCacheEntry *hit = vh_cache_find(VH_CACHE_EXTERNAL, urls[0], &other);
			CHECK(hit != NULL);
			if (hit != NULL)
				vh_cache_unpin(VH_CACHE_EXTERNAL, hit, other);
		}
	}
	VhCacheEntry *hit = vh_cache_find(VH_CACHE_EXTERNAL, urls[3], &generation);
	CHECK(hit != NULL && vh_cache_body_size(hit) == 2000 && vh_cache_body(hit)[0] == '3');
	CHECK(hit != NULL && strcmp(vh_cache_header(hit), header) == 0);
	/* Pinned, it outlives a flush until it's given back */
	CHECK(vh_sceHttpFlushExternalCache() == 0);
	CHECK(vh_cache_find(VH_CACHE_EXTERNAL, urls[3], &other) == NULL);
	CHECK(vh_cache_alive(VH_CACHE_EXTERNAL, generation));
	if (hit != NULL)
		vh_cache_unpin(VH_CACHE_EXTERNAL, hit, generation);
	/* A body not read whole isn't kept */
	VhCacheEntry *entry = vh_cache_begin(VH_CACHE_EXTERNAL, urls[0], header, (unsigned)strlen(header), sizeof(body),
	                                     &generation);
	CHECK(entry != NULL);
	if (entry != NULL) {
		vh_cache_write(entry, body, 10);
		vh_cache_end(VH_CACHE_EXTERNAL, entry, generation);
	}
	CHECK(vh_cache_find(VH_CACHE_EXTERNAL, urls[0], &other) == NULL);
	/* Too large for it: not kept */
	CHECK(vh_cache_begin(VH_CACHE_EXTERNAL, urls[0], header, (unsigned)strlen(header), 9000, &generation) == NULL);
	CHECK(vh_sceHttpEndExternalCache() == 0);
	CHECK(!vh_cache_alive(VH_CACHE_EXTERNAL, generation));
	CHECK(vh_sceHttpEndExternalCache() == VH_ERROR_BEFORE_INIT);
	/* The internal one: a block of the pool, at most a quarter of it */
	CHECK(vh_sceHttpInitCache(0x14000) == 0);
	entry = vh_cache_begin(VH_CACHE_INTERNAL, urls[0], header, (unsigned)strlen(header), sizeof(body), &generation);
	CHECK(entry != NULL);
	if (entry != NULL) {
		vh_cache_write(entry, body, sizeof(body));
		vh_cache_end(VH_CACHE_INTERNAL, entry, generation);
	}
	hit = vh_cache_find(VH_CACHE_INTERNAL, urls[0], &generation);
	CHECK(hit != NULL);
	if (hit != NULL)
		vh_cache_unpin(VH_CACHE_INTERNAL, hit, generation);
	/* Its block given back with it */
	CHECK(vh_sceHttpEndCache() == 0);
}

static void test_https(void)
{
	/* DER 30 03 02 01 05 (SEQUENCE { INTEGER 5 }) in PEM, a second block after it, CRLF lines */
	static const char two[] = "-----BEGIN CERTIFICATE-----\r\nMAMCAQU=\r\n-----END CERTIFICATE-----\r\n"
	                          "-----BEGIN CERTIFICATE-----\nMAMCAQY=\n-----END CERTIFICATE-----\n";
	static const char bad[] = "-----BEGIN CERTIFICATE-----\nMA*CAQU=\n-----END CERTIFICATE-----\n";
	static const char none[] = "MAMCAQU=";
	VhHttpsData first = {two, sizeof(two) - 1}, broken = {bad, sizeof(bad) - 1}, plain = {none, sizeof(none) - 1};
	const VhHttpsData *roots[] = {&first, &first};
	CHECK(!vh_https_ready());
	CHECK(vh_https_init(2, roots, &first, &first) == 0);
	CHECK(vh_https_ready());
	CHECK(vh_https_init(2, roots, NULL, NULL) == VH_ERROR_ALREADY_INITED);
	int count = 0;
	void *const *list = vh_https_ca_list(&count);
	CHECK(count == 2 && list != NULL && x509_live == 2);
	/* The first block only: INTEGER 5 */
	if (list != NULL && list[0] != NULL) {
		long length;
		memcpy(&length, list[0], sizeof(long));
		const unsigned char *der = (const unsigned char *)list[0] + sizeof(long);
		CHECK(length == 5 && der[0] == 0x30 && der[4] == 5);
	}
	CHECK(store_live == 1 && store_added == 2 && vh_https_store() != NULL && vh_https_has_client());
	/* Its client certificate: unread without a key the libssl stand-in reads */
	void *cert, *key;
	CHECK(vh_https_client_cert(NULL, &cert, &key) == 0 && cert == NULL && key == NULL);
	CHECK(x509_live == 2);
	vh_https_end();
	CHECK(!vh_https_ready() && x509_live == 0 && store_live == 0 && vh_https_store() == NULL);
	/* A bad block, or none: refused, and nothing kept */
	const VhHttpsData *bad_roots[] = {&first, &broken};
	CHECK(vh_https_init(2, bad_roots, NULL, NULL) == VH_ERROR_SSL);
	CHECK(!vh_https_ready() && x509_live == 0 && store_live == 0);
	const VhHttpsData *plain_roots[] = {&plain};
	CHECK(vh_https_init(1, plain_roots, NULL, NULL) == VH_ERROR_SSL);
	CHECK(vh_https_init(0, NULL, &broken, NULL) == VH_ERROR_SSL);
	CHECK(!vh_https_ready());
	/* None at all */
	CHECK(vh_https_init(0, NULL, NULL, NULL) == 0 && vh_https_ca_list(&count) == NULL && count == 0);
	CHECK(!vh_https_has_client());
	vh_https_end();
}

int main(void)
{
	CHECK(vh_store_init() == 0);
	test_cookies();
	test_logins();
	test_cache();
	test_https();
	if (failures != 0) {
		fprintf(stderr, "browser: %d failing\n", failures);
		return 1;
	}
	puts("browser: PASS");
	return 0;
}
