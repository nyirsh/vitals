/* The cookie store (RFC 6265, shared with the Vita's: shared/src/cookie_jar.c), Sony's API over it,
 * and its file, Sony's flash1:/net/http/cookie.dat (store.c): ../../docs/libhttp-browser.md, sections 5 and 11. The
 * requests' Cookie and Set-Cookie headers, and the callbacks around them, are http.c's */

#include "vh.h"

#include "vitals/cookie_jar.h"

#include <string.h>

/* Sony's limits: a cookie's name and value, the store's cookies and bytes; and per domain, the Vita's */
#define MAX_SIZE 4096u
#define MAX_NUM 300u
#define TOTAL_MAX_SIZE 0x14000u
#define MAX_PER_DOMAIN 50u

/* cookie.dat's records (Sony's tags); FLAGS is vitals' own, which Sony's reader passes over */
enum {
	TAG_EXPIRES = 1,
	TAG_DOMAIN = 2,
	TAG_NAME = 3,
	TAG_VALUE = 4,
	TAG_PATH = 5,
	TAG_FLAGS = 0x80,
	TAG_END = 0xFF,
};
#define FLAG_SECURE 0x01u
#define FLAG_HOST_ONLY 0x02u

static VitalsCookieJar jar = {
	.alloc = vh_alloc,
	.release = vh_free,
	.now = vh_time,
	.max_num = MAX_NUM,
	.max_per_domain = MAX_PER_DOMAIN,
	.max_size = MAX_SIZE,
	.total_max_size = TOTAL_MAX_SIZE,
};
/* sceHttpLoadSystemCookie has run (sceHttpSaveSystemCookie needs it) */
static int system_loaded;

char *vh_cookie_header(const char *host, const char *path, int https)
{
	vh_lock();
	char *header = vitals_cookie_jar_header(&jar, host, path, https);
	vh_unlock();
	return header;
}

int vh_cookie_store(const char *host, const char *path, const char *text, size_t length)
{
	vh_lock();
	int result = vitals_cookie_jar_store(&jar, host, path, text, length);
	vh_unlock();
	switch (result) {
	case VITALS_COOKIE_OK:
		return 0;
	case VITALS_COOKIE_TOO_LARGE:
		return VH_ERROR_OUT_OF_SIZE;
	case VITALS_COOKIE_NO_MEMORY:
		return VH_ERROR_OUT_OF_MEMORY;
	default:
		return VH_ERROR_INVALID_VALUE;
	}
}

void vh_cookie_end(void)
{
	vh_lock();
	vitals_cookie_jar_clear(&jar);
	system_loaded = 0;
	vh_unlock();
}

/* ---- the exports ---- */

/* The cookies for url, as a Cookie header's value, into cookie (size bytes): as Sony's, the size
 * this needs is its length and 3 (*length), and with none for url nothing is written and the answer
 * is VH_ERROR_NOT_FOUND. Sony's checks no sceHttpInit; the store needs it here */
int vh_sceHttpGetCookie(const char *url, char *cookie, unsigned int *length, unsigned int size, int secure)
{
	if (!vh_http_ready())
		return VH_ERROR_BEFORE_INIT;
	if (url == NULL)
		return VH_ERROR_INVALID_VALUE;
	VhUrl parts;
	int rc = vh_parse_url(url, &parts);
	if (rc < 0)
		return rc;
	char *header = vh_cookie_header(parts.host, parts.path, secure == 1);
	if (header == NULL)
		rc = VH_ERROR_NOT_FOUND;
	else if (cookie == NULL && length == NULL)
		rc = VH_ERROR_INVALID_VALUE;
	else {
		size_t needed = strlen(header) + 3;
		if (cookie != NULL) {
			if (needed > size) {
				rc = VH_ERROR_OUT_OF_SIZE;
				if (size != 0) {
					memcpy(cookie, header, size - 1);
					cookie[size - 1] = '\0';
				}
			} else
				strcpy(cookie, header);
		}
		if (length != NULL)
			*length = (unsigned int)needed;
	}
	vh_free(header);
	VH_VERBOSE("sceHttpGetCookie(%s, %u): 0x%08X", url, size, (unsigned)rc);
	return rc;
}

/* A Set-Cookie's value, of length bytes, as from url */
int vh_sceHttpAddCookie(const char *url, const char *cookie, unsigned int length)
{
	if (!vh_http_ready())
		return VH_ERROR_BEFORE_INIT;
	if (url == NULL || cookie == NULL)
		return VH_ERROR_INVALID_VALUE;
	VhUrl parts;
	int rc = vh_parse_url(url, &parts);
	if (rc == 0)
		rc = vh_cookie_store(parts.host, parts.path, cookie, length);
	VH_VERBOSE("sceHttpAddCookie(%s, %.*s): 0x%08X", url, (int)length, cookie, (unsigned)rc);
	return rc;
}

/* The store emptied, in memory: sceHttpSaveSystemCookie then saves it empty */
int vh_sceHttpFlushCookie(void)
{
	if (!vh_http_ready())
		return VH_ERROR_BEFORE_INIT;
	vh_lock();
	vitals_cookie_jar_clear(&jar);
	vh_unlock();
	VH_VERBOSE("sceHttpFlushCookie");
	return 0;
}

/* The store, replaced by cookie.dat's (as Sony's: no file, or one failing its check, leaves it
 * empty and answers 0) */
int vh_sceHttpLoadSystemCookie(void)
{
	if (!vh_http_ready())
		return VH_ERROR_BEFORE_INIT;
	if (vh_http_app_pool() < VH_COOKIE_POOL_MIN)
		return VH_ERROR_POOL_TOO_SMALL;
	vh_lock();
	system_loaded = 1;
	vitals_cookie_jar_clear(&jar);
	vh_unlock();
	int rc = vh_store_read_begin(VH_STORE_COOKIE);
	if (rc <= 0) {
		VH_LOG("sceHttpLoadSystemCookie: 0x%08X, none read", (unsigned)rc);
		return rc;
	}
	char *data = vh_alloc(MAX_SIZE + 1);
	if (data == NULL) {
		vh_store_read_end();
		return VH_ERROR_OUT_OF_MEMORY;
	}
	long long now = vh_time();
	unsigned int tag, length, loaded = 0;
	/* The one being read, up to its end */
	VitalsCookie *cookie = NULL;
	rc = 0;
	while (rc == 0 && vh_store_read_next(&tag, data, MAX_SIZE, &length) == 1) {
		char **field = NULL;
		if (cookie == NULL && (cookie = vh_calloc(1, sizeof(*cookie))) == NULL) {
			rc = VH_ERROR_OUT_OF_MEMORY;
			break;
		}
		switch (tag) {
		case TAG_EXPIRES:
			if (length == 8) {
				unsigned long long tick = 0;
				for (int i = 7; i >= 0; --i)
					tick = tick << 8 | (unsigned char)data[i];
				cookie->expires = tick != 0 ? vh_time_from_tick(tick) : 0;
			}
			break;
		case TAG_DOMAIN:
			field = &cookie->domain;
			break;
		case TAG_NAME:
			field = &cookie->name;
			break;
		case TAG_VALUE:
			field = &cookie->value;
			break;
		case TAG_PATH:
			field = &cookie->path;
			break;
		case TAG_FLAGS:
			/* Without vitals' own flags, a domain cookie */
			if (length == 1) {
				cookie->secure = (data[0] & FLAG_SECURE) != 0;
				cookie->host_only = (data[0] & FLAG_HOST_ONLY) != 0;
			}
			break;
		case TAG_END:
			/* Sony's wants a domain and a name or value; vitals' sends name=value, so a name */
			if (cookie->domain != NULL && cookie->domain[0] != '\0' && cookie->name != NULL && cookie->name[0] != '\0' &&
			    cookie->expires > now) {
				if (cookie->value == NULL)
					cookie->value = vh_strdup("");
				if (cookie->path == NULL)
					cookie->path = vh_strdup("/");
				if (cookie->value == NULL || cookie->path == NULL) {
					rc = VH_ERROR_OUT_OF_MEMORY;
					break;
				}
				vh_lock();
				vitals_cookie_jar_insert(&jar, cookie);
				vh_unlock();
				++loaded;
			} else
				vitals_cookie_free(&jar, cookie);
			cookie = NULL;
			break;
		default:
			break;
		}
		if (field != NULL) {
			vh_free(*field);
			if ((*field = vh_strndup(data, length < MAX_SIZE ? length : MAX_SIZE)) == NULL)
				rc = VH_ERROR_OUT_OF_MEMORY;
		}
	}
	if (cookie != NULL)
		vitals_cookie_free(&jar, cookie);
	vh_free(data);
	vh_store_read_end();
	VH_LOG("sceHttpLoadSystemCookie: %u cookies, 0x%08X", loaded, (unsigned)rc);
	return rc;
}

static void put_string(unsigned int tag, const char *text)
{
	vh_store_record(tag, text, (unsigned int)strlen(text));
}

/* The store into cookie.dat: the cookies with a date (as Sony's, the session's aren't kept), up
 * to the store's limit */
int vh_sceHttpSaveSystemCookie(void)
{
	if (!vh_http_ready())
		return VH_ERROR_BEFORE_INIT;
	if (!system_loaded)
		return VH_ERROR_NOT_LOADED;
	int rc = vh_store_write_begin(VH_STORE_COOKIE);
	if (rc < 0) {
		VH_LOG("sceHttpSaveSystemCookie: 0x%08X", (unsigned)rc);
		return rc;
	}
	long long now = vh_time();
	unsigned int saved = 0, bytes = 0;
	vh_lock();
	for (const VitalsCookie *cookie = jar.first; cookie != NULL; cookie = cookie->next) {
		if (cookie->expires == 0 || vitals_cookie_expired(cookie, now))
			continue;
		unsigned int size = 3 + 8 + 3 + (unsigned int)strlen(cookie->domain) + 3 + (unsigned int)strlen(cookie->name) +
		                    3 + (unsigned int)strlen(cookie->value) + 3 + (unsigned int)strlen(cookie->path) + 3 + 1 + 3;
		if (bytes + size > TOTAL_MAX_SIZE)
			continue;
		bytes += size;
		unsigned long long tick = vh_tick_from_time(cookie->expires);
		unsigned char expires[8], flags = (unsigned char)((cookie->secure ? FLAG_SECURE : 0) |
		                                                  (cookie->host_only ? FLAG_HOST_ONLY : 0));
		for (int i = 0; i < 8; ++i)
			expires[i] = (unsigned char)(tick >> (8 * i));
		vh_store_record(TAG_EXPIRES, expires, sizeof(expires));
		put_string(TAG_DOMAIN, cookie->domain);
		put_string(TAG_NAME, cookie->name);
		put_string(TAG_VALUE, cookie->value);
		put_string(TAG_PATH, cookie->path);
		vh_store_record(TAG_FLAGS, &flags, 1);
		vh_store_record(TAG_END, NULL, 0);
		++saved;
	}
	vh_unlock();
	rc = vh_store_write_end();
	VH_LOG("sceHttpSaveSystemCookie: %u cookies, 0x%08X", saved, (unsigned)rc);
	return rc;
}
