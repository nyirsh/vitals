/* The cookie store (RFC 6265, as the Vita's), Sony's API over it, and its file, Sony's
 * flash1:/net/http/cookie.dat (store.c): ../../docs/libhttp-browser.md, sections 5 and 11. The
 * requests' Cookie and Set-Cookie headers, and the callbacks around them, are http.c's */

#include "vh.h"

#include <string.h>
#include <strings.h>

typedef struct Cookie {
	struct Cookie *next;
	char *name, *value, *domain, *path;
	int host_only, secure;
	/* Seconds since 1970 it expires at; 0 when it lasts until sceHttpEnd (not saved) */
	long long expires;
} Cookie;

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

static Cookie *cookies;
static unsigned int count, total_size;
/* sceHttpLoadSystemCookie has run (sceHttpSaveSystemCookie needs it) */
static int system_loaded;

static char lower(char c)
{
	return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

static int same_nocase(const char *a, const char *b)
{
	return strlen(a) == strlen(b) && strcasecmp(a, b) == 0;
}

static unsigned int cookie_size(const Cookie *cookie)
{
	return (unsigned int)(strlen(cookie->name) + strlen(cookie->value));
}

static void free_cookie(Cookie *cookie)
{
	vh_free(cookie->name);
	vh_free(cookie->value);
	vh_free(cookie->domain);
	vh_free(cookie->path);
	vh_free(cookie);
}

static void remove_at(Cookie **link)
{
	Cookie *cookie = *link;
	*link = cookie->next;
	--count;
	total_size -= cookie_size(cookie);
	free_cookie(cookie);
}

static void clear(void)
{
	while (cookies != NULL)
		remove_at(&cookies);
}

static int is_ip_address(const char *host)
{
	if (host[0] == '[')
		return 1;
	for (; *host != '\0'; ++host)
		if (!((*host >= '0' && *host <= '9') || *host == '.'))
			return 0;
	return 1;
}

/* RFC 6265, 5.1.3 */
static int domain_match(const char *host, const char *domain)
{
	size_t host_length = strlen(host), domain_length = strlen(domain);
	if (host_length == domain_length)
		return strcasecmp(host, domain) == 0;
	return host_length > domain_length && host[host_length - domain_length - 1] == '.' &&
	       strcasecmp(host + host_length - domain_length, domain) == 0 && !is_ip_address(host);
}

/* The path part of a request target, without its query */
static size_t path_length(const char *path)
{
	size_t length = 0;
	while (path[length] != '\0' && path[length] != '?' && path[length] != '#')
		++length;
	return length;
}

/* RFC 6265, 5.1.4 */
static int path_match(const char *request_path, const char *cookie_path)
{
	size_t length = path_length(request_path), cookie_length = strlen(cookie_path);
	if (length == 0) {
		request_path = "/";
		length = 1;
	}
	if (cookie_length > length || memcmp(request_path, cookie_path, cookie_length) != 0)
		return 0;
	return cookie_length == length || cookie_path[cookie_length - 1] == '/' || request_path[cookie_length] == '/';
}

static int expired(const Cookie *cookie, long long now)
{
	return cookie->expires != 0 && cookie->expires <= now;
}

static void drop_expired(long long now)
{
	for (Cookie **link = &cookies; *link != NULL;) {
		if (expired(*link, now))
			remove_at(link);
		else
			link = &(*link)->next;
	}
}

char *vh_cookie_header(const char *host, const char *path, int https)
{
	long long now = vh_time();
	size_t size = 0;
	char *header = NULL;

	vh_lock();
	drop_expired(now);
	/* Measured first, then written */
	for (int pass = 0; pass < 2; ++pass) {
		if (pass == 1 && (size == 0 || (header = vh_alloc(size + 1)) == NULL))
			break;
		size_t at = 0;
		for (const Cookie *cookie = cookies; cookie != NULL; cookie = cookie->next) {
			int host_matches = cookie->host_only ? same_nocase(host, cookie->domain) : domain_match(host, cookie->domain);
			if (!host_matches || !path_match(path, cookie->path) || (cookie->secure && !https))
				continue;
			size_t name_length = strlen(cookie->name), value_length = strlen(cookie->value);
			size_t start = at != 0 ? at + 2 : 0;
			if (header != NULL) {
				if (at != 0)
					memcpy(header + at, "; ", 2);
				memcpy(header + start, cookie->name, name_length);
				header[start + name_length] = '=';
				memcpy(header + start + name_length + 1, cookie->value, value_length);
			}
			at = start + name_length + 1 + value_length;
		}
		if (header != NULL)
			header[at] = '\0';
		size = at;
	}
	vh_unlock();
	return header;
}

/* ---- Set-Cookie ---- */

static const char *trim(const char *start, const char *end, const char **trimmed_end)
{
	while (start < end && (*start == ' ' || *start == '\t'))
		++start;
	while (end > start && (end[-1] == ' ' || end[-1] == '\t'))
		--end;
	*trimmed_end = end;
	return start;
}

static long long days_from_civil(long long year, unsigned int month, unsigned int day)
{
	year -= month <= 2;
	long long era = (year >= 0 ? year : year - 399) / 400;
	unsigned int year_of_era = (unsigned int)(year - era * 400);
	unsigned int day_of_year = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
	unsigned int day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
	return era * 146097 + (long long)day_of_era - 719468;
}

/* An HTTP date, in any of its forms (RFC 6265, 5.1.1): seconds since 1970, or -1 */
static long long parse_date(const char *text, size_t length)
{
	static const char months[] = "janfebmaraprmayjunjulaugsepoctnovdec";
	int day = -1, month = -1, year = -1, hour = -1, minute = 0, second = 0;
	size_t at = 0;

	while (at < length) {
		while (at < length && (text[at] == ' ' || text[at] == ',' || text[at] == '-' || text[at] == '\t'))
			++at;
		size_t start = at;
		while (at < length && text[at] != ' ' && text[at] != ',' && text[at] != '-' && text[at] != '\t')
			++at;
		size_t token = at - start;
		if (token == 0)
			break;
		const char *t = text + start;
		if (memchr(t, ':', token) != NULL && hour < 0) {
			int parts[3] = {0, 0, 0}, part = 0;
			for (size_t i = 0; i < token && part < 3; ++i) {
				if (t[i] == ':')
					++part;
				else if (t[i] >= '0' && t[i] <= '9')
					parts[part] = parts[part] * 10 + (t[i] - '0');
				else
					return -1;
			}
			hour = parts[0], minute = parts[1], second = parts[2];
		} else if (t[0] >= '0' && t[0] <= '9') {
			int number = 0;
			for (size_t i = 0; i < token && t[i] >= '0' && t[i] <= '9'; ++i)
				number = number * 10 + (t[i] - '0');
			if (day < 0 && token <= 2)
				day = number;
			else if (year < 0)
				year = token <= 2 ? (number >= 70 ? 1900 + number : 2000 + number) : number;
		} else if (month < 0 && token >= 3) {
			for (int m = 0; m < 12; ++m)
				if (lower(t[0]) == months[m * 3] && lower(t[1]) == months[m * 3 + 1] && lower(t[2]) == months[m * 3 + 2])
					month = m + 1;
		}
	}
	if (day < 1 || day > 31 || month < 1 || year < 1601 || hour < 0 || hour > 23 || minute > 59 || second > 59)
		return -1;
	return days_from_civil(year, (unsigned int)month, (unsigned int)day) * 86400 + hour * 3600 + minute * 60 + second;
}

/* The default path of a cookie (RFC 6265, 5.1.4): the request path up to its last '/' */
static char *default_path(const char *request_path)
{
	size_t length = path_length(request_path), last = 0;
	for (size_t i = 0; i < length; ++i)
		if (request_path[i] == '/')
			last = i;
	if (length == 0 || request_path[0] != '/' || last == 0)
		return vh_strdup("/");
	return vh_strndup(request_path, last);
}

/* Puts a cookie in the store (the lock held), in place of the one with its name, domain and path,
 * and drops the oldest ones over the limits */
static void insert(Cookie *cookie)
{
	Cookie **link = &cookies, **tail;
	while (*link != NULL) {
		Cookie *other = *link;
		if (strcmp(other->name, cookie->name) == 0 && strcmp(other->path, cookie->path) == 0 &&
		    same_nocase(other->domain, cookie->domain))
			remove_at(link);
		else
			link = &other->next;
	}
	if (expired(cookie, vh_time())) {
		free_cookie(cookie);
		return;
	}
	for (tail = &cookies; *tail != NULL; tail = &(*tail)->next) {
	}
	*tail = cookie;
	cookie->next = NULL;
	++count;
	total_size += cookie_size(cookie);

	unsigned int same_domain = 0;
	for (const Cookie *other = cookies; other != NULL; other = other->next)
		if (strcmp(other->domain, cookie->domain) == 0)
			++same_domain;
	for (link = &cookies; same_domain > MAX_PER_DOMAIN && *link != cookie;) {
		if (strcmp((*link)->domain, cookie->domain) == 0) {
			remove_at(link);
			--same_domain;
		} else
			link = &(*link)->next;
	}
	while ((count > MAX_NUM || total_size > TOTAL_MAX_SIZE) && cookies != cookie)
		remove_at(&cookies);
}

static Cookie *new_cookie(const char *name, size_t name_length, const char *value, size_t value_length)
{
	Cookie *cookie = vh_calloc(1, sizeof(*cookie));
	if (cookie == NULL)
		return NULL;
	cookie->name = vh_strndup(name, name_length);
	cookie->value = vh_strndup(value, value_length);
	if (cookie->name == NULL || cookie->value == NULL) {
		free_cookie(cookie);
		return NULL;
	}
	return cookie;
}

int vh_cookie_store(const char *host, const char *path, const char *text, size_t length)
{
	const char *end = text + length, *pair_end = text, *name_end, *value_end;
	while (pair_end < end && *pair_end != ';')
		++pair_end;
	const char *equals = memchr(text, '=', (size_t)(pair_end - text));
	if (equals == NULL)
		return VH_ERROR_INVALID_VALUE;
	const char *name = trim(text, equals, &name_end);
	const char *value = trim(equals + 1, pair_end, &value_end);
	if (name == name_end)
		return VH_ERROR_INVALID_VALUE;
	if ((size_t)(name_end - name) + (size_t)(value_end - value) > MAX_SIZE)
		return VH_ERROR_OUT_OF_SIZE;
	/* A quoted value keeps its quotes, as it is sent back */
	Cookie *cookie = new_cookie(name, (size_t)(name_end - name), value, (size_t)(value_end - value));
	if (cookie == NULL)
		return VH_ERROR_OUT_OF_MEMORY;

	long long max_age = 0, expires = 0;
	int has_max_age = 0;
	const char *attribute = pair_end;
	while (attribute < end) {
		const char *start = attribute + 1, *stop = start, *key_end, *argument_end;
		while (stop < end && *stop != ';')
			++stop;
		const char *eq = memchr(start, '=', (size_t)(stop - start));
		const char *key = trim(start, eq != NULL ? eq : stop, &key_end);
		const char *argument = eq != NULL ? trim(eq + 1, stop, &argument_end) : stop;
		if (eq == NULL)
			argument_end = stop;
		size_t key_length = (size_t)(key_end - key), argument_length = (size_t)(argument_end - argument);
		if (key_length == 6 && strncasecmp(key, "Domain", 6) == 0 && argument_length != 0) {
			if (*argument == '.')
				++argument, --argument_length;
			vh_free(cookie->domain);
			cookie->domain = vh_strndup(argument, argument_length);
			for (size_t i = 0; cookie->domain != NULL && i < argument_length; ++i)
				cookie->domain[i] = lower(cookie->domain[i]);
		} else if (key_length == 4 && strncasecmp(key, "Path", 4) == 0 && argument_length != 0 && *argument == '/') {
			vh_free(cookie->path);
			cookie->path = vh_strndup(argument, argument_length);
		} else if (key_length == 7 && strncasecmp(key, "Max-Age", 7) == 0 && argument_length != 0) {
			int negative = *argument == '-';
			long long seconds = 0;
			for (size_t i = negative; i < argument_length && argument[i] >= '0' && argument[i] <= '9'; ++i)
				if (seconds < 0x7fffffffll)
					seconds = seconds * 10 + (argument[i] - '0');
			max_age = negative ? -seconds : seconds;
			has_max_age = 1;
		} else if (key_length == 7 && strncasecmp(key, "Expires", 7) == 0) {
			long long date = parse_date(argument, argument_length);
			if (date >= 0)
				expires = date > 0 ? date : 1;
		} else if (key_length == 6 && strncasecmp(key, "Secure", 6) == 0)
			cookie->secure = 1;
		attribute = stop;
	}

	/* Max-Age wins over Expires; a past date drops the cookie */
	if (has_max_age)
		cookie->expires = max_age <= 0 ? 1 : vh_time() + max_age;
	else
		cookie->expires = expires;
	if (cookie->domain != NULL && cookie->domain[0] != '\0') {
		/* Not for another server, nor for a whole top-level domain */
		if (!domain_match(host, cookie->domain) ||
		    (strchr(cookie->domain, '.') == NULL && strlen(host) != strlen(cookie->domain))) {
			free_cookie(cookie);
			return VH_ERROR_INVALID_VALUE;
		}
	} else {
		vh_free(cookie->domain);
		cookie->domain = vh_strdup(host);
		cookie->host_only = 1;
	}
	if (cookie->path == NULL)
		cookie->path = default_path(path);
	if (cookie->domain == NULL || cookie->path == NULL) {
		free_cookie(cookie);
		return VH_ERROR_OUT_OF_MEMORY;
	}
	vh_lock();
	insert(cookie);
	vh_unlock();
	return 0;
}

void vh_cookie_end(void)
{
	vh_lock();
	clear();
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
	clear();
	vh_unlock();
	VH_VERBOSE("sceHttpFlushCookie");
	return 0;
}

/* Into a string of the pool: NULL when it ran out */
static char *string_of(const char *data, unsigned int length)
{
	return vh_strndup(data, length);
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
	clear();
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
	Cookie fields;
	memset(&fields, 0, sizeof(fields));
	int flags = -1;
	rc = 0;
	while (rc == 0 && vh_store_read_next(&tag, data, MAX_SIZE, &length) == 1) {
		unsigned int kept = length < MAX_SIZE ? length : MAX_SIZE;
		char **field = NULL;
		switch (tag) {
		case TAG_EXPIRES:
			if (length == 8) {
				unsigned long long tick = 0;
				for (int i = 7; i >= 0; --i)
					tick = tick << 8 | (unsigned char)data[i];
				fields.expires = tick != 0 ? vh_time_from_tick(tick) : 0;
			}
			break;
		case TAG_DOMAIN:
			field = &fields.domain;
			break;
		case TAG_NAME:
			field = &fields.name;
			break;
		case TAG_VALUE:
			field = &fields.value;
			break;
		case TAG_PATH:
			field = &fields.path;
			break;
		case TAG_FLAGS:
			if (length == 1)
				flags = (unsigned char)data[0];
			break;
		case TAG_END:
			/* Sony's wants a domain and a name or value; vitals' sends name=value, so a name */
			if (fields.domain != NULL && fields.domain[0] != '\0' && fields.name != NULL && fields.name[0] != '\0' &&
			    fields.expires != 0 && fields.expires > now) {
				Cookie *cookie = vh_calloc(1, sizeof(*cookie));
				if (cookie == NULL) {
					rc = VH_ERROR_OUT_OF_MEMORY;
					break;
				}
				*cookie = fields;
				memset(&fields, 0, sizeof(fields));
				if (cookie->value == NULL)
					cookie->value = vh_strdup("");
				if (cookie->path == NULL)
					cookie->path = vh_strdup("/");
				/* A domain cookie unless vitals' own flags say otherwise */
				cookie->secure = flags >= 0 && (flags & FLAG_SECURE) != 0;
				cookie->host_only = flags >= 0 && (flags & FLAG_HOST_ONLY) != 0;
				if (cookie->value == NULL || cookie->path == NULL) {
					free_cookie(cookie);
					rc = VH_ERROR_OUT_OF_MEMORY;
					break;
				}
				vh_lock();
				insert(cookie);
				vh_unlock();
				++loaded;
			}
			vh_free(fields.name);
			vh_free(fields.value);
			vh_free(fields.domain);
			vh_free(fields.path);
			memset(&fields, 0, sizeof(fields));
			flags = -1;
			break;
		default:
			break;
		}
		if (field != NULL) {
			vh_free(*field);
			if ((*field = string_of(data, kept)) == NULL)
				rc = VH_ERROR_OUT_OF_MEMORY;
		}
	}
	vh_free(fields.name);
	vh_free(fields.value);
	vh_free(fields.domain);
	vh_free(fields.path);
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
	for (const Cookie *cookie = cookies; cookie != NULL; cookie = cookie->next) {
		if (cookie->expires == 0 || expired(cookie, now))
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
