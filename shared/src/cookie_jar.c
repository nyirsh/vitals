#include "vitals/cookie_jar.h"

#include "vitals/http_date.h"

#include <string.h>

static char lower(char c)
{
	return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

static int same(const char *a, const char *b, size_t length)
{
	while (length != 0 && lower(*a) == lower(*b))
		++a, ++b, --length;
	return length == 0;
}

static int same_text(const char *a, const char *b)
{
	size_t length = strlen(a);
	return length == strlen(b) && same(a, b, length);
}

/* ---- the cookies ---- */

char *vitals_cookie_text(const VitalsCookieJar *jar, const char *text, size_t length)
{
	char *copy = jar->alloc(length + 1);
	if (copy != NULL) {
		memcpy(copy, text, length);
		copy[length] = '\0';
	}
	return copy;
}

void vitals_cookie_free(const VitalsCookieJar *jar, VitalsCookie *cookie)
{
	jar->release(cookie->name);
	jar->release(cookie->value);
	jar->release(cookie->domain);
	jar->release(cookie->path);
	jar->release(cookie);
}

VitalsCookie *vitals_cookie_new(const VitalsCookieJar *jar, const char *name, size_t name_length, const char *value,
                                size_t value_length)
{
	VitalsCookie *cookie = jar->alloc(sizeof(*cookie));
	if (cookie == NULL)
		return NULL;
	memset(cookie, 0, sizeof(*cookie));
	cookie->name = vitals_cookie_text(jar, name, name_length);
	cookie->value = vitals_cookie_text(jar, value, value_length);
	if (cookie->name == NULL || cookie->value == NULL) {
		vitals_cookie_free(jar, cookie);
		return NULL;
	}
	return cookie;
}

static unsigned int cookie_size(const VitalsCookie *cookie)
{
	return (unsigned int)(strlen(cookie->name) + strlen(cookie->value));
}

static void remove_at(VitalsCookieJar *jar, VitalsCookie **link)
{
	VitalsCookie *cookie = *link;
	*link = cookie->next;
	--jar->count;
	jar->total_size -= cookie_size(cookie);
	vitals_cookie_free(jar, cookie);
}

void vitals_cookie_jar_clear(VitalsCookieJar *jar)
{
	while (jar->first != NULL)
		remove_at(jar, &jar->first);
}

void vitals_cookie_jar_insert(VitalsCookieJar *jar, VitalsCookie *cookie)
{
	VitalsCookie **link = &jar->first;
	while (*link != NULL) {
		VitalsCookie *other = *link;
		if (strcmp(other->name, cookie->name) == 0 && strcmp(other->path, cookie->path) == 0 &&
		    same_text(other->domain, cookie->domain))
			remove_at(jar, link);
		else
			link = &other->next;
	}
	if (vitals_cookie_expired(cookie, jar->now())) {
		vitals_cookie_free(jar, cookie);
		return;
	}
	*link = cookie;
	cookie->next = NULL;
	++jar->count;
	jar->total_size += cookie_size(cookie);

	/* Over a limit, the oldest goes: its domain's own first */
	for (;;) {
		unsigned int same_domain = 0;
		VitalsCookie **oldest = &jar->first;
		for (link = &jar->first; *link != NULL; link = &(*link)->next)
			if (strcmp((*link)->domain, cookie->domain) == 0 && same_domain++ == 0)
				oldest = link;
		if (same_domain <= jar->max_per_domain) {
			if (jar->count <= jar->max_num && jar->total_size <= jar->total_max_size)
				break;
			oldest = &jar->first;
		}
		if (*oldest == cookie)
			break;
		remove_at(jar, oldest);
	}
}

/* ---- which go with a request ---- */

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
	if (host_length < domain_length || !same(host + host_length - domain_length, domain, domain_length))
		return 0;
	return host_length == domain_length || (host[host_length - domain_length - 1] == '.' && !is_ip_address(host));
}

/* A request's path without its query */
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

/* Text at *at of header, or only its length while it's measured (header NULL) */
static void add(char *header, size_t *at, const char *text)
{
	size_t length = strlen(text);
	if (header != NULL)
		memcpy(header + *at, text, length + 1);
	*at += length;
}

char *vitals_cookie_jar_header(VitalsCookieJar *jar, const char *host, const char *path, int https)
{
	long long now = jar->now();
	for (VitalsCookie **link = &jar->first; *link != NULL;) {
		if (vitals_cookie_expired(*link, now))
			remove_at(jar, link);
		else
			link = &(*link)->next;
	}
	/* Measured first, then written */
	char *header = NULL;
	for (;;) {
		size_t at = 0;
		for (const VitalsCookie *cookie = jar->first; cookie != NULL; cookie = cookie->next) {
			if (!(cookie->host_only ? same_text(host, cookie->domain) : domain_match(host, cookie->domain)) ||
			    !path_match(path, cookie->path) || (cookie->secure && !https))
				continue;
			if (at != 0)
				add(header, &at, "; ");
			add(header, &at, cookie->name);
			add(header, &at, "=");
			add(header, &at, cookie->value);
		}
		if (header != NULL || at == 0 || (header = jar->alloc(at + 1)) == NULL)
			return header;
	}
}

/* ---- Set-Cookie ---- */

/* The text from start to *end without the blanks around it */
static const char *trim(const char *start, const char **end)
{
	while (start < *end && (*start == ' ' || *start == '\t'))
		++start;
	while (*end > start && ((*end)[-1] == ' ' || (*end)[-1] == '\t'))
		--*end;
	return start;
}

static int key_is(const char *key, size_t length, const char *name)
{
	return length == strlen(name) && same(key, name, length);
}

static long long max_age(const char *text, size_t length)
{
	int negative = *text == '-';
	long long seconds = 0;
	for (size_t i = (size_t)negative; i < length && text[i] >= '0' && text[i] <= '9'; ++i)
		if (seconds < 0x7fffffffll)
			seconds = seconds * 10 + (text[i] - '0');
	return negative ? -seconds : seconds;
}

/* The default path of a cookie (RFC 6265, 5.1.4): the request path up to its last '/' */
static char *default_path(const VitalsCookieJar *jar, const char *request_path)
{
	size_t length = path_length(request_path);
	while (length != 0 && request_path[length - 1] != '/')
		--length;
	/* Without that '/', unless it's the only one */
	if (length <= 1 || request_path[0] != '/')
		return vitals_cookie_text(jar, "/", 1);
	return vitals_cookie_text(jar, request_path, length - 1);
}

int vitals_cookie_jar_store(VitalsCookieJar *jar, const char *host, const char *path, const char *text, size_t length)
{
	const char *end = text + length, *pair_end = memchr(text, ';', length);
	if (pair_end == NULL)
		pair_end = end;
	const char *name_end = memchr(text, '=', (size_t)(pair_end - text));
	if (name_end == NULL)
		return VITALS_COOKIE_INVALID;
	/* A quoted value keeps its quotes, as it is sent back */
	const char *value_end = pair_end, *value = trim(name_end + 1, &value_end), *name = trim(text, &name_end);
	size_t name_length = (size_t)(name_end - name), value_length = (size_t)(value_end - value);
	if (name_length == 0)
		return VITALS_COOKIE_INVALID;
	if (name_length + value_length > jar->max_size)
		return VITALS_COOKIE_TOO_LARGE;
	VitalsCookie *cookie = vitals_cookie_new(jar, name, name_length, value, value_length);
	if (cookie == NULL)
		return VITALS_COOKIE_NO_MEMORY;

	int has_max_age = 0, result = VITALS_COOKIE_NO_MEMORY;
	for (const char *at = pair_end; at < end;) {
		const char *start = at + 1, *stop = memchr(start, ';', (size_t)(end - start));
		if (stop == NULL)
			stop = end;
		at = stop;
		const char *key_end = memchr(start, '=', (size_t)(stop - start)), *argument = stop;
		if (key_end != NULL)
			argument = trim(key_end + 1, &stop);
		else
			key_end = stop;
		const char *key = trim(start, &key_end);
		size_t key_length = (size_t)(key_end - key), argument_length = (size_t)(stop - argument);
		if (key_is(key, key_length, "Secure"))
			cookie->secure = 1;
		else if (argument_length == 0)
			continue;
		else if (key_is(key, key_length, "Domain")) {
			if (*argument == '.')
				++argument, --argument_length;
			jar->release(cookie->domain);
			cookie->domain = vitals_cookie_text(jar, argument, argument_length);
			if (cookie->domain == NULL)
				goto refused;
			for (char *c = cookie->domain; *c != '\0'; ++c)
				*c = lower(*c);
		} else if (key_is(key, key_length, "Path") && *argument == '/') {
			jar->release(cookie->path);
			cookie->path = vitals_cookie_text(jar, argument, argument_length);
			if (cookie->path == NULL)
				goto refused;
		} else if (key_is(key, key_length, "Max-Age")) {
			/* It wins over Expires; a past date (1) drops the cookie */
			long long seconds = max_age(argument, argument_length);
			cookie->expires = seconds <= 0 ? 1 : jar->now() + seconds;
			has_max_age = 1;
		} else if (key_is(key, key_length, "Expires") && !has_max_age) {
			long long date;
			if (vitals_http_date(argument, argument_length, &date))
				cookie->expires = date > 0 ? date : 1;
		}
	}

	if (cookie->domain != NULL && cookie->domain[0] != '\0') {
		/* Not for another server, nor for a whole top-level domain */
		if (!domain_match(host, cookie->domain) ||
		    (strchr(cookie->domain, '.') == NULL && strlen(host) != strlen(cookie->domain))) {
			result = VITALS_COOKIE_INVALID;
			goto refused;
		}
	} else {
		jar->release(cookie->domain);
		cookie->domain = vitals_cookie_text(jar, host, strlen(host));
		cookie->host_only = 1;
	}
	if (cookie->path == NULL)
		cookie->path = default_path(jar, path);
	if (cookie->domain == NULL || cookie->path == NULL)
		goto refused;
	vitals_cookie_jar_insert(jar, cookie);
	return VITALS_COOKIE_OK;

refused:
	vitals_cookie_free(jar, cookie);
	return result;
}
