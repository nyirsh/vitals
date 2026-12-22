#ifndef VITALS_COOKIE_JAR_H
#define VITALS_COOKIE_JAR_H

#include <stddef.h>

/* The cookie store (RFC 6265) of the Vita's and PSP's libhttp: the cookies of every server, oldest
 * first. Each console's cookie.c has its exports, files and lock over it (every call here is made with
 * the store to itself). The PS3's store follows Sony's own rules, and is its cookie.c's */
typedef struct VitalsCookie {
	struct VitalsCookie *next;
	char *name, *value, *domain, *path;
	int host_only, secure;
	/* Seconds since 1970 it expires at; 0 when it lasts as long as the store */
	long long expires;
} VitalsCookie;

typedef struct VitalsCookieJar {
	/* The console's: memory (release takes NULL) and the time, seconds since 1970 */
	void *(*alloc)(size_t size);
	void (*release)(void *memory);
	long long (*now)(void);
	/* The limits: cookies, cookies of a domain, a cookie's name and value, all names and values */
	unsigned int max_num, max_per_domain, max_size, total_max_size;
	/* What's in it */
	unsigned int count, total_size;
	VitalsCookie *first;
} VitalsCookieJar;

enum {
	VITALS_COOKIE_OK = 0,
	/* No name=value, or a Domain the host isn't in */
	VITALS_COOKIE_INVALID,
	VITALS_COOKIE_TOO_LARGE,
	VITALS_COOKIE_NO_MEMORY,
};

void vitals_cookie_jar_clear(VitalsCookieJar *jar);

/* The Cookie header's value for a request to host and path, from the jar's memory; NULL when no
 * cookie goes with it (or there's no memory). Drops the expired ones first */
char *vitals_cookie_jar_header(VitalsCookieJar *jar, const char *host, const char *path, int https);

/* Stores a Set-Cookie's value (length bytes, not NUL-terminated), from a request to host and path */
int vitals_cookie_jar_store(VitalsCookieJar *jar, const char *host, const char *path, const char *text, size_t length);

/* For cookies that come another way (a file, an import): a new one with only its name and value, or
 * NULL without memory; the rest of its texts are set from vitals_cookie_text */
VitalsCookie *vitals_cookie_new(const VitalsCookieJar *jar, const char *name, size_t name_length, const char *value,
                                size_t value_length);
char *vitals_cookie_text(const VitalsCookieJar *jar, const char *text, size_t length);
void vitals_cookie_free(const VitalsCookieJar *jar, VitalsCookie *cookie);
/* Puts a cookie with all its texts in the jar, which has it from then on, in place of the one with its
 * name, domain and path; drops the oldest ones over the limits. An expired one only removes */
void vitals_cookie_jar_insert(VitalsCookieJar *jar, VitalsCookie *cookie);

static inline int vitals_cookie_expired(const VitalsCookie *cookie, long long now)
{
	return cookie->expires != 0 && cookie->expires <= now;
}

#endif
