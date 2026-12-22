/* The logins, as Sony's libhttp keeps them: a list of up to 16 (server or proxy, its realm, the
 * user and password), each new one confirmed once a send with it gets past its 401 or 407; the
 * app's callback asked for a login it hasn't; Basic and Digest (RFC 2617: MD5, MD5-sess, qop
 * auth and auth-int); the list's file, Sony's flash1:/net/http/auth.dat (store.c). See
 * ../../docs/libhttp-browser.md, section 6 */

#include "vh.h"

#include <psputils.h>
#include <pspthreadman.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#define ENTRIES_MAX 16u
#define LOGIN_SIZE 256u

enum { STATE_NEW, STATE_UNCONFIRMED, STATE_CONFIRMED };
/* The callback's types: a server's Basic and Digest, a proxy's */
enum { TYPE_BASIC, TYPE_DIGEST, TYPE_PROXY_BASIC, TYPE_PROXY_DIGEST };

struct VhAuthEntry {
	VhAuthEntry *prev, *next;
	int refs, listed;
	int state, type, https;
	unsigned short port;
	char *host, *path;
	unsigned char realm_md5[16];
	char user[LOGIN_SIZE], password[LOGIN_SIZE];
	int save;
	/* The last Digest challenge, in memory only */
	char *realm, *nonce, *opaque, *qop;
	int sess;
	unsigned int nc;
};

/* auth.dat's records (Sony's tags) */
enum {
	TAG_TYPE = 1,
	TAG_SCHEME = 2,
	TAG_PORT = 3,
	TAG_HOST = 4,
	TAG_PATH = 5,
	TAG_REALM = 6,
	TAG_USER = 7,
	TAG_PASSWORD = 8,
	TAG_END = 0xFF,
};

static VhAuthEntry *head, *tail;
static unsigned int listed;
static int ready;

/* ---- the list (the lock held) ---- */

static int is_proxy(int type)
{
	return type >= TYPE_PROXY_BASIC;
}

static void entry_free(VhAuthEntry *entry)
{
	vh_free(entry->host);
	vh_free(entry->path);
	vh_free(entry->realm);
	vh_free(entry->nonce);
	vh_free(entry->opaque);
	vh_free(entry->qop);
	memset(entry, 0, sizeof(*entry));
	vh_free(entry);
}

static void unlink_entry(VhAuthEntry *entry)
{
	if (entry->prev != NULL)
		entry->prev->next = entry->next;
	else
		head = entry->next;
	if (entry->next != NULL)
		entry->next->prev = entry->prev;
	else
		tail = entry->prev;
	entry->prev = entry->next = NULL;
	entry->listed = 0;
	--listed;
}

/* Gives up a reference: an entry no longer listed goes once none hold it */
static void entry_drop(VhAuthEntry *entry)
{
	if (--entry->refs <= 0 && !entry->listed)
		entry_free(entry);
}

/* At the head, making room by forgetting the oldest one not in use: 0, or -1 when there's none */
static int push_front(VhAuthEntry *entry)
{
	if (listed >= ENTRIES_MAX) {
		VhAuthEntry *old = tail;
		while (old != NULL && old->refs > 0)
			old = old->prev;
		if (old == NULL)
			return -1;
		unlink_entry(old);
		entry_free(old);
	}
	entry->prev = NULL;
	entry->next = head;
	if (head != NULL)
		head->prev = entry;
	else
		tail = entry;
	head = entry;
	entry->listed = 1;
	++listed;
	return 0;
}

static void clear(void)
{
	while (head != NULL) {
		VhAuthEntry *entry = head;
		unlink_entry(entry);
		if (entry->refs <= 0)
			entry_free(entry);
	}
}

/* The request path's folder, up to and with its last '/' */
static char *folder_of(const char *path)
{
	size_t length = strcspn(path, "?#"), last = 0;
	for (size_t i = 0; i < length; ++i)
		if (path[i] == '/')
			last = i + 1;
	return last != 0 ? vh_strndup(path, last) : vh_strdup("/");
}

static void realm_md5(const char *realm, unsigned char digest[16])
{
	if (realm == NULL || realm[0] == '\0')
		memset(digest, 0, 16);
	else
		vh_md5(realm, strlen(realm), digest);
}

/* The listed entry for place (its type's, its realm's when realm isn't NULL; confirmed ones only
 * when confirmed): for a server the longest path its path starts with */
static VhAuthEntry *find(int proxy, const VhAuthPlace *place, int type, const unsigned char *realm, int confirmed)
{
	VhAuthEntry *best = NULL;
	size_t best_length = 0;
	size_t path_length = strcspn(place->path[0] != '\0' ? place->path : "/", "?#");
	const char *path = place->path[0] != '\0' ? place->path : "/";
	for (VhAuthEntry *entry = head; entry != NULL; entry = entry->next) {
		if (is_proxy(entry->type) != proxy || (type >= 0 && entry->type != type) ||
		    (realm != NULL && memcmp(entry->realm_md5, realm, 16) != 0) ||
		    (confirmed && entry->state != STATE_CONFIRMED) || entry->port != place->port ||
		    strcasecmp(entry->host, place->host) != 0)
			continue;
		if (proxy)
			return entry;
		size_t length = strlen(entry->path);
		if (entry->https != place->https || length > path_length || memcmp(entry->path, path, length) != 0)
			continue;
		if (best == NULL || length > best_length) {
			best = entry;
			best_length = length;
		}
	}
	return best;
}

/* ---- the headers ---- */

static const char base64_digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* "Basic " and base64 of user:password */
static char *basic_header(const char *user, const char *password)
{
	size_t user_length = strlen(user), length = user_length + 1 + strlen(password);
	char *plain = vh_alloc(length + 1), *out = vh_alloc(6 + (length + 2) / 3 * 4 + 1);
	if (plain == NULL || out == NULL) {
		vh_free(plain);
		vh_free(out);
		return NULL;
	}
	snprintf(plain, length + 1, "%s:%s", user, password);
	char *at = out + 6;
	memcpy(out, "Basic ", 6);
	for (size_t i = 0; i < length; i += 3) {
		unsigned int bits = (unsigned char)plain[i] << 16;
		if (i + 1 < length)
			bits |= (unsigned char)plain[i + 1] << 8;
		if (i + 2 < length)
			bits |= (unsigned char)plain[i + 2];
		*at++ = base64_digits[bits >> 18 & 63];
		*at++ = base64_digits[bits >> 12 & 63];
		*at++ = i + 1 < length ? base64_digits[bits >> 6 & 63] : '=';
		*at++ = i + 2 < length ? base64_digits[bits & 63] : '=';
	}
	*at = '\0';
	memset(plain, 0, length);
	vh_free(plain);
	return out;
}

/* The MD5 of the parts joined by ':', in hex */
static void md5_hex(char out[33], const char *const *parts, int count)
{
	SceKernelUtilsMd5Context context;
	unsigned char digest[16];
	sceKernelUtilsMd5BlockInit(&context);
	for (int i = 0; i < count; ++i) {
		if (i != 0)
			sceKernelUtilsMd5BlockUpdate(&context, (u8 *)":", 1);
		sceKernelUtilsMd5BlockUpdate(&context, (u8 *)parts[i], strlen(parts[i]));
	}
	sceKernelUtilsMd5BlockResult(&context, digest);
	for (int i = 0; i < 16; ++i)
		snprintf(out + 2 * i, 3, "%02x", digest[i]);
}

/* The Digest header for the entry's last challenge (RFC 2617), its nonce count moved on */
static char *digest_header(VhAuthEntry *entry, const VhAuthPlace *place, const unsigned char *entity,
                           unsigned int entity_size)
{
	if (entry->nonce == NULL || entry->realm == NULL)
		return NULL;
	char ha1[33], ha2[33], response[33], cnonce[9], nc[9], body_hash[33];
	snprintf(cnonce, sizeof(cnonce), "%08x", (unsigned)sceKernelGetSystemTimeLow());
	snprintf(nc, sizeof(nc), "%08x", ++entry->nc);
	const char *a1[] = {entry->user, entry->realm, entry->password};
	md5_hex(ha1, a1, 3);
	if (entry->sess) {
		const char *sess[] = {ha1, entry->nonce, cnonce};
		md5_hex(ha1, sess, 3);
	}
	/* auth when offered, auth-int otherwise (with the body the callback gave) */
	const char *qop = NULL;
	if (entry->qop != NULL) {
		if (strstr(entry->qop, "auth") != NULL &&
		    (strstr(entry->qop, "auth-int") == NULL || strstr(entry->qop, "auth,") != NULL ||
		     strstr(entry->qop, "auth ") != NULL || strcmp(entry->qop + strlen(entry->qop) - 4, "auth") == 0))
			qop = "auth";
		else if (strstr(entry->qop, "auth-int") != NULL)
			qop = "auth-int";
	}
	if (qop != NULL && strcmp(qop, "auth-int") == 0) {
		SceKernelUtilsMd5Context context;
		unsigned char digest[16];
		sceKernelUtilsMd5BlockInit(&context);
		if (entity != NULL && entity_size != 0)
			sceKernelUtilsMd5BlockUpdate(&context, (u8 *)entity, entity_size);
		sceKernelUtilsMd5BlockResult(&context, digest);
		for (int i = 0; i < 16; ++i)
			snprintf(body_hash + 2 * i, 3, "%02x", digest[i]);
		const char *a2[] = {place->method, place->uri, body_hash};
		md5_hex(ha2, a2, 3);
	} else {
		const char *a2[] = {place->method, place->uri};
		md5_hex(ha2, a2, 2);
	}
	if (qop != NULL) {
		const char *r[] = {ha1, entry->nonce, nc, cnonce, qop, ha2};
		md5_hex(response, r, 6);
	} else {
		const char *r[] = {ha1, entry->nonce, ha2};
		md5_hex(response, r, 3);
	}
	size_t size = 256 + strlen(entry->user) + strlen(entry->realm) + strlen(entry->nonce) + strlen(place->uri) +
	              (entry->opaque != NULL ? strlen(entry->opaque) : 0);
	char *out = vh_alloc(size);
	if (out == NULL)
		return NULL;
	int used = snprintf(out, size, "Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", uri=\"%s\", response=\"%s\"",
	                    entry->user, entry->realm, entry->nonce, place->uri, response);
	if (entry->sess)
		used += snprintf(out + used, size - (size_t)used, ", algorithm=MD5-sess");
	if (entry->opaque != NULL)
		used += snprintf(out + used, size - (size_t)used, ", opaque=\"%s\"", entry->opaque);
	/* qop and nc unquoted, as RFC 2617 has them (Sony's quotes them) */
	if (qop != NULL)
		snprintf(out + used, size - (size_t)used, ", qop=%s, nc=%s, cnonce=\"%s\"", qop, nc, cnonce);
	return out;
}

static char *header_for(VhAuthEntry *entry, const VhAuthPlace *place, const unsigned char *entity,
                        unsigned int entity_size)
{
	return entry->type == TYPE_BASIC || entry->type == TYPE_PROXY_BASIC
	           ? basic_header(entry->user, entry->password)
	           : digest_header(entry, place, entity, entity_size);
}

/* ---- challenges ---- */

typedef struct {
	int digest, sess, stale;
	char *realm, *nonce, *opaque, *qop;
} Challenge;

static void challenge_free(Challenge *challenge)
{
	vh_free(challenge->realm);
	vh_free(challenge->nonce);
	vh_free(challenge->opaque);
	vh_free(challenge->qop);
	memset(challenge, 0, sizeof(*challenge));
}

/* A challenge's parameters, from after its scheme to the line's end: 0, or -1 when it can't be used */
static int parse_parameters(Challenge *challenge, const char *at, const char *end)
{
	while (at < end) {
		while (at < end && (*at == ' ' || *at == '\t' || *at == ','))
			++at;
		const char *key = at;
		while (at < end && *at != '=' && *at != ',' && *at != ' ')
			++at;
		size_t key_length = (size_t)(at - key);
		while (at < end && *at == ' ')
			++at;
		if (at >= end || *at != '=') {
			/* A token alone: the next scheme's start, in a line with two */
			if (key_length != 0 && challenge->realm != NULL)
				break;
			continue;
		}
		++at;
		while (at < end && *at == ' ')
			++at;
		const char *value = at;
		size_t value_length;
		if (at < end && *at == '"') {
			value = ++at;
			while (at < end && *at != '"') {
				if (*at == '\\' && at + 1 < end)
					++at;
				++at;
			}
			value_length = (size_t)(at - value);
			if (at < end)
				++at;
		} else {
			while (at < end && *at != ',')
				++at;
			value_length = (size_t)(at - value);
			while (value_length != 0 && (value[value_length - 1] == ' ' || value[value_length - 1] == '\t'))
				--value_length;
		}
		char **slot = NULL;
		if (key_length == 5 && strncasecmp(key, "realm", 5) == 0)
			slot = &challenge->realm;
		else if (key_length == 5 && strncasecmp(key, "nonce", 5) == 0)
			slot = &challenge->nonce;
		else if (key_length == 6 && strncasecmp(key, "opaque", 6) == 0)
			slot = &challenge->opaque;
		else if (key_length == 3 && strncasecmp(key, "qop", 3) == 0)
			slot = &challenge->qop;
		else if (key_length == 9 && strncasecmp(key, "algorithm", 9) == 0) {
			if (value_length == 8 && strncasecmp(value, "MD5-sess", 8) == 0)
				challenge->sess = 1;
			else if (!(value_length == 3 && strncasecmp(value, "MD5", 3) == 0))
				return -1;
		} else if (key_length == 5 && strncasecmp(key, "stale", 5) == 0)
			challenge->stale = value_length == 4 && strncasecmp(value, "true", 4) == 0;
		if (slot != NULL) {
			vh_free(*slot);
			if ((*slot = vh_strndup(value, value_length)) == NULL)
				return -1;
		}
	}
	if (challenge->realm == NULL && (challenge->realm = vh_strdup("")) == NULL)
		return -1;
	return challenge->digest && challenge->nonce == NULL ? -1 : 0;
}

/* The challenge in the response's WWW-Authenticate (or Proxy-Authenticate) headers: Digest when
 * one is offered with MD5, Basic otherwise. 0, or -1 for none usable */
static int parse_challenge(Challenge *challenge, int proxy, const char *response_header)
{
	const char *name = proxy ? "Proxy-Authenticate" : "WWW-Authenticate";
	size_t name_length = strlen(name);
	int found = 0;
	memset(challenge, 0, sizeof(*challenge));
	for (const char *line = strstr(response_header, "\r\n"); line != NULL; line = strstr(line, "\r\n")) {
		line += 2;
		if (strncasecmp(line, name, name_length) != 0 || line[name_length] != ':')
			continue;
		const char *end = strstr(line, "\r\n");
		if (end == NULL)
			end = line + strlen(line);
		/* Each scheme the line offers */
		for (const char *at = line + name_length + 1; at < end;) {
			while (at < end && (*at == ' ' || *at == '\t' || *at == ','))
				++at;
			int digest = (size_t)(end - at) >= 6 && strncasecmp(at, "Digest", 6) == 0 && (at[6] == ' ' || at + 6 == end);
			int basic = (size_t)(end - at) >= 5 && strncasecmp(at, "Basic", 5) == 0 && (at[5] == ' ' || at + 5 == end);
			const char *next = at;
			while (next < end && *next != ' ')
				++next;
			/* The next scheme's start: a token followed by a space, after a comma */
			const char *stop = next;
			for (const char *p = next; p < end; ++p) {
				if (*p != ',')
					continue;
				const char *q = p + 1;
				while (q < end && *q == ' ')
					++q;
				const char *r = q;
				while (r < end && *r != ' ' && *r != '=' && *r != ',')
					++r;
				if (r < end && *r == ' ' && r > q) {
					const char *s = r;
					while (s < end && *s == ' ')
						++s;
					if (s < end && *s != '=') {
						stop = p;
						break;
					}
				}
				stop = end;
			}
			if (stop == next)
				stop = end;
			if ((digest || basic) && !(found && challenge->digest)) {
				Challenge candidate;
				memset(&candidate, 0, sizeof(candidate));
				candidate.digest = digest;
				if (parse_parameters(&candidate, next, stop) == 0) {
					challenge_free(challenge);
					*challenge = candidate;
					found = 1;
				} else
					challenge_free(&candidate);
			}
			at = stop;
		}
	}
	return found ? 0 : -1;
}

/* ---- for http.c ---- */

int vh_auth_init(void)
{
	vh_lock();
	ready = 1;
	vh_unlock();
	return 0;
}

void vh_auth_end(void)
{
	vh_lock();
	clear();
	ready = 0;
	vh_unlock();
}

char *vh_auth_preemptive(int proxy, const VhAuthPlace *place)
{
	char *header = NULL;
	vh_lock();
	VhAuthEntry *entry = ready ? find(proxy, place, -1, NULL, 1) : NULL;
	if (entry != NULL)
		header = header_for(entry, place, NULL, 0);
	vh_unlock();
	if (header != NULL)
		VH_VERBOSE("request %d: %s login for %s, sent first", place->request_id, proxy ? "the proxy's" : "the server's",
		           place->host);
	return header;
}

static int ask(const VhAuthPlace *place, int type, const char *realm, char *user, char *password,
               unsigned char **entity, unsigned int *entity_size, int *save)
{
	if (place->callback != NULL)
		return place->callback(place->request_id, type, realm, user, password, 0, entity, entity_size, save,
		                       place->argument);
	return place->old_callback(place->request_id, type, realm, user, password, 0, entity, entity_size, save);
}

static int set_string(char **slot, const char *value)
{
	char *copy = value != NULL ? vh_strdup(value) : NULL;
	if (value != NULL && copy == NULL)
		return -1;
	vh_free(*slot);
	*slot = copy;
	return 0;
}

int vh_auth_challenge(VhAuthState *state, int proxy, const char *response_header, const VhAuthPlace *place)
{
	Challenge challenge;
	if (parse_challenge(&challenge, proxy, response_header) < 0) {
		VH_LOG("request %d: %d without a usable challenge", place->request_id, proxy ? 407 : 401);
		return 0;
	}
	int type = (proxy ? TYPE_PROXY_BASIC : TYPE_BASIC) + challenge.digest;
	vh_auth_release(state);
	char *buffers = vh_calloc(2, LOGIN_SIZE);
	VhAuthEntry *entry = NULL;
	unsigned char *entity = NULL;
	unsigned int entity_size = 0;
	int retry = 0;
	if (buffers == NULL)
		goto done;
	char *user = buffers, *password = buffers + LOGIN_SIZE;

	if (!proxy && place->user_length != 0 && place->password_length != 0 && place->user_length < LOGIN_SIZE &&
	    place->password_length < LOGIN_SIZE) {
		/* A login in the URL, used as it is: neither listed nor kept */
		if ((entry = vh_calloc(1, sizeof(*entry))) == NULL)
			goto done;
		entry->refs = 1;
		entry->type = type;
		entry->state = STATE_CONFIRMED;
		memcpy(entry->user, place->user, place->user_length);
		memcpy(entry->password, place->password, place->password_length);
	} else {
		if (place->callback == NULL && place->old_callback == NULL)
			goto done;
		unsigned char realm[16];
		realm_md5(challenge.realm, realm);
		int save = 0, known = 0;
		/* A listed login for it fills the callback's buffers; a confirmed one (or a stale nonce)
		 * is used without asking */
		vh_lock();
		entry = find(proxy, place, type, realm, 0);
		if (entry != NULL) {
			++entry->refs;
			memcpy(user, entry->user, LOGIN_SIZE);
			memcpy(password, entry->password, LOGIN_SIZE);
			save = entry->save;
			known = entry->state == STATE_CONFIRMED || challenge.stale;
			if (challenge.stale)
				entry->state = STATE_CONFIRMED;
		}
		vh_unlock();
		if (!known) {
			int rc = ask(place, type, challenge.realm, user, password, &entity, &entity_size, &save);
			VH_LOG("request %d: asked for the %s login (%s): %d", place->request_id,
			       proxy ? "proxy's" : "server's", challenge.realm, rc);
			if (rc < 0)
				goto done;
			user[LOGIN_SIZE - 1] = password[LOGIN_SIZE - 1] = '\0';
			if (entry == NULL) {
				if ((entry = vh_calloc(1, sizeof(*entry))) == NULL)
					goto done;
				entry->refs = 1;
				entry->type = type;
				entry->state = STATE_NEW;
				entry->https = place->https;
				entry->port = place->port;
				memcpy(entry->realm_md5, realm, sizeof(realm));
				entry->host = vh_strdup(place->host);
				entry->path = proxy ? vh_strdup("/") : folder_of(place->path[0] != '\0' ? place->path : "/");
				if (entry->host == NULL || entry->path == NULL)
					goto done;
			}
			vh_lock();
			memcpy(entry->user, user, LOGIN_SIZE);
			memcpy(entry->password, password, LOGIN_SIZE);
			entry->save = save;
			vh_unlock();
		}
	}
	vh_lock();
	int rc = 0;
	if (challenge.digest) {
		/* The nonce count starts again with a new nonce */
		if (entry->nonce == NULL || strcmp(entry->nonce, challenge.nonce) != 0)
			entry->nc = 0;
		rc = set_string(&entry->realm, challenge.realm) | set_string(&entry->nonce, challenge.nonce) |
		     set_string(&entry->opaque, challenge.opaque) | set_string(&entry->qop, challenge.qop);
		entry->sess = challenge.sess;
	}
	if (rc == 0)
		state->header = header_for(entry, place, entity, entity_size);
	vh_unlock();
	retry = state->header != NULL;
done:
	if (buffers != NULL) {
		memset(buffers, 0, 2 * LOGIN_SIZE);
		vh_free(buffers);
	}
	if (retry)
		state->entry = entry;
	else if (entry != NULL) {
		vh_lock();
		entry_drop(entry);
		vh_unlock();
	}
	challenge_free(&challenge);
	return retry;
}

void vh_auth_answered(VhAuthState *state, int refused)
{
	VhAuthEntry *entry = state->entry;
	vh_free(state->header);
	state->header = NULL;
	if (entry == NULL)
		return;
	vh_lock();
	if (refused) {
		/* Asked for again next time */
		if (entry->listed)
			entry->state = STATE_UNCONFIRMED;
	} else {
		entry->state = STATE_CONFIRMED;
		/* A new one joins the list (a URL's own login doesn't) */
		if (!entry->listed && entry->host != NULL && ready && push_front(entry) == 0)
			VH_VERBOSE("login for %s (%s) kept", entry->host, entry->path);
	}
	entry_drop(entry);
	vh_unlock();
	state->entry = NULL;
}

void vh_auth_release(VhAuthState *state)
{
	vh_free(state->header);
	state->header = NULL;
	if (state->entry != NULL) {
		vh_lock();
		entry_drop(state->entry);
		vh_unlock();
		state->entry = NULL;
	}
}

/* ---- the exports ---- */

int vh_sceHttpFlushAuthList(void)
{
	if (!vh_http_ready() || !ready)
		return VH_ERROR_BEFORE_INIT;
	vh_lock();
	clear();
	vh_unlock();
	VH_VERBOSE("sceHttpFlushAuthList");
	return 0;
}

/* auth.dat's logins added to the list (as Sony's, without emptying it first), unconfirmed: the
 * callback is asked with them filled in */
int vh_sceHttpLoadAuthList(void)
{
	if (!vh_http_ready() || !ready)
		return VH_ERROR_BEFORE_INIT;
	int rc = vh_store_read_begin(VH_STORE_AUTH);
	if (rc <= 0) {
		VH_LOG("sceHttpLoadAuthList: 0x%08X, none read", (unsigned)rc);
		return rc < 0 ? rc : 0;
	}
	unsigned char *data = vh_alloc(LOGIN_SIZE + 1);
	VhAuthEntry *entry = NULL;
	unsigned int tag, length, loaded = 0;
	while (data != NULL && vh_store_read_next(&tag, data, LOGIN_SIZE, &length) == 1) {
		if (entry == NULL && (entry = vh_calloc(1, sizeof(*entry))) == NULL)
			break;
		unsigned int kept = length < LOGIN_SIZE ? length : LOGIN_SIZE;
		data[kept] = '\0';
		int bad = 0;
		switch (tag) {
		case TAG_TYPE:
			bad = length != 4;
			entry->type = (int)(data[0] | data[1] << 8 | data[2] << 16 | (unsigned)data[3] << 24) & 3;
			break;
		case TAG_SCHEME:
			bad = length != 4;
			entry->https = data[0] != 0;
			break;
		case TAG_PORT:
			bad = length != 2;
			entry->port = (unsigned short)(data[0] | data[1] << 8);
			break;
		case TAG_HOST:
			vh_free(entry->host);
			entry->host = vh_strdup((const char *)data);
			break;
		case TAG_PATH:
			vh_free(entry->path);
			entry->path = vh_strdup((const char *)data);
			break;
		case TAG_REALM:
			bad = length != 16;
			memcpy(entry->realm_md5, data, 16);
			break;
		case TAG_USER:
			bad = length != LOGIN_SIZE;
			memcpy(entry->user, data, LOGIN_SIZE);
			entry->user[LOGIN_SIZE - 1] = '\0';
			break;
		case TAG_PASSWORD:
			bad = length != LOGIN_SIZE;
			memcpy(entry->password, data, LOGIN_SIZE);
			entry->password[LOGIN_SIZE - 1] = '\0';
			break;
		case TAG_END:
			if (entry->host != NULL && entry->path != NULL) {
				entry->state = STATE_UNCONFIRMED;
				entry->save = 1;
				vh_lock();
				int kept_entry = push_front(entry) == 0;
				vh_unlock();
				if (kept_entry) {
					++loaded;
					entry = NULL;
					break;
				}
			}
			entry_free(entry);
			entry = NULL;
			break;
		default:
			break;
		}
		if (bad)
			break;
	}
	if (entry != NULL)
		entry_free(entry);
	if (data != NULL) {
		memset(data, 0, LOGIN_SIZE + 1);
		vh_free(data);
	}
	vh_store_read_end();
	VH_LOG("sceHttpLoadAuthList: %u logins", loaded);
	return 0;
}

/* The logins to keep (save set) into auth.dat, oldest first. As Sony's, 0 even when the writing
 * fails */
int vh_sceHttpSaveAuthList(void)
{
	if (!vh_http_ready() || !ready)
		return VH_ERROR_BEFORE_INIT;
	int rc = vh_store_write_begin(VH_STORE_AUTH);
	if (rc == VH_ERROR_BUSY)
		return rc;
	if (rc < 0) {
		VH_LOG("sceHttpSaveAuthList: 0x%08X", (unsigned)rc);
		return 0;
	}
	unsigned int saved = 0;
	vh_lock();
	for (VhAuthEntry *entry = tail; entry != NULL; entry = entry->prev) {
		if (entry->save != 1)
			continue;
		unsigned char word[4] = {(unsigned char)entry->type, 0, 0, 0}, port[2];
		vh_store_record(TAG_TYPE, word, 4);
		word[0] = (unsigned char)entry->https;
		vh_store_record(TAG_SCHEME, word, 4);
		port[0] = (unsigned char)entry->port;
		port[1] = (unsigned char)(entry->port >> 8);
		vh_store_record(TAG_PORT, port, 2);
		vh_store_record(TAG_HOST, entry->host, (unsigned int)strlen(entry->host) + 1);
		vh_store_record(TAG_PATH, entry->path, (unsigned int)strlen(entry->path) + 1);
		vh_store_record(TAG_REALM, entry->realm_md5, 16);
		vh_store_record(TAG_USER, entry->user, LOGIN_SIZE);
		vh_store_record(TAG_PASSWORD, entry->password, LOGIN_SIZE);
		vh_store_record(TAG_END, NULL, 0);
		++saved;
	}
	vh_unlock();
	rc = vh_store_write_end();
	VH_LOG("sceHttpSaveAuthList: %u logins, 0x%08X", saved, (unsigned)rc);
	return 0;
}

