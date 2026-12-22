/* The PSP's sceHttp library (vh.h), the 83 exports Sony's 6.61 libhttp has (exports.exp): templates,
 * connections and requests in one ID space, each starting with its parent's settings; a request's
 * exchange over its own socket (and TLS, for https), closed once its body is read; redirects
 * followed while the setting and the app's callback allow; cookies (cookie.c) and logins (auth.c)
 * with their callbacks; proxies, the network configuration's or the app's, https through CONNECT;
 * the caches (cache.c). As Sony's 6.61 does, from ../../docs/libhttp-browser.md. Not yet:
 * keep-alive (each request has its own connection) */

#include "vh.h"

#include <pspkernel.h>
#include <pspnet_apctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

PSP_MODULE_INFO("SceHttp_Library", 0x0006, 0, 2);

#define OBJECT_MAX 256u
#define HEADERS_MAX 32u
#define HOST_MAX VH_HOST_MAX
#define REDIRECTS_MAX 6
/* Sony's: the sends a request makes for logins, and the Set-Cookie headers of a response taken */
#define AUTH_RETRIES_MAX 6
#define SET_COOKIES_MAX 20u
/* A proxy's host, as sceHttpSetProxy takes it */
#define PROXY_HOST_MAX 128u
#define RESPONSE_HEADER_MAX (16u * 1024u)
#define PENDING_SIZE 4096u
/* The least a request to a host the redirect list sends others to waits for an answer, as on the
 * Vita: community servers can be slower than the official ones a game's timeouts were made for */
#define REDIRECT_RECV_TIMEOUT_US (30u * 1000u * 1000u)

enum { KIND_FREE, KIND_TEMPLATE, KIND_CONNECTION, KIND_REQUEST };
enum { METHOD_GET, METHOD_POST, METHOD_HEAD };
enum { STATE_CREATED, STATE_SENDING, STATE_RESPONDED, STATE_DONE, STATE_FAILED };
enum { BODY_NONE, BODY_LENGTH, BODY_CHUNKED, BODY_UNTIL_CLOSE, BODY_CACHE };

typedef struct {
	char *name, *value;
} Header;

/* What every object carries and passes on to those made from it */
typedef struct {
	unsigned int resolve_timeout_us, connect_timeout_us, send_timeout_us, recv_timeout_us;
	int resolve_retry;
	int redirect, keep_alive, cookie, auth, cache;
	/* sceHttpsEnableOptionPrivate's (non-zero: in place of the global options), and
	 * sceHttpsSetSslCallback's */
	unsigned int https_private;
	VhSslCallback ssl_callback;
	void *ssl_argument;
	unsigned int header_max, recv_block;
	Header headers[HEADERS_MAX];
	unsigned int header_count;
	/* TCP_NODELAY (sceHttpEnableNagle's, as Sony's names it) and HTTP/0.9 answers taken */
	int nodelay, http09;
	/* The app's callbacks: cookies sent and received, a login asked for (Sony's two forms), a redirect */
	void *cookie_send, *cookie_send_argument, *cookie_recv, *cookie_recv_argument;
	void *auth_callback, *auth_argument, *auth_cb;
	void *redirect_callback, *redirect_argument;
	/* The proxy: in use; the network configuration's, read again at each send; its server; its logins */
	int proxy_on, proxy_auto, proxy_auth;
	char *proxy_host;
	unsigned short proxy_port;
	/* The largest body the cache (the setting cache, VH_CACHE_*) keeps */
	unsigned int cache_max;
} Settings;

typedef int (*CookieSendCallback)(int request, const char *url, const char *cookie, void *argument);
typedef int (*CookieRecvCallback)(int request, const char *url, const char *cookie, unsigned int length,
                                  void *argument);
typedef int (*RedirectCallback)(int request, int status, int *method, const char *location, void *argument);

typedef struct Object Object;
struct Object {
	int id, kind, parent;
	/* In use by a call outside the lock (a send or a read); deleted while it was: freed after */
	int busy, doomed;
	Settings settings;
	/* Template */
	int http_version;
	/* Connection */
	char host[HOST_MAX];
	unsigned short port;
	int https;
	/* Keep-alive: the socket (and its TLS) its last request left open, and where it goes: one per
	 * connection, as Sony's */
	int has_idle;
	VhSocket idle_socket;
	VhTls *idle_tls;
	char idle_host[HOST_MAX];
	unsigned short idle_port;
	int idle_https;
	char *idle_proxy;
	unsigned short idle_proxy_port;
	/* Request */
	int method;
	char *path;
	unsigned long long content_length;
	int state, status;
	VhSocket socket;
	VhTls *tls;
	int ssl_error;
	unsigned int ssl_detail;
	char *response_header;
	unsigned int response_header_size;
	int body_mode;
	unsigned long long body_left;
	long long response_length;
	int chunk_ended;
	unsigned char *pending;
	unsigned int pending_offset, pending_size;
	/* The URL of its last exchange, the redirect list applied (vitalsHttpGetUrl): NULL before one */
	char *current_url;
	/* Where the request went last, after redirects */
	char reached_host[HOST_MAX];
	unsigned short reached_port;
	int reached_https;
	/* Its last send went through a proxy; the proxy refused the CONNECT (the answer is the proxy's) */
	int via_proxy, tunnel_refused;
	/* Its socket came from its connection; the response lets it be kept (keep-alive) */
	int reused, keep;
	char *socket_proxy;
	unsigned short socket_proxy_port;
	/* The cache entry its response comes from (BODY_CACHE), and the one its body goes into */
	VhCacheEntry *cache_entry, *store_entry;
	int cache_mode, store_mode;
	unsigned int cache_generation, store_generation, cache_offset;
};

static Object *objects[OBJECT_MAX];
static int next_id = 1;
static int initialized;
static unsigned int app_pool_size;
static unsigned int https_options = VH_HTTPS_DEFAULT;

/* ---- objects ---- */

static Object *find(int id, int kind)
{
	for (unsigned i = 0; i < OBJECT_MAX; ++i)
		if (objects[i] != NULL && objects[i]->id == id && !objects[i]->doomed)
			return kind == KIND_FREE || objects[i]->kind == kind ? objects[i] : NULL;
	return NULL;
}

static void settings_free(Settings *settings)
{
	for (unsigned i = 0; i < settings->header_count; ++i) {
		vh_free(settings->headers[i].name);
		vh_free(settings->headers[i].value);
	}
	settings->header_count = 0;
	vh_free(settings->proxy_host);
	settings->proxy_host = NULL;
}

static int settings_copy(Settings *to, const Settings *from)
{
	*to = *from;
	to->header_count = 0;
	to->proxy_host = NULL;
	if (from->proxy_host != NULL && (to->proxy_host = vh_strdup(from->proxy_host)) == NULL)
		return VH_ERROR_OUT_OF_MEMORY;
	for (unsigned i = 0; i < from->header_count; ++i) {
		char *name = vh_strdup(from->headers[i].name), *value = vh_strdup(from->headers[i].value);
		if (name == NULL || value == NULL) {
			vh_free(name);
			vh_free(value);
			settings_free(to);
			return VH_ERROR_OUT_OF_MEMORY;
		}
		to->headers[to->header_count++] = (Header){name, value};
	}
	return 0;
}

static void settings_default(Settings *settings)
{
	memset(settings, 0, sizeof(*settings));
	/* Sony's defaults */
	settings->resolve_timeout_us = 1000000u;
	settings->resolve_retry = 5;
	settings->connect_timeout_us = 30000000u;
	settings->send_timeout_us = 120000000u;
	settings->recv_timeout_us = 120000000u;
	settings->redirect = 1;
	/* Sony's template default; a connection takes CreateConnection's */
	settings->keep_alive = 0;
	/* Sony's: cookies and logins on */
	settings->cookie = 1;
	settings->auth = 1;
}

static Object *create(int kind, Object *parent)
{
	unsigned slot = 0;
	while (slot < OBJECT_MAX && objects[slot] != NULL)
		++slot;
	if (slot == OBJECT_MAX)
		return NULL;
	Object *object = vh_calloc(1, sizeof(*object));
	if (object == NULL)
		return NULL;
	if (parent != NULL) {
		if (settings_copy(&object->settings, &parent->settings) < 0) {
			vh_free(object);
			return NULL;
		}
		object->parent = parent->id;
	} else
		settings_default(&object->settings);
	object->kind = kind;
	object->id = next_id++;
	if (next_id <= 0)
		next_id = 1;
	object->socket.fd = -1;
	objects[slot] = object;
	return object;
}

/* The cache entries a request holds, given back: its body from one, its body into one (kept
 * when it was read whole). With the lock not held */
static void cache_release(Object *request)
{
	VhCacheEntry *entry = request->cache_entry, *store = request->store_entry;
	request->cache_entry = request->store_entry = NULL;
	if (entry != NULL)
		vh_cache_unpin(request->cache_mode, entry, request->cache_generation);
	if (store != NULL)
		vh_cache_end(request->store_mode, store, request->store_generation);
}

static void close_idle(Object *connection)
{
	if (!connection->has_idle)
		return;
	vh_tls_close(connection->idle_tls);
	connection->idle_tls = NULL;
	vh_net_close(&connection->idle_socket);
	vh_free(connection->idle_proxy);
	connection->idle_proxy = NULL;
	connection->has_idle = 0;
}

static void close_socket(Object *request)
{
	vh_tls_close(request->tls);
	request->tls = NULL;
	vh_net_close(&request->socket);
	vh_free(request->socket_proxy);
	request->socket_proxy = NULL;
	request->keep = 0;
}

static void request_reset(Object *request)
{
	close_socket(request);
	vh_free(request->response_header);
	request->response_header = NULL;
	vh_free(request->pending);
	request->pending = NULL;
	request->pending_offset = request->pending_size = 0;
}

/* The cache entries of requests destroyed with the lock held, given back once it's released */
#define DEAD_MAX (OBJECT_MAX * 2u)
static VhCacheEntry *dead_entries[DEAD_MAX];
static int dead_modes[DEAD_MAX], dead_stores[DEAD_MAX];
static unsigned int dead_generations[DEAD_MAX], dead_count;

static void bury(VhCacheEntry *entry, int mode, unsigned int generation, int store)
{
	if (entry == NULL || dead_count == DEAD_MAX)
		return;
	dead_entries[dead_count] = entry;
	dead_modes[dead_count] = mode;
	dead_generations[dead_count] = generation;
	dead_stores[dead_count++] = store;
}

/* After a vh_unlock, where objects may have been destroyed */
static void release_dead(void)
{
	for (;;) {
		vh_lock();
		if (dead_count == 0) {
			vh_unlock();
			return;
		}
		unsigned int i = --dead_count;
		VhCacheEntry *entry = dead_entries[i];
		int mode = dead_modes[i], store = dead_stores[i];
		unsigned int generation = dead_generations[i];
		vh_unlock();
		if (store)
			vh_cache_end(mode, entry, generation);
		else
			vh_cache_unpin(mode, entry, generation);
	}
}

static void destroy(Object *object)
{
	for (unsigned i = 0; i < OBJECT_MAX; ++i)
		if (objects[i] == object)
			objects[i] = NULL;
	bury(object->cache_entry, object->cache_mode, object->cache_generation, 0);
	bury(object->store_entry, object->store_mode, object->store_generation, 1);
	object->cache_entry = object->store_entry = NULL;
	request_reset(object);
	close_idle(object);
	settings_free(&object->settings);
	vh_free(object->path);
	vh_free(object->current_url);
	vh_free(object);
}

/* An object and those made from it, unless busy: then they're freed when their call ends */
static int delete_tree(int id, int kind)
{
	Object *object = find(id, kind);
	if (object == NULL)
		return VH_ERROR_INVALID_ID;
	for (unsigned i = 0; i < OBJECT_MAX; ++i)
		if (objects[i] != NULL && objects[i]->parent == id && objects[i] != object)
			delete_tree(objects[i]->id, KIND_FREE);
	if (object->busy) {
		object->doomed = 1;
		vh_net_abort(&object->socket);
	} else
		destroy(object);
	return 0;
}

/* ---- URLs ---- */

typedef VhUrl Url;

int vh_parse_url(const char *url, Url *out)
{
	memset(out, 0, sizeof(*out));
	out->path = "";
	const char *at = url;
	if (strncasecmp(at, "https://", 8) == 0)
		out->https = 1, at += 8;
	else if (strncasecmp(at, "http://", 7) == 0)
		at += 7;
	else
		return strstr(url, "://") != NULL ? VH_ERROR_UNKNOWN_SCHEME : VH_ERROR_INVALID_URL;
	/* user:password@, kept apart for a 401 */
	const char *end = at + strcspn(at, "/?#");
	const char *login = memchr(at, '@', (size_t)(end - at));
	if (login != NULL) {
		const char *colon = memchr(at, ':', (size_t)(login - at));
		out->user = at;
		out->user_length = (size_t)((colon != NULL ? colon : login) - at);
		if (colon != NULL) {
			out->password = colon + 1;
			out->password_length = (size_t)(login - colon - 1);
		}
		at = login + 1;
	}
	const char *colon = memchr(at, ':', (size_t)(end - at));
	const char *host_end = colon != NULL ? colon : end;
	if (host_end == at || (size_t)(host_end - at) >= HOST_MAX)
		return VH_ERROR_INVALID_URL;
	memcpy(out->host, at, (size_t)(host_end - at));
	out->port = out->https ? 443 : 80;
	if (colon != NULL) {
		unsigned long port = strtoul(colon + 1, NULL, 10);
		if (port == 0 || port > 65535)
			return VH_ERROR_INVALID_URL;
		out->port = (unsigned short)port;
	}
	out->path = end;
	return 0;
}

#define parse_url vh_parse_url

/* The request target, in origin form: the path and query, without the fragment */
static char *origin_target(const Url *url)
{
	const char *path = url->path;
	size_t length = strcspn(path, "#");
	if (length == 0)
		return vh_strdup("/");
	if (path[0] == '?') {
		char *target = vh_alloc(length + 2);
		if (target != NULL) {
			target[0] = '/';
			memcpy(target + 1, path, length);
			target[length + 1] = '\0';
		}
		return target;
	}
	return vh_strndup(path, length);
}

/* ---- the exchange ---- */

static int transport_send(Object *request, const void *data, size_t size)
{
	return request->tls != NULL ? vh_tls_send(request->tls, data, size) : vh_net_send(&request->socket, data, size);
}

static int transport_recv(Object *request, void *data, size_t size)
{
	return request->tls != NULL ? vh_tls_recv(request->tls, data, size) : vh_net_recv(&request->socket, data, size);
}

/* More bytes into pending, when it's empty: how many there are now, 0 at the end, or an error */
static int fill(Object *request)
{
	if (request->pending_offset < request->pending_size)
		return (int)(request->pending_size - request->pending_offset);
	if (request->pending == NULL && (request->pending = vh_alloc(PENDING_SIZE)) == NULL)
		return VH_ERROR_OUT_OF_MEMORY;
	request->pending_offset = request->pending_size = 0;
	int got = transport_recv(request, request->pending, PENDING_SIZE);
	if (got > 0)
		request->pending_size = (unsigned)got;
	return got;
}

/* A line of the chunked body ("1a;ext"), without its CRLF, into line: 0, or an error */
static int read_line(Object *request, char *line, size_t size)
{
	size_t used = 0;
	for (;;) {
		int have = fill(request);
		if (have < 0)
			return have;
		if (have == 0)
			return VH_ERROR_CHUNK_ENC;
		char c = (char)request->pending[request->pending_offset++];
		if (c == '\n') {
			if (used > 0 && line[used - 1] == '\r')
				--used;
			line[used] = '\0';
			return 0;
		}
		if (used + 1 >= size)
			return VH_ERROR_CHUNK_ENC;
		line[used++] = c;
	}
}

static const char *header_value(const char *headers, const char *name, size_t *length)
{
	size_t name_length = strlen(name);
	for (const char *line = strstr(headers, "\r\n"); line != NULL; line = strstr(line, "\r\n")) {
		line += 2;
		if (strncasecmp(line, name, name_length) == 0 && line[name_length] == ':') {
			const char *value = line + name_length + 1;
			while (*value == ' ' || *value == '\t')
				++value;
			const char *end = strstr(value, "\r\n");
			*length = end != NULL ? (size_t)(end - value) : strlen(value);
			return value;
		}
	}
	return NULL;
}

/* Reads the status line and headers: 0, or an error */
static int read_response_header(Object *request, unsigned int max)
{
	char *text = vh_alloc(max + 1);
	if (text == NULL)
		return VH_ERROR_OUT_OF_MEMORY;
	unsigned int used = 0;
	for (;;) {
		int have = fill(request);
		if (have < 0) {
			vh_free(text);
			return have;
		}
		if (have == 0) {
			vh_free(text);
			return VH_ERROR_BAD_RESPONSE;
		}
		/* A byte at a time out of pending, up to the blank line */
		while (request->pending_offset < request->pending_size) {
			if (used >= max) {
				vh_free(text);
				return VH_ERROR_TOO_LARGE_RESPONSE_HEADER;
			}
			text[used++] = (char)request->pending[request->pending_offset++];
			if (used >= 4 && memcmp(text + used - 4, "\r\n\r\n", 4) == 0) {
				text[used] = '\0';
				request->response_header = text;
				request->response_header_size = used;
				return 0;
			}
		}
	}
}

const char *vh_method_name(int method)
{
	return method == METHOD_POST ? "POST" : method == METHOD_HEAD ? "HEAD" : "GET";
}

#define method_name vh_method_name

/* Everything a request sends with, taken under the lock, and what a send adds */
typedef struct {
	int method, http_version;
	Settings settings;
	unsigned long long content_length;
	/* The logins' headers, and the cache's validators */
	const char *authorization, *proxy_authorization;
	char *if_modified_since, *if_none_match;
} Plan;

static const char *app_header(const Settings *settings, const char *name)
{
	for (unsigned i = 0; i < settings->header_count; ++i)
		if (strcasecmp(settings->headers[i].name, name) == 0)
			return settings->headers[i].value;
	return NULL;
}

/* The status and the body's framing from the response header just read: 0, or an error */
static int take_response(Object *request, int method)
{
	/* "HTTP/1.1 200 OK" */
	const char *space = strchr(request->response_header, ' ');
	request->status = space != NULL ? atoi(space + 1) : 0;
	if (strncmp(request->response_header, "HTTP/", 5) != 0 || request->status < 100)
		return VH_ERROR_BAD_RESPONSE;
	size_t value_length = 0;
	const char *value;
	request->response_length = -1;
	if (method == METHOD_HEAD || request->status == 204 || request->status == 304 || request->status < 200)
		request->body_mode = BODY_NONE;
	else if ((value = header_value(request->response_header, "Transfer-Encoding", &value_length)) != NULL &&
	         value_length >= 7 && strncasecmp(value + value_length - 7, "chunked", 7) == 0) {
		request->body_mode = BODY_CHUNKED;
		request->body_left = 0;
		request->chunk_ended = 0;
	} else if ((value = header_value(request->response_header, "Content-Length", &value_length)) != NULL) {
		request->body_mode = BODY_LENGTH;
		request->body_left = strtoull(value, NULL, 10);
		request->response_length = (long long)request->body_left;
	} else
		request->body_mode = BODY_UNTIL_CLOSE;
	/* Whether the socket may serve the next request: HTTP/1.1 unless it says close, HTTP/1.0 only
	 * when it says keep-alive (through a proxy, its Proxy-Connection too); a body read to the end */
	int http11 = strncmp(request->response_header, "HTTP/1.1", 8) == 0;
	const char *names[] = {"Connection", "Proxy-Connection"};
	int close = !http11, keep = 0;
	for (unsigned i = 0; i < (request->via_proxy ? 2u : 1u); ++i)
		if ((value = header_value(request->response_header, names[i], &value_length)) != NULL) {
			for (size_t at = 0; at + 5 <= value_length; ++at) {
				if (strncasecmp(value + at, "close", 5) == 0)
					close = 1, keep = 0;
				if (at + 10 <= value_length && strncasecmp(value + at, "keep-alive", 10) == 0 && !close)
					keep = 1;
			}
		}
	request->keep = request->body_mode != BODY_UNTIL_CLOSE && (!close || keep) && !request->tunnel_refused;
	return 0;
}

/* The request's socket given back to its connection once its response is over (keep-alive), or
 * closed: with the lock held */
static void park(Object *request)
{
	Object *connection = find(request->parent, KIND_CONNECTION);
	int kept = request->keep && request->settings.keep_alive == 1 && connection != NULL && !connection->has_idle &&
	           request->socket.fd >= 0 && !request->socket.aborted && request->pending_offset >= request->pending_size;
	if (!kept) {
		close_socket(request);
		return;
	}
	connection->idle_socket = request->socket;
	connection->idle_tls = request->tls;
	vh_tls_rebind(connection->idle_tls, &connection->idle_socket);
	memcpy(connection->idle_host, request->reached_host, sizeof(connection->idle_host));
	connection->idle_port = request->reached_port;
	connection->idle_https = request->reached_https;
	connection->idle_proxy = request->socket_proxy;
	connection->idle_proxy_port = request->socket_proxy_port;
	connection->has_idle = 1;
	request->socket_proxy = NULL;
	request->tls = NULL;
	request->socket.fd = -1;
	request->keep = 0;
	VH_VERBOSE("request %d: socket %d kept for connection %d", request->id, connection->idle_socket.fd, connection->id);
}

/* The connection's kept socket for the request, when it goes where this one would: 1 when taken */
static int take_idle(Object *request, const Url *url, const char *proxy, unsigned short proxy_port)
{
	vh_lock();
	Object *connection = find(request->parent, KIND_CONNECTION);
	int match = connection != NULL && connection->has_idle && connection->idle_https == url->https &&
	            connection->idle_port == url->port && strcmp(connection->idle_host, url->host) == 0 &&
	            (proxy == NULL ? connection->idle_proxy == NULL
	                           : connection->idle_proxy != NULL && strcmp(connection->idle_proxy, proxy) == 0 &&
	                                 connection->idle_proxy_port == proxy_port);
	if (match) {
		unsigned int send_us = request->socket.send_timeout_us, recv_us = request->socket.recv_timeout_us;
		request->socket = connection->idle_socket;
		request->socket.aborted = 0;
		request->socket.send_timeout_us = send_us;
		request->socket.recv_timeout_us = recv_us;
		request->tls = connection->idle_tls;
		vh_tls_rebind(request->tls, &request->socket);
		request->socket_proxy = connection->idle_proxy;
		request->socket_proxy_port = connection->idle_proxy_port;
		connection->idle_proxy = NULL;
		connection->idle_tls = NULL;
		connection->idle_socket.fd = -1;
		connection->has_idle = 0;
	}
	vh_unlock();
	if (!match)
		return 0;
	if (vh_net_reusable(&request->socket)) {
		VH_VERBOSE("request %d: the connection's socket %d again", request->id, request->socket.fd);
		return 1;
	}
	VH_VERBOSE("request %d: the connection's kept socket was closed", request->id);
	close_socket(request);
	return 0;
}

/* Through the proxy to url's server, for https: CONNECT. 0 when it's through, 1 when the proxy
 * refused (its answer is the request's response, a 407 among them), or an error */
static int tunnel(Object *request, const Plan *plan, const Url *url)
{
	const char *agent = app_header(&plan->settings, "User-Agent");
	size_t size = 128 + 2 * strlen(url->host) + (agent != NULL ? strlen(agent) : 0) +
	              (plan->proxy_authorization != NULL ? strlen(plan->proxy_authorization) : 0);
	char *head = vh_alloc(size);
	if (head == NULL)
		return VH_ERROR_OUT_OF_MEMORY;
	int used = snprintf(head, size, "CONNECT %s:%u HTTP/1.%d\r\nHost: %s:%u\r\n", url->host, url->port,
	                    plan->http_version, url->host, url->port);
	if (agent != NULL)
		used += snprintf(head + used, size - (size_t)used, "User-Agent: %s\r\n", agent);
	if (plan->proxy_authorization != NULL)
		used += snprintf(head + used, size - (size_t)used, "Proxy-Authorization: %s\r\n", plan->proxy_authorization);
	used += snprintf(head + used, size - (size_t)used, "\r\n");
	VH_VERBOSE("request %d: %.*s", request->id, used > 2 ? used - 2 : used, head);
	int rc = vh_net_send(&request->socket, head, (size_t)used);
	vh_free(head);
	unsigned int max = plan->settings.header_max != 0 ? plan->settings.header_max : RESPONSE_HEADER_MAX;
	if (rc < 0 || (rc = read_response_header(request, max)) < 0 || (rc = take_response(request, METHOD_GET)) < 0)
		return rc;
	if (request->status >= 200 && request->status < 300) {
		vh_free(request->response_header);
		request->response_header = NULL;
		request->pending_offset = request->pending_size = 0;
		return 0;
	}
	VH_LOG("request %d: the proxy refused the CONNECT: HTTP %d", request->id, request->status);
	request->tunnel_refused = 1;
	return 1;
}

static int exchange_once(Object *request, const Plan *plan, const Url *url, const char *target,
                         const char *full_url, const void *body, size_t body_size, int reuse)
{
	cache_release(request);
	request_reset(request);
	request->socket.aborted = 0;
	request->socket.send_timeout_us = plan->settings.send_timeout_us;
	request->socket.recv_timeout_us = plan->settings.recv_timeout_us;
	request->ssl_error = 0;
	request->ssl_detail = 0;
	request->tunnel_refused = 0;
	int proxy = plan->settings.proxy_on && plan->settings.proxy_host != NULL && plan->settings.proxy_host[0] != '\0';
	request->via_proxy = proxy;
	/* The cookies for it, as the app's callback lets them go */
	char *cookie = NULL;
	if (plan->settings.cookie && (cookie = vh_cookie_header(url->host, target, url->https)) != NULL &&
	    plan->settings.cookie_send != NULL &&
	    ((CookieSendCallback)plan->settings.cookie_send)(request->id, full_url, cookie,
	                                                     plan->settings.cookie_send_argument) < 0) {
		VH_VERBOSE("request %d: its cookies held back by the app", request->id);
		vh_free(cookie);
		cookie = NULL;
	}
	char *head = NULL;
	int rc = 0;
	request->reused = reuse && plan->settings.keep_alive == 1 &&
	                  take_idle(request, url, proxy ? plan->settings.proxy_host : NULL, plan->settings.proxy_port);
	if (!request->reused) {
		rc = vh_net_connect(&request->socket, proxy ? plan->settings.proxy_host : url->host,
		                    proxy ? plan->settings.proxy_port : url->port, plan->settings.resolve_timeout_us,
		                    plan->settings.resolve_retry, plan->settings.connect_timeout_us, plan->settings.nodelay);
		if (rc < 0)
			goto out;
		if (proxy) {
			request->socket_proxy = vh_strdup(plan->settings.proxy_host);
			request->socket_proxy_port = plan->settings.proxy_port;
		}
	}
	if (url->https && !request->reused) {
		if (proxy && (rc = tunnel(request, plan, url)) != 0) {
			if (rc > 0)
				rc = 0;
			goto out;
		}
		VhHttpsCheck check = {plan->settings.https_private != 0 ? plan->settings.https_private : https_options,
		                      plan->settings.ssl_callback, plan->settings.ssl_argument};
		rc = vh_tls_start(&request->tls, &request->socket, url->host, &check, &request->ssl_error,
		                  &request->ssl_detail);
		if (rc < 0)
			goto out;
	}
	/* Through a proxy, plain http names the whole URL and carries the proxy's login */
	int absolute = proxy && !url->https;
	const char *authorization = plan->authorization, *proxy_authorization = absolute ? plan->proxy_authorization : NULL;
	size_t capacity = 512 + strlen(target) + 2 * strlen(url->host) + (cookie != NULL ? strlen(cookie) : 0) +
	                  (authorization != NULL ? strlen(authorization) : 0) +
	                  (proxy_authorization != NULL ? strlen(proxy_authorization) : 0) +
	                  (plan->if_modified_since != NULL ? strlen(plan->if_modified_since) : 0) +
	                  (plan->if_none_match != NULL ? strlen(plan->if_none_match) : 0);
	for (unsigned i = 0; i < plan->settings.header_count; ++i)
		capacity += strlen(plan->settings.headers[i].name) + strlen(plan->settings.headers[i].value) + 4;
	head = vh_alloc(capacity);
	if (head == NULL) {
		rc = VH_ERROR_OUT_OF_MEMORY;
		goto out;
	}
	int default_port = url->port == (url->https ? 443 : 80);
	int used = absolute ? snprintf(head, capacity, "%s http://%s", method_name(plan->method), url->host)
	                    : snprintf(head, capacity, "%s ", method_name(plan->method));
	if (absolute && !default_port)
		used += snprintf(head + used, capacity - (size_t)used, ":%u", url->port);
	used += snprintf(head + used, capacity - (size_t)used, "%s HTTP/1.%d\r\n", target, plan->http_version);
	used += snprintf(head + used, capacity - (size_t)used, default_port ? "Host: %s\r\n" : "Host: %s:%u\r\n",
	                 url->host, url->port);
	int has_length = 0, has_connection = 0;
	for (unsigned i = 0; i < plan->settings.header_count; ++i) {
		const Header *h = &plan->settings.headers[i];
		has_length |= strcasecmp(h->name, "Content-Length") == 0;
		has_connection |= strcasecmp(h->name, "Connection") == 0 || strcasecmp(h->name, "Proxy-Connection") == 0;
		/* What this send sets itself, in place of the app's */
		if (strcasecmp(h->name, "Host") == 0 || (cookie != NULL && strcasecmp(h->name, "Cookie") == 0) ||
		    (authorization != NULL && strcasecmp(h->name, "Authorization") == 0) ||
		    (proxy_authorization != NULL && strcasecmp(h->name, "Proxy-Authorization") == 0) ||
		    (plan->if_modified_since != NULL && strcasecmp(h->name, "If-Modified-Since") == 0) ||
		    (plan->if_none_match != NULL && strcasecmp(h->name, "If-None-Match") == 0))
			continue;
		used += snprintf(head + used, capacity - (size_t)used, "%s: %s\r\n", h->name, h->value);
	}
	if (cookie != NULL)
		used += snprintf(head + used, capacity - (size_t)used, "Cookie: %s\r\n", cookie);
	if (authorization != NULL)
		used += snprintf(head + used, capacity - (size_t)used, "Authorization: %s\r\n", authorization);
	if (proxy_authorization != NULL)
		used += snprintf(head + used, capacity - (size_t)used, "Proxy-Authorization: %s\r\n", proxy_authorization);
	if (plan->if_modified_since != NULL)
		used += snprintf(head + used, capacity - (size_t)used, "If-Modified-Since: %s\r\n", plan->if_modified_since);
	if (plan->if_none_match != NULL)
		used += snprintf(head + used, capacity - (size_t)used, "If-None-Match: %s\r\n", plan->if_none_match);
	unsigned long long length = plan->content_length != 0 ? plan->content_length : body_size;
	if (!has_length && (plan->method == METHOD_POST || length != 0))
		used += snprintf(head + used, capacity - (size_t)used, "Content-Length: %llu\r\n", length);
	if (!has_connection)
		used += snprintf(head + used, capacity - (size_t)used, "%s: %s\r\n",
		                 absolute ? "Proxy-Connection" : "Connection",
		                 plan->settings.keep_alive == 1 ? "Keep-Alive" : "close");
	used += snprintf(head + used, capacity - (size_t)used, "\r\n");
	VH_VERBOSE("request %d: %.*s", request->id, used > 2 ? used - 2 : used, head);
	rc = transport_send(request, head, (size_t)used);
	if (rc == 0 && body != NULL && body_size != 0)
		rc = transport_send(request, body, body_size);
	if (rc < 0)
		goto out;
	/* An answer without a status line is HTTP/0.9's when the app takes those */
	if (plan->settings.http09) {
		rc = fill(request);
		if (rc <= 0) {
			rc = rc < 0 ? rc : VH_ERROR_BAD_RESPONSE;
			goto out;
		}
		if (request->pending_size - request->pending_offset >= 5 &&
		    memcmp(request->pending + request->pending_offset, "HTTP/", 5) != 0) {
			static const char header[] = "HTTP/0.9 200 OK\r\n\r\n";
			if ((request->response_header = vh_strdup(header)) == NULL) {
				rc = VH_ERROR_OUT_OF_MEMORY;
				goto out;
			}
			request->response_header_size = sizeof(header) - 1;
			request->status = 200;
			request->body_mode = BODY_UNTIL_CLOSE;
			request->response_length = -1;
			rc = 0;
			goto reached;
		}
	}
	unsigned int max = plan->settings.header_max != 0 ? plan->settings.header_max : RESPONSE_HEADER_MAX;
	if ((rc = read_response_header(request, max)) < 0 || (rc = take_response(request, plan->method)) < 0)
		goto out;
reached:
	memcpy(request->reached_host, url->host, sizeof(request->reached_host));
	request->reached_port = url->port;
	request->reached_https = url->https;
out:
	vh_free(head);
	vh_free(cookie);
	return rc;
}

/* One exchange, on the connection's kept socket when it has one for the server. A kept socket the
 * server had closed by then fails before any answer: the exchange is made again on a new one */
static int exchange(Object *request, const Plan *plan, const Url *url, const char *target, const char *full_url,
                    const void *body, size_t body_size)
{
	int rc = exchange_once(request, plan, url, target, full_url, body, body_size, 1);
	if (rc < 0 && request->reused && !request->socket.aborted && request->response_header == NULL &&
	    rc != VH_ERROR_OUT_OF_MEMORY && rc != VH_ERROR_TIMEOUT) {
		VH_LOG("request %d: the kept socket failed (0x%08X): again on a new one", request->id, (unsigned)rc);
		rc = exchange_once(request, plan, url, target, full_url, body, body_size, 0);
	}
	return rc;
}

/* Where a redirect's Location goes, against the URL it came from: 0 with the new URL in out */
static int redirect_target(const Url *from, const char *location, size_t length, char *out, size_t size)
{
	if (length >= size)
		return -1;
	if (length > 7 && (strncasecmp(location, "http://", 7) == 0 || strncasecmp(location, "https://", 8) == 0)) {
		memcpy(out, location, length);
		out[length] = '\0';
		return 0;
	}
	const char *scheme = from->https ? "https" : "http";
	int port = from->port != (from->https ? 443 : 80);
	int used = port ? snprintf(out, size, "%s://%s:%u", scheme, from->host, from->port)
	                : snprintf(out, size, "%s://%s", scheme, from->host);
	if (length > 0 && location[0] == '/')
		return snprintf(out + used, size - (size_t)used, "%.*s", (int)length, location) < (int)(size - (size_t)used) ? 0 : -1;
	/* Relative to the old path's folder */
	size_t folder = strcspn(from->path, "?#");
	while (folder > 0 && from->path[folder - 1] != '/')
		--folder;
	return snprintf(out + used, size - (size_t)used, "%.*s%.*s", (int)(folder != 0 ? folder : 1),
	                   folder != 0 ? from->path : "/", (int)length, location) < (int)(size - (size_t)used) ? 0 : -1;
}

/* ---- the exports: setting up ---- */

int vh_sceHttpInit(unsigned int pool_size)
{
	int rc = vh_lock_init();
	if (rc < 0)
		return rc;
	vh_lock();
	if (initialized) {
		vh_unlock();
		return VH_ERROR_ALREADY_INITED;
	}
	rc = vh_pool_init(pool_size);
	if (rc == 0)
		rc = vh_store_init();
	if (rc == 0) {
		initialized = 1;
		app_pool_size = pool_size;
	}
	vh_unlock();
	if (rc == 0)
		vh_auth_init();
	VH_LOG("sceHttpInit(%u): 0x%08X (vitals-http " VH_VERSION ")", pool_size, (unsigned)rc);
	return rc;
}

int vh_sceHttpEnd(void)
{
	vh_lock();
	if (!initialized) {
		vh_unlock();
		return VH_ERROR_BEFORE_INIT;
	}
	for (unsigned i = 0; i < OBJECT_MAX; ++i)
		if (objects[i] != NULL) {
			if (objects[i]->busy)
				vh_net_abort(&objects[i]->socket);
			else
				destroy(objects[i]);
		}
	unsigned int size, used, peak;
	vh_pool_stats(&size, &used, &peak);
	initialized = 0;
	vh_unlock();
	release_dead();
	vh_cookie_end();
	vh_auth_end();
	vh_cache_term();
	/* Its buffers are the pool's, which goes now */
	vh_https_end();
	VH_LOG("sceHttpEnd: the pool's most in use %u of %u", peak, size);
	vh_redirect_clear();
	vh_pool_term();
	return 0;
}

/* Every call but the first ones answers this before init */
#define REQUIRE_INIT()                                                                                    \
	do {                                                                                                  \
		if (!initialized)                                                                                 \
			return VH_ERROR_BEFORE_INIT;                                                                  \
	} while (0)

/* A header added at the end of settings, as sceHttpAddExtraHeader's mode 1: 0, or an error */
static int add_header(Settings *settings, const char *name, const char *value)
{
	if (settings->header_count == HEADERS_MAX)
		return VH_ERROR_OUT_OF_SIZE;
	char *copy_name = vh_strdup(name), *copy_value = vh_strdup(value);
	if (copy_name == NULL || copy_value == NULL) {
		vh_free(copy_name);
		vh_free(copy_value);
		return VH_ERROR_OUT_OF_MEMORY;
	}
	settings->headers[settings->header_count++] = (Header){copy_name, copy_value};
	return 0;
}

int vh_sceHttpCreateTemplate(const char *agent, int http_version, int auto_proxy)
{
	REQUIRE_INIT();
	/* As Sony's (6.61): the app's agent, as it is and only when it gave one, then three headers of
	 * its own, each a header of the template that the app can replace or delete */
	vh_lock();
	Object *object = create(KIND_TEMPLATE, NULL);
	int rc = VH_ERROR_OUT_OF_MEMORY;
	if (object != NULL) {
		object->http_version = http_version == 0 ? 0 : 1;
		Settings *s = &object->settings;
		s->proxy_auto = auto_proxy == 1;
		if ((agent == NULL || add_header(s, "User-Agent", agent) == 0) &&
		    add_header(s, "Accept", "*/*;q=0.01") == 0 && add_header(s, "Accept-Encoding", "") == 0 &&
		    add_header(s, "Accept-Charset", "iso-8859-1;q=0.01") == 0)
			rc = object->id;
		else
			destroy(object);
	}
	vh_unlock();
	VH_VERBOSE("sceHttpCreateTemplate(%s, %d, %d): %d", agent != NULL ? agent : "-", http_version, auto_proxy, rc);
	return rc;
}

int vh_sceHttpCloneTemplate(int id)
{
	REQUIRE_INIT();
	vh_lock();
	Object *source = find(id, KIND_TEMPLATE), *object = NULL;
	int rc = VH_ERROR_INVALID_ID;
	if (source != NULL && (object = create(KIND_TEMPLATE, source)) != NULL) {
		object->parent = 0;
		object->http_version = source->http_version;
		rc = object->id;
	} else if (source != NULL)
		rc = VH_ERROR_OUT_OF_MEMORY;
	vh_unlock();
	return rc;
}

int vh_sceHttpDeleteTemplate(int id)
{
	REQUIRE_INIT();
	vh_lock();
	int rc = delete_tree(id, KIND_TEMPLATE);
	vh_unlock();
	release_dead();
	return rc;
}

static int new_connection(int template_id, const char *host, int https, unsigned short port, int keep_alive)
{
	vh_lock();
	Object *parent = find(template_id, KIND_TEMPLATE);
	int rc = VH_ERROR_INVALID_ID;
	if (parent != NULL) {
		Object *object = create(KIND_CONNECTION, parent);
		rc = VH_ERROR_OUT_OF_MEMORY;
		if (object != NULL) {
			strncpy(object->host, host, HOST_MAX - 1);
			object->https = https;
			object->port = port;
			/* As Sony's: the argument, in place of the template's setting */
			object->settings.keep_alive = keep_alive;
			rc = object->id;
		}
	}
	vh_unlock();
	return rc;
}

int vh_sceHttpCreateConnection(int template_id, const char *host, const char *scheme, unsigned int port, int keep_alive)
{
	REQUIRE_INIT();
	if (host == NULL || scheme == NULL || host[0] == '\0' || strlen(host) >= HOST_MAX)
		return VH_ERROR_INVALID_VALUE;
	int https = strcasecmp(scheme, "https") == 0;
	if (!https && strcasecmp(scheme, "http") != 0)
		return VH_ERROR_UNKNOWN_SCHEME;
	int rc = new_connection(template_id, host, https, (unsigned short)(port != 0 ? port : https ? 443 : 80), keep_alive);
	VH_VERBOSE("sceHttpCreateConnection(%d, %s, %s, %u, %d): %d", template_id, host, scheme, port, keep_alive, rc);
	return rc;
}

int vh_sceHttpCreateConnectionWithURL(int template_id, const char *url, int keep_alive)
{
	REQUIRE_INIT();
	if (url == NULL)
		return VH_ERROR_INVALID_VALUE;
	Url parts;
	int rc = parse_url(url, &parts);
	if (rc == 0)
		rc = new_connection(template_id, parts.host, parts.https, parts.port, keep_alive);
	VH_VERBOSE("sceHttpCreateConnectionWithURL(%d, %s, %d): %d", template_id, url, keep_alive, rc);
	return rc;
}

int vh_sceHttpDeleteConnection(int id)
{
	REQUIRE_INIT();
	vh_lock();
	int rc = delete_tree(id, KIND_CONNECTION);
	vh_unlock();
	release_dead();
	return rc;
}

static int new_request(int connection_id, int method, const char *path_or_url, int with_url,
                       unsigned long long content_length)
{
	if (path_or_url == NULL)
		return VH_ERROR_INVALID_VALUE;
	if (method < METHOD_GET || method > METHOD_HEAD)
		return VH_ERROR_UNKNOWN_METHOD;
	Url parts;
	if (with_url) {
		int rc = parse_url(path_or_url, &parts);
		if (rc < 0)
			return rc;
	}
	vh_lock();
	Object *parent = find(connection_id, KIND_CONNECTION);
	int rc = VH_ERROR_INVALID_ID;
	if (parent != NULL) {
		Object *object = create(KIND_REQUEST, parent);
		rc = VH_ERROR_OUT_OF_MEMORY;
		if (object != NULL) {
			object->method = method;
			object->content_length = content_length;
			/* The request's whole URL, with its connection's server unless it names its own */
			size_t size = strlen(path_or_url) + HOST_MAX + 32;
			object->path = vh_alloc(size);
			if (object->path == NULL)
				destroy(object);
			else {
				if (with_url)
					snprintf(object->path, size, "%s", path_or_url);
				else
					snprintf(object->path, size, "%s://%s:%u%s%s", parent->https ? "https" : "http",
					            parent->host, parent->port, path_or_url[0] == '/' ? "" : "/", path_or_url);
				rc = object->id;
			}
		}
	}
	vh_unlock();
	return rc;
}

int vh_sceHttpCreateRequest(int connection_id, int method, const char *path, unsigned long long content_length)
{
	REQUIRE_INIT();
	int rc = new_request(connection_id, method, path, 0, content_length);
	VH_VERBOSE("sceHttpCreateRequest(%d, %d, %s): %d", connection_id, method, path != NULL ? path : "-", rc);
	return rc;
}

int vh_sceHttpCreateRequestWithURL(int connection_id, int method, const char *url, unsigned long long content_length)
{
	REQUIRE_INIT();
	int rc = new_request(connection_id, method, url, 1, content_length);
	VH_VERBOSE("sceHttpCreateRequestWithURL(%d, %d, %s): %d", connection_id, method, url != NULL ? url : "-", rc);
	return rc;
}

int vh_sceHttpDeleteRequest(int id)
{
	REQUIRE_INIT();
	vh_lock();
	int rc = delete_tree(id, KIND_REQUEST);
	vh_unlock();
	release_dead();
	return rc;
}

/* ---- the exports: requests ---- */

/* The request, marked busy, with what it sends with: 0, or an error (lock not held either way) */
static int take(int id, Object **out, Plan *plan)
{
	vh_lock();
	Object *request = find(id, KIND_REQUEST);
	if (request == NULL) {
		vh_unlock();
		return VH_ERROR_INVALID_ID;
	}
	if (request->busy) {
		vh_unlock();
		return VH_ERROR_BUSY;
	}
	if (plan != NULL) {
		memset(plan, 0, sizeof(*plan));
		Object *connection = find(request->parent, KIND_CONNECTION);
		Object *template_ = connection != NULL ? find(connection->parent, KIND_TEMPLATE) : NULL;
		plan->method = request->method;
		plan->http_version = template_ != NULL ? template_->http_version : 1;
		plan->content_length = request->content_length;
		if (settings_copy(&plan->settings, &request->settings) < 0) {
			vh_unlock();
			return VH_ERROR_OUT_OF_MEMORY;
		}
	}
	request->busy = 1;
	*out = request;
	vh_unlock();
	return 0;
}

/* The call on it is over; a request deleted meanwhile is freed now */
static void give_back(Object *request)
{
	vh_lock();
	request->busy = 0;
	if (request->doomed)
		destroy(request);
	vh_unlock();
	release_dead();
}

/* A proxy's server as given (a URL or a host, with a port or not): the host (vh_free it), and the
 * port the text names into *port when none was given */
static char *proxy_host_of(const char *text, unsigned short *port)
{
	const char *scheme = strstr(text, "://");
	const char *at = scheme != NULL ? scheme + 3 : text;
	size_t length = strcspn(at, "/:?#");
	if (at[length] == ':' && *port == 0) {
		unsigned long number = strtoul(at + length + 1, NULL, 10);
		if (number > 0 && number < 65536)
			*port = (unsigned short)number;
	}
	return vh_strndup(at, length);
}

/* The network configuration's proxy into settings (Sony reads it at each send, and at sceHttpSetProxy):
 * 0, or sceNetApctlGetInfo's error */
static int proxy_from_network(Settings *settings)
{
	union SceNetApctlInfo info;
	memset(&info, 0, sizeof(info));
	int rc = sceNetApctlGetInfo(PSP_NET_APCTL_INFO_USE_PROXY, &info);
	if (rc < 0)
		return rc;
	settings->proxy_on = info.useProxy == 1;
	if (!settings->proxy_on)
		return 0;
	if ((rc = sceNetApctlGetInfo(PSP_NET_APCTL_INFO_PROXY_PORT, &info)) < 0)
		return rc;
	unsigned short port = info.proxyPort;
	if ((rc = sceNetApctlGetInfo(PSP_NET_APCTL_INFO_PROXY_URL, &info)) < 0)
		return rc;
	info.proxyUrl[sizeof(info.proxyUrl) - 1] = '\0';
	char *host = proxy_host_of(info.proxyUrl, &port);
	if (host == NULL)
		return VH_ERROR_OUT_OF_MEMORY;
	vh_free(settings->proxy_host);
	settings->proxy_host = host;
	settings->proxy_port = port;
	return 0;
}

/* Whether a request may use the cache, as Sony's: one set up, a GET, no Range of its own */
static int cache_mode_for(const Plan *plan)
{
	int mode = plan->settings.cache;
	if (mode == 0 || !vh_cache_ready(mode) || plan->method != METHOD_GET ||
	    app_header(&plan->settings, "Range") != NULL || app_header(&plan->settings, "Content-Range") != NULL)
		return 0;
	return mode;
}

/* The response from a cache entry (the request now holds its pin): 0, or an error */
static int serve_cached(Object *request, int mode, VhCacheEntry *entry, unsigned int generation, const char *url)
{
	cache_release(request);
	request_reset(request);
	request->response_header = vh_strndup(vh_cache_header(entry), vh_cache_header_size(entry));
	if (request->response_header == NULL) {
		vh_cache_unpin(mode, entry, generation);
		return VH_ERROR_OUT_OF_MEMORY;
	}
	request->response_header_size = vh_cache_header_size(entry);
	const char *space = strchr(request->response_header, ' ');
	request->status = space != NULL ? atoi(space + 1) : 200;
	request->body_mode = BODY_CACHE;
	request->response_length = vh_cache_body_size(entry);
	request->cache_entry = entry;
	request->cache_mode = mode;
	request->cache_generation = generation;
	request->cache_offset = 0;
	Url parts;
	if (parse_url(url, &parts) == 0) {
		memcpy(request->reached_host, parts.host, sizeof(request->reached_host));
		request->reached_port = parts.port;
		request->reached_https = parts.https;
	}
	VH_LOG("request %d: %s from the cache (%u bytes)", request->id, url, vh_cache_body_size(entry));
	return 0;
}

/* A cached response's validator, for a send that checks it */
static char *cached_value(VhCacheEntry *entry, const char *name)
{
	char *header = vh_strndup(vh_cache_header(entry), vh_cache_header_size(entry));
	if (header == NULL)
		return NULL;
	size_t length = 0;
	const char *value = header_value(header, name, &length);
	char *copy = value != NULL ? vh_strndup(value, length) : NULL;
	vh_free(header);
	return copy;
}

/* The response's Set-Cookie (and Set-Cookie2) headers into the store, as the app's callback lets them */
static void take_cookies(Object *request, const Plan *plan, const Url *url, const char *target, const char *full_url)
{
	if (!plan->settings.cookie || request->tunnel_refused || request->response_header == NULL)
		return;
	for (int pass = 0; pass < 2; ++pass) {
		const char *name = pass == 0 ? "Set-Cookie" : "Set-Cookie2";
		size_t name_length = strlen(name);
		unsigned int taken = 0;
		for (const char *line = strstr(request->response_header, "\r\n"); line != NULL; line = strstr(line, "\r\n")) {
			line += 2;
			if (strncasecmp(line, name, name_length) != 0 || line[name_length] != ':')
				continue;
			if (pass == 0 && taken == SET_COOKIES_MAX)
				break;
			const char *value = line + name_length + 1;
			while (*value == ' ' || *value == '\t')
				++value;
			const char *end = strstr(value, "\r\n");
			unsigned int length = (unsigned int)(end != NULL ? (size_t)(end - value) : strlen(value));
			if (plan->settings.cookie_recv != NULL &&
			    ((CookieRecvCallback)plan->settings.cookie_recv)(request->id, full_url, value, length,
			                                                     plan->settings.cookie_recv_argument) < 0)
				continue;
			int rc = vh_cookie_store(url->host, target, value, length);
			VH_VERBOSE("request %d: cookie %.*s: 0x%08X", request->id, (int)(length < 64 ? length : 64), value,
			           (unsigned)rc);
			++taken;
		}
	}
}

static int is_redirect(int status)
{
	return status == 300 || status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
}

static int send_request(int id, const void *data, unsigned int size, int cache_first)
{
	REQUIRE_INIT();
	Object *request;
	Plan plan;
	int rc = take(id, &request, &plan);
	if (rc < 0)
		return rc;
	if (request->state != STATE_CREATED && request->state != STATE_FAILED && request->state != STATE_DONE) {
		settings_free(&plan.settings);
		give_back(request);
		return VH_ERROR_AFTER_SEND;
	}
	request->state = STATE_SENDING;
	char *url = vh_strdup(request->path);
	uint64_t started = vh_clock_us();
	rc = url != NULL ? 0 : VH_ERROR_OUT_OF_MEMORY;
	unsigned int recv_timeout_us = plan.settings.recv_timeout_us;
	/* The network configuration's proxy, as it is now */
	if (plan.settings.proxy_auto && proxy_from_network(&plan.settings) < 0)
		plan.settings.proxy_on = 0;
	/* The cache: its entry for the URL answers a cache-first send, and is checked by a send */
	int cache_mode = cache_mode_for(&plan), served = 0;
	unsigned int cached_generation = 0;
	VhCacheEntry *cached = cache_mode != 0 && url != NULL ? vh_cache_find(cache_mode, request->path, &cached_generation) : NULL;
	if (cached != NULL && cache_first) {
		rc = serve_cached(request, cache_mode, cached, cached_generation, request->path);
		cached = NULL;
		served = rc == 0;
	} else if (cached != NULL) {
		plan.if_modified_since = cached_value(cached, "Last-Modified");
		plan.if_none_match = cached_value(cached, "ETag");
	}
	VhAuthState server = {NULL, NULL}, proxy = {NULL, NULL};
	int auth_sends = 0;
	for (int redirects = 0; rc == 0 && !served;) {
		/* The URL as the list sends it: the app's, then each Location */
		char *redirected = vh_redirect_url(url);
		if (redirected != NULL) {
			vh_free(url);
			url = redirected;
		}
		vh_lock();
		vh_free(request->current_url);
		request->current_url = vh_strdup(url);
		vh_unlock();
		Url parts;
		if ((rc = parse_url(url, &parts)) < 0)
			break;
		char *target = origin_target(&parts);
		if (target == NULL) {
			rc = VH_ERROR_OUT_OF_MEMORY;
			break;
		}
		plan.settings.recv_timeout_us = recv_timeout_us;
		if (recv_timeout_us != 0 && recv_timeout_us < REDIRECT_RECV_TIMEOUT_US && vh_redirect_is_target(parts.host)) {
			VH_VERBOSE("request %d: recv timeout %u -> %u us (redirected host)", id, recv_timeout_us,
			           REDIRECT_RECV_TIMEOUT_US);
			plan.settings.recv_timeout_us = REDIRECT_RECV_TIMEOUT_US;
		}
		/* Where the logins are for: the server, and the proxy */
		int via_proxy = plan.settings.proxy_on && plan.settings.proxy_host != NULL && plan.settings.proxy_host[0] != '\0';
		VhAuthPlace place = {id, parts.https, parts.host, parts.port, target, method_name(plan.method), target,
		                     parts.user, parts.password, parts.user_length, parts.password_length,
		                     (VhAuthCallback)plan.settings.auth_callback, plan.settings.auth_argument,
		                     (VhAuthCB)plan.settings.auth_cb};
		VhAuthPlace proxy_place = place;
		proxy_place.https = 0;
		proxy_place.host = via_proxy ? plan.settings.proxy_host : "";
		proxy_place.port = plan.settings.proxy_port;
		proxy_place.path = "/";
		proxy_place.user = proxy_place.password = NULL;
		proxy_place.user_length = proxy_place.password_length = 0;
		char *first = NULL, *proxy_first = NULL;
		plan.authorization = server.header;
		if (plan.authorization == NULL && plan.settings.auth)
			plan.authorization = first = vh_auth_preemptive(0, &place);
		plan.proxy_authorization = proxy.header;
		if (plan.proxy_authorization == NULL && via_proxy && plan.settings.proxy_auth)
			plan.proxy_authorization = proxy_first = vh_auth_preemptive(1, &proxy_place);
		rc = exchange(request, &plan, &parts, target, url, data, size);
		vh_free(first);
		vh_free(proxy_first);
		if (rc < 0) {
			vh_free(target);
			break;
		}
		take_cookies(request, &plan, &parts, target, url);
		int status = request->status;
		/* The logins just sent: confirmed, or asked for again */
		vh_auth_answered(&server, status == 401);
		vh_auth_answered(&proxy, status == 407);
		if (auth_sends < AUTH_RETRIES_MAX &&
		    ((status == 401 && plan.settings.auth && vh_auth_challenge(&server, 0, request->response_header, &place)) ||
		     (status == 407 && request->via_proxy && plan.settings.proxy_auth &&
		      vh_auth_challenge(&proxy, 1, request->response_header, &proxy_place)))) {
			VH_LOG("request %d: HTTP %d, sent again with a login", id, status);
			++auth_sends;
			vh_free(target);
			continue;
		}
		vh_free(target);
		/* Not changed: the cached response */
		if (status == 304 && cached != NULL) {
			rc = serve_cached(request, cache_mode, cached, cached_generation, request->path);
			cached = NULL;
			served = rc == 0;
			break;
		}
		size_t length = 0;
		const char *location = header_value(request->response_header, "Location", &length);
		if (!plan.settings.redirect || location == NULL || redirects >= REDIRECTS_MAX || !is_redirect(status) ||
		    request->tunnel_refused)
			break;
		/* As browsers: a redirected POST becomes a GET, without its body, but for 307 and 308 */
		int method = plan.method;
		if (status == 303 && method != METHOD_HEAD)
			method = METHOD_GET;
		else if ((status == 301 || status == 302) && method == METHOD_POST)
			method = METHOD_GET;
		if (plan.settings.redirect_callback != NULL) {
			char *copy = vh_strndup(location, length);
			int answer = copy != NULL ? ((RedirectCallback)plan.settings.redirect_callback)(
			                                id, status, &method, copy, plan.settings.redirect_argument)
			                          : -1;
			vh_free(copy);
			if (answer < 0) {
				VH_LOG("request %d: HTTP %d, not followed (the app's callback: %d)", id, status, answer);
				break;
			}
			if (method < METHOD_GET || method > METHOD_HEAD)
				method = plan.method;
		}
		char *next = vh_alloc(length + HOST_MAX + 512);
		if (next == NULL || redirect_target(&parts, location, length, next, length + HOST_MAX + 512) < 0) {
			vh_free(next);
			break;
		}
		VH_LOG("request %d: HTTP %d, to %s", id, status, next);
		vh_free(url);
		url = next;
		if (method != METHOD_POST && plan.method == METHOD_POST) {
			plan.content_length = 0;
			data = NULL;
			size = 0;
		}
		plan.method = method;
		/* A login is for the server that asked */
		vh_auth_release(&server);
		++redirects;
	}
	VH_LOG("%s %s: HTTP %d, 0x%08X, %u ms", method_name(plan.method), url != NULL ? url : "?",
	       rc == 0 ? request->status : 0, (unsigned)rc, (unsigned)((vh_clock_us() - started) / 1000u));
	vh_auth_release(&server);
	vh_auth_release(&proxy);
	if (cached != NULL)
		vh_cache_unpin(cache_mode, cached, cached_generation);
	vh_free(plan.if_modified_since);
	vh_free(plan.if_none_match);
	/* A whole response of a known length goes into the cache as it's read, unless it says not to */
	if (rc == 0 && !served && cache_mode != 0 && request->status == 200 && request->body_mode == BODY_LENGTH &&
	    !request->tunnel_refused) {
		unsigned int max = plan.settings.cache_max != 0 ? plan.settings.cache_max : vh_cache_default_max(cache_mode);
		size_t length = 0;
		const char *control = header_value(request->response_header, "Cache-Control", &length);
		int no_store = control != NULL && length >= 8 && (strstr(control, "no-store") != NULL);
		if (!no_store && request->response_length >= 0 && (unsigned long long)request->response_length <= max) {
			request->store_entry = vh_cache_begin(cache_mode, request->path, request->response_header,
			                                      request->response_header_size, (unsigned int)request->response_length,
			                                      &request->store_generation);
			request->store_mode = cache_mode;
			if (request->store_entry != NULL && request->response_length == 0) {
				vh_cache_end(cache_mode, request->store_entry, request->store_generation);
				request->store_entry = NULL;
			}
		}
	}
	vh_free(url);
	settings_free(&plan.settings);
	if (rc < 0) {
		request->state = STATE_FAILED;
		request->status = 0;
		/* The socket's error, as Sony's, in place of the abort's */
		if (request->socket.aborted)
			rc = VH_ERROR_ABORTED;
		cache_release(request);
		request_reset(request);
	} else {
		request->state = STATE_RESPONDED;
		/* Nothing to read: the socket is done with now */
		if (request->body_mode == BODY_NONE || request->body_mode == BODY_CACHE ||
		    (request->body_mode == BODY_LENGTH && request->body_left == 0)) {
			vh_lock();
			park(request);
			vh_unlock();
		}
	}
	give_back(request);
	return rc;
}

int vh_sceHttpSendRequest(int id, const void *data, unsigned int size)
{
	return send_request(id, data, size, 0);
}

/* What the body gives next, into data: the bytes, 0 at its end, or an error */
static int read_body(Object *request, unsigned char *data, unsigned int size)
{
	switch (request->body_mode) {
	case BODY_NONE:
		return 0;
	case BODY_CACHE: {
		if (request->cache_entry == NULL || !vh_cache_alive(request->cache_mode, request->cache_generation))
			return VH_ERROR_BAD_RESPONSE;
		unsigned int left = vh_cache_body_size(request->cache_entry) - request->cache_offset;
		unsigned int count = size < left ? size : left;
		memcpy(data, vh_cache_body(request->cache_entry) + request->cache_offset, count);
		request->cache_offset += count;
		return (int)count;
	}
	case BODY_LENGTH:
		if (request->body_left == 0)
			return 0;
		if (size > request->body_left)
			size = (unsigned int)request->body_left;
		break;
	case BODY_CHUNKED:
		if (request->chunk_ended)
			return 0;
		if (request->body_left == 0) {
			char line[64];
			int rc = read_line(request, line, sizeof(line));
			/* The CRLF after the chunk before, which read_line gives as an empty line */
			if (rc == 0 && line[0] == '\0')
				rc = read_line(request, line, sizeof(line));
			if (rc < 0)
				return rc;
			char *end;
			request->body_left = strtoull(line, &end, 16);
			if (end == line)
				return VH_ERROR_CHUNK_ENC;
			if (request->body_left == 0) {
				/* The trailer, up to its blank line */
				do
					rc = read_line(request, line, sizeof(line));
				while (rc == 0 && line[0] != '\0');
				request->chunk_ended = 1;
				return 0;
			}
		}
		if (size > request->body_left)
			size = (unsigned int)request->body_left;
		break;
	default:
		break;
	}
	int have = fill(request);
	if (have <= 0) {
		if (have == 0 && request->body_mode != BODY_UNTIL_CLOSE)
			return VH_ERROR_BAD_RESPONSE;
		return have;
	}
	unsigned int count = (unsigned int)have < size ? (unsigned int)have : size;
	memcpy(data, request->pending + request->pending_offset, count);
	request->pending_offset += count;
	if (request->body_mode == BODY_LENGTH || request->body_mode == BODY_CHUNKED)
		request->body_left -= count;
	/* Into the cache as it's read: kept once it's all there */
	if (request->store_entry != NULL) {
		if (vh_cache_alive(request->store_mode, request->store_generation))
			vh_cache_write(request->store_entry, data, count);
		if (request->body_left == 0) {
			VhCacheEntry *entry = request->store_entry;
			request->store_entry = NULL;
			vh_cache_end(request->store_mode, entry, request->store_generation);
		}
	}
	return (int)count;
}

int vh_sceHttpReadData(int id, void *data, unsigned int size)
{
	REQUIRE_INIT();
	if (data == NULL && size != 0)
		return VH_ERROR_INVALID_VALUE;
	Object *request;
	int rc = take(id, &request, NULL);
	if (rc < 0)
		return rc;
	if (request->state == STATE_DONE)
		rc = 0;
	else if (request->state != STATE_RESPONDED)
		rc = VH_ERROR_BEFORE_SEND;
	else if (request->method == METHOD_HEAD)
		rc = VH_ERROR_READ_BY_HEAD_METHOD;
	else {
		rc = read_body(request, data, size);
		if (rc < 0) {
			VH_LOG("request %d: reading 0x%08X", id, (unsigned)rc);
			if (request->socket.aborted)
				rc = VH_ERROR_ABORTED;
			request->state = STATE_FAILED;
		} else if (rc == 0)
			request->state = STATE_DONE;
		/* The whole body read: the socket kept for the connection's next request, or closed; a
		 * failure closes it (the headers are kept) */
		if (rc == 0) {
			vh_lock();
			park(request);
			vh_unlock();
		} else if (rc < 0)
			close_socket(request);
	}
	give_back(request);
	return rc;
}

int vh_sceHttpAbortRequest(int id)
{
	REQUIRE_INIT();
	vh_lock();
	Object *request = find(id, KIND_REQUEST);
	if (request != NULL)
		vh_net_abort(&request->socket);
	vh_unlock();
	VH_LOG("sceHttpAbortRequest(%d)", id);
	return request != NULL ? 0 : VH_ERROR_INVALID_ID;
}

/* VitalsHttp's (the Vita's vitalsHttpGetUrl, its NID too): the URL request reqId goes to, the
 * redirect list applied, from the moment it's made, into url (size bytes, NUL-terminated), and its
 * size with the NUL into *required; with no url or too small a one only *required, and
 * VH_ERROR_OUT_OF_SIZE. 0, or VH_ERROR_BEFORE_INIT, VH_ERROR_INVALID_ID, VH_ERROR_INVALID_VALUE */
int vitalsHttpGetUrl(int reqId, char *url, unsigned int size, unsigned int *required)
{
	REQUIRE_INIT();
	if (required == NULL)
		return VH_ERROR_INVALID_VALUE;
	*required = 0;
	vh_lock();
	Object *request = find(reqId, KIND_REQUEST);
	char *text = request == NULL ? NULL : vh_strdup(request->current_url != NULL ? request->current_url : request->path);
	vh_unlock();
	if (request == NULL)
		return VH_ERROR_INVALID_ID;
	if (text == NULL)
		return VH_ERROR_OUT_OF_MEMORY;
	/* Not sent yet: where the list will send it */
	char *redirected = vh_redirect_url(text);
	if (redirected != NULL) {
		vh_free(text);
		text = redirected;
	}
	size_t length = strlen(text) + 1;
	*required = (unsigned int)length;
	int rc = url == NULL || size < length ? VH_ERROR_OUT_OF_SIZE : 0;
	if (rc == 0)
		memcpy(url, text, length);
	vh_free(text);
	return rc;
}

int vh_sceHttpGetStatusCode(int id, int *status)
{
	REQUIRE_INIT();
	if (status == NULL)
		return VH_ERROR_INVALID_VALUE;
	vh_lock();
	Object *request = find(id, KIND_REQUEST);
	int rc = request == NULL ? VH_ERROR_INVALID_ID
	         : request->state == STATE_RESPONDED || request->state == STATE_DONE ? 0 : VH_ERROR_BEFORE_SEND;
	if (rc == 0)
		*status = request->status;
	vh_unlock();
	return rc;
}

int vh_sceHttpGetContentLength(int id, unsigned long long *length)
{
	REQUIRE_INIT();
	if (length == NULL)
		return VH_ERROR_INVALID_VALUE;
	vh_lock();
	Object *request = find(id, KIND_REQUEST);
	int rc = request == NULL ? VH_ERROR_INVALID_ID
	         : request->state == STATE_RESPONDED || request->state == STATE_DONE ? 0 : VH_ERROR_BEFORE_SEND;
	if (rc == 0) {
		if (request->response_length < 0)
			rc = VH_ERROR_NO_CONTENT_LENGTH;
		else
			*length = (unsigned long long)request->response_length;
	}
	vh_unlock();
	return rc;
}

int vh_sceHttpGetAllHeader(int id, char **header, unsigned int *size)
{
	REQUIRE_INIT();
	if (header == NULL || size == NULL)
		return VH_ERROR_INVALID_VALUE;
	vh_lock();
	Object *request = find(id, KIND_REQUEST);
	int rc = request == NULL ? VH_ERROR_INVALID_ID : request->response_header != NULL ? 0 : VH_ERROR_BEFORE_SEND;
	if (rc == 0) {
		*header = request->response_header;
		*size = request->response_header_size;
	}
	vh_unlock();
	return rc;
}

int vh_sceHttpGetNetworkErrno(int id, int *error)
{
	REQUIRE_INIT();
	if (error == NULL)
		return VH_ERROR_INVALID_VALUE;
	vh_lock();
	Object *request = find(id, KIND_REQUEST);
	if (request != NULL)
		*error = request->socket.last_errno;
	vh_unlock();
	return request != NULL ? 0 : VH_ERROR_INVALID_ID;
}

int vh_sceHttpGetNetworkPspError(int id, int *error)
{
	return vh_sceHttpGetNetworkErrno(id, error);
}

/* ---- the exports: settings, on any object ---- */

static int with_settings(int id, void (*apply)(Settings *, unsigned int), unsigned int value)
{
	REQUIRE_INIT();
	vh_lock();
	Object *object = find(id, KIND_FREE);
	if (object != NULL)
		apply(&object->settings, value);
	vh_unlock();
	return object != NULL ? 0 : VH_ERROR_INVALID_ID;
}

static void set_resolve_timeout(Settings *s, unsigned int v) { s->resolve_timeout_us = v; }
static void set_resolve_retry(Settings *s, unsigned int v) { s->resolve_retry = (int)v; }
static void set_connect_timeout(Settings *s, unsigned int v) { s->connect_timeout_us = v; }
static void set_send_timeout(Settings *s, unsigned int v) { s->send_timeout_us = v; }
static void set_recv_timeout(Settings *s, unsigned int v) { s->recv_timeout_us = v; }
static void set_redirect(Settings *s, unsigned int v) { s->redirect = (int)v; }
static void set_keep_alive(Settings *s, unsigned int v) { s->keep_alive = (int)v; }
static void set_cookie(Settings *s, unsigned int v) { s->cookie = (int)v; }
static void set_auth(Settings *s, unsigned int v) { s->auth = (int)v; }
static void set_header_max(Settings *s, unsigned int v) { s->header_max = v; }
static void set_recv_block(Settings *s, unsigned int v) { s->recv_block = v; }

int vh_sceHttpSetResolveTimeOut(int id, unsigned int us) { return with_settings(id, set_resolve_timeout, us); }
int vh_sceHttpSetResolveRetry(int id, int count) { return with_settings(id, set_resolve_retry, (unsigned int)count); }
int vh_sceHttpSetConnectTimeOut(int id, unsigned int us) { return with_settings(id, set_connect_timeout, us); }
int vh_sceHttpSetSendTimeOut(int id, unsigned int us) { return with_settings(id, set_send_timeout, us); }
int vh_sceHttpSetRecvTimeOut(int id, unsigned int us) { return with_settings(id, set_recv_timeout, us); }
int vh_sceHttpEnableRedirect(int id) { return with_settings(id, set_redirect, 1); }
int vh_sceHttpDisableRedirect(int id) { return with_settings(id, set_redirect, 0); }
int vh_sceHttpEnableKeepAlive(int id) { return with_settings(id, set_keep_alive, 1); }
int vh_sceHttpDisableKeepAlive(int id) { return with_settings(id, set_keep_alive, 0); }
int vh_sceHttpEnableCookie(int id) { return with_settings(id, set_cookie, 1); }
int vh_sceHttpDisableCookie(int id) { return with_settings(id, set_cookie, 0); }
int vh_sceHttpEnableAuth(int id) { return with_settings(id, set_auth, 1); }
int vh_sceHttpDisableAuth(int id) { return with_settings(id, set_auth, 0); }
int vh_sceHttpSetResHeaderMaxSize(int id, unsigned int size) { return with_settings(id, set_header_max, size); }
int vh_sceHttpSetRecvBlockSize(int id, unsigned int size) { return with_settings(id, set_recv_block, size); }

int vh_sceHttpChangeHttpVersion(int id, int version)
{
	REQUIRE_INIT();
	vh_lock();
	Object *object = find(id, KIND_TEMPLATE);
	if (object != NULL)
		object->http_version = version == 0 ? 0 : 1;
	vh_unlock();
	return object != NULL ? 0 : VH_ERROR_INVALID_ID;
}

/* mode 0 puts the value in place of the header's, else it's added */
int vh_sceHttpAddExtraHeader(int id, const char *name, const char *value, int mode)
{
	REQUIRE_INIT();
	if (name == NULL || value == NULL || name[0] == '\0')
		return VH_ERROR_INVALID_VALUE;
	vh_lock();
	Object *object = find(id, KIND_FREE);
	int rc = object != NULL ? 0 : VH_ERROR_INVALID_ID;
	if (rc == 0) {
		Settings *s = &object->settings;
		unsigned i = 0;
		if (mode == 0)
			while (i < s->header_count && strcasecmp(s->headers[i].name, name) != 0)
				++i;
		else
			i = s->header_count;
		char *copy = vh_strdup(value);
		if (copy == NULL)
			rc = VH_ERROR_OUT_OF_MEMORY;
		else if (i < s->header_count) {
			vh_free(s->headers[i].value);
			s->headers[i].value = copy;
		} else if (s->header_count == HEADERS_MAX) {
			vh_free(copy);
			rc = VH_ERROR_OUT_OF_SIZE;
		} else if ((s->headers[i].name = vh_strdup(name)) == NULL) {
			vh_free(copy);
			rc = VH_ERROR_OUT_OF_MEMORY;
		} else {
			s->headers[i].value = copy;
			++s->header_count;
		}
	}
	vh_unlock();
	VH_VERBOSE("sceHttpAddExtraHeader(%d, %s: %s, %d): 0x%08X", id, name, value, mode, (unsigned)rc);
	return rc;
}

int vh_sceHttpDeleteHeader(int id, const char *name)
{
	REQUIRE_INIT();
	if (name == NULL)
		return VH_ERROR_INVALID_VALUE;
	vh_lock();
	Object *object = find(id, KIND_FREE);
	int rc = object != NULL ? VH_ERROR_NOT_FOUND : VH_ERROR_INVALID_ID;
	if (object != NULL) {
		Settings *s = &object->settings;
		for (unsigned i = 0; i < s->header_count;)
			if (strcasecmp(s->headers[i].name, name) == 0) {
				vh_free(s->headers[i].name);
				vh_free(s->headers[i].value);
				memmove(&s->headers[i], &s->headers[i + 1], (s->header_count - i - 1) * sizeof(Header));
				--s->header_count;
				rc = 0;
			} else
				++i;
	}
	vh_unlock();
	return rc;
}

/* ---- the exports: HTTPS (../../docs/libhttp-https.md) ---- */

/* The app's CAs, client certificate and key (https.c). As Sony's: no sceHttpInit check there; here
 * the pool needs one */
int vh_sceHttpsInit(int count, const VhHttpsData *const *roots, const VhHttpsData *client, const VhHttpsData *key)
{
	REQUIRE_INIT();
	return vh_https_init(count, roots, client, key);
}

/* 6.61 opens no path: any argument is refused, none sets HTTPS up with no CAs of the app's */
int vh_sceHttpsInitWithPath(int a0, int a1, int a2)
{
	REQUIRE_INIT();
	if (vh_https_ready())
		return VH_ERROR_ALREADY_INITED;
	if (a0 != 0 || a1 != 0 || a2 != 0)
		return VH_ERROR_INVALID_PARAMETER;
	return vh_https_init_empty();
}

int vh_sceHttpsEnd(void)
{
	if (!vh_https_ready())
		return VH_ERROR_BEFORE_INIT;
	vh_https_end();
	return 0;
}

/* Sony's appends the flash's CAs, from 2008, and gives their count: vitals' store is trusted in
 * their place, so none are added (0, as Sony's for older SDKs) */
int vh_sceHttpsLoadDefaultCert(int group, unsigned int mask)
{
	VH_VERBOSE("sceHttpsLoadDefaultCert(%d, 0x%X): vitals' store in place of the flash's", group, mask);
	return 0;
}

/* Global, as Sony's: no init checks, and kept past sceHttpsEnd and sceHttpEnd */
int vh_sceHttpsEnableOption(unsigned int options)
{
	https_options |= options;
	VH_LOG("sceHttpsEnableOption(0x%X): 0x%X", options, https_options);
	return 0;
}

int vh_sceHttpsDisableOption(unsigned int options)
{
	https_options &= ~options;
	VH_LOG("sceHttpsDisableOption(0x%X): 0x%X", options, https_options);
	return 0;
}

/* A template's or a connection's own options, in place of the global ones while non-zero */
static int private_options(int id, unsigned int options, int enable)
{
	REQUIRE_INIT();
	vh_lock();
	Object *object = find(id, KIND_FREE);
	int rc = VH_ERROR_INVALID_ID;
	if (object != NULL && (object->kind == KIND_TEMPLATE || object->kind == KIND_CONNECTION)) {
		if (enable)
			object->settings.https_private |= options;
		else
			object->settings.https_private &= ~options;
		VH_LOG("sceHttps%sOptionPrivate(%d, 0x%X): 0x%X", enable ? "Enable" : "Disable", id, options,
		       object->settings.https_private);
		rc = 0;
	}
	vh_unlock();
	return rc;
}

int vh_sceHttpsEnableOptionPrivate(int id, unsigned int options)
{
	return private_options(id, options, 1);
}

int vh_sceHttpsDisableOptionPrivate(int id, unsigned int options)
{
	return private_options(id, options, 0);
}

int vh_sceHttpsGetSslError(int id, int *error, unsigned int *detail)
{
	if (!vh_https_ready())
		return VH_ERROR_BEFORE_INIT;
	if (error == NULL || detail == NULL)
		return VH_ERROR_INVALID_VALUE;
	vh_lock();
	Object *request = find(id, KIND_REQUEST);
	if (request != NULL) {
		*error = request->ssl_error;
		*detail = request->ssl_detail;
	}
	vh_unlock();
	return request != NULL ? 0 : VH_ERROR_INVALID_ID;
}

/* sceHttpsInit's CAs, as libssl certificates: the list itself, as Sony's */
int vh_sceHttpsGetCaList(void *const **list, int *count)
{
	if (!vh_https_ready())
		return VH_ERROR_BEFORE_INIT;
	if (list == NULL || count == NULL)
		return VH_ERROR_INVALID_VALUE;
	*list = vh_https_ca_list(count);
	return 0;
}

/* The app's own say on each server's certificate: a template's or a connection's, which
 * connections made after take from their template */
int vh_sceHttpsSetSslCallback(int id, VhSslCallback callback, void *argument)
{
	REQUIRE_INIT();
	vh_lock();
	Object *object = find(id, KIND_FREE);
	int rc = VH_ERROR_INVALID_ID;
	if (object != NULL && (object->kind == KIND_TEMPLATE || object->kind == KIND_CONNECTION)) {
		object->settings.ssl_callback = callback;
		object->settings.ssl_argument = argument;
		rc = 0;
	}
	vh_unlock();
	VH_LOG("sceHttpsSetSslCallback(%d, %p): 0x%08X", id, (void *)callback, (unsigned)rc);
	return rc;
}

/* ---- the exports: callbacks, proxies, the cache, Nagle and HTTP/0.9 (Sony's 6.61 as
 * ../../docs/libhttp-browser.md has it) ---- */

int vh_http_ready(void)
{
	return initialized;
}

unsigned int vh_http_app_pool(void)
{
	/* As Sony's: no limit with the app's allocator */
	return vh_pool_is_app() ? 0xFFFFFFFFu : app_pool_size;
}

/* The object for a setter, the lock taken: NULL (the lock given back) when id is none, or a
 * request where only templates and connections are taken */
static Object *lock_object(int id, int requests)
{
	vh_lock();
	Object *object = find(id, KIND_FREE);
	if (object == NULL || (!requests && object->kind == KIND_REQUEST)) {
		vh_unlock();
		return NULL;
	}
	return object;
}

/* A callback and its argument, at their places in the settings; NULL clears it */
static int set_callback(int id, size_t callback_at, size_t argument_at, void *callback, void *argument, const char *name)
{
	REQUIRE_INIT();
	Object *object = lock_object(id, 1);
	if (object == NULL)
		return VH_ERROR_INVALID_ID;
	*(void **)((char *)&object->settings + callback_at) = callback;
	if (argument_at != (size_t)-1)
		*(void **)((char *)&object->settings + argument_at) = argument;
	vh_unlock();
	VH_VERBOSE("%s(%d, %p, %p)", name, id, callback, argument);
	return 0;
}

int vh_sceHttpSetCookieSendCallback(int id, void *callback, void *argument)
{
	return set_callback(id, offsetof(Settings, cookie_send), offsetof(Settings, cookie_send_argument), callback,
	                    argument, "sceHttpSetCookieSendCallback");
}

int vh_sceHttpSetCookieRecvCallback(int id, void *callback, void *argument)
{
	return set_callback(id, offsetof(Settings, cookie_recv), offsetof(Settings, cookie_recv_argument), callback,
	                    argument, "sceHttpSetCookieRecvCallback");
}

int vh_sceHttpSetAuthInfoCallback(int id, void *callback, void *argument)
{
	return set_callback(id, offsetof(Settings, auth_callback), offsetof(Settings, auth_argument), callback, argument,
	                    "sceHttpSetAuthInfoCallback");
}

/* The older form, without an argument: used when there's no sceHttpSetAuthInfoCallback one */
int vh_sceHttpSetAuthInfoCB(int id, void *callback)
{
	return set_callback(id, offsetof(Settings, auth_cb), (size_t)-1, callback, NULL, "sceHttpSetAuthInfoCB");
}

int vh_sceHttpSetRedirectCallback(int id, void *callback, void *argument)
{
	return set_callback(id, offsetof(Settings, redirect_callback), offsetof(Settings, redirect_argument), callback,
	                    argument, "sceHttpSetRedirectCallback");
}

static void set_proxy_auth(Settings *s, unsigned int v) { s->proxy_auth = (int)v; }
static void set_http09(Settings *s, unsigned int v) { s->http09 = (int)v; }
static void set_cache_max(Settings *s, unsigned int v) { s->cache_max = v; }

int vh_sceHttpEnableProxyAuth(int id) { return with_settings(id, set_proxy_auth, 1); }
int vh_sceHttpDisableProxyAuth(int id) { return with_settings(id, set_proxy_auth, 0); }
/* Sony's names (by their NIDs); an HTTP/0.9 answer is one without a status line */
int vh_sceHttpEnableHttp0_9(int id) { return with_settings(id, set_http09, 1); }
int vh_sceHttpDisableHttp0_9(int id) { return with_settings(id, set_http09, 0); }
int vh_sceHttpSetCacheContentLengthMaxSize(int id, unsigned int size) { return with_settings(id, set_cache_max, size); }

/* TCP_NODELAY on the connection's sockets, as Sony's sets it (so "enable" turns Nagle's algorithm
 * off): templates and connections only */
static int set_nodelay(int id, int value)
{
	REQUIRE_INIT();
	Object *object = lock_object(id, 0);
	if (object == NULL)
		return VH_ERROR_INVALID_ID;
	object->settings.nodelay = value;
	vh_unlock();
	return 0;
}

int vh_sceHttpEnableNagle(int id) { return set_nodelay(id, 1); }
int vh_sceHttpDisableNagle(int id) { return set_nodelay(id, 0); }

/* The cache used: needs it set up (sceHttpInitCache, or sceHttpInitExternalCache for the external
 * one; sceHttpDisableCache the internal one, as Sony's), with its size as the largest body kept
 * when none was set */
static int set_cache(int id, int mode, int needs)
{
	REQUIRE_INIT();
	if (!vh_cache_ready(needs))
		return VH_ERROR_BEFORE_INIT;
	Object *object = lock_object(id, 1);
	if (object == NULL)
		return VH_ERROR_INVALID_ID;
	object->settings.cache = mode;
	if (mode != 0 && object->settings.cache_max == 0)
		object->settings.cache_max = vh_cache_default_max(mode);
	vh_unlock();
	VH_VERBOSE("cache %d for %d", mode, id);
	return 0;
}

int vh_sceHttpEnableCache(int id) { return set_cache(id, VH_CACHE_INTERNAL, VH_CACHE_INTERNAL); }
int vh_sceHttpDisableCache(int id) { return set_cache(id, 0, VH_CACHE_INTERNAL); }
int vh_sceHttpEnableExternalCache(int id) { return set_cache(id, VH_CACHE_EXTERNAL, VH_CACHE_EXTERNAL); }

/* 1 when a cache-first send would answer from the cache, else 0 (an unknown request too) */
int vh_sceHttpIsRequestInCache(int id)
{
	if (!initialized)
		return 0;
	vh_lock();
	Object *request = find(id, KIND_REQUEST);
	char *url = NULL;
	Plan plan;
	memset(&plan, 0, sizeof(plan));
	int mode = 0;
	if (request != NULL && !request->busy && request->state != STATE_SENDING) {
		plan.method = request->method;
		plan.settings = request->settings;
		mode = cache_mode_for(&plan);
		if (mode != 0)
			url = vh_strdup(request->path);
	}
	vh_unlock();
	if (url == NULL)
		return 0;
	unsigned int generation;
	VhCacheEntry *entry = vh_cache_find(mode, url, &generation);
	vh_free(url);
	if (entry == NULL)
		return 0;
	vh_cache_unpin(mode, entry, generation);
	return 1;
}

int vh_sceHttpSendRequestInCacheFirstMode(int id, const void *data, unsigned int size)
{
	return send_request(id, data, size, 1);
}

/* The proxy: none (activate 0), the network configuration's (mode 0, read at each send) or host:port
 * (mode 1). As Sony's, the network configuration's is read first, and its error answered */
int vh_sceHttpSetProxy(int id, int activate, int mode, const char *host, unsigned short port)
{
	REQUIRE_INIT();
	char *copy = NULL;
	if (mode == 1) {
		if (host == NULL)
			return VH_ERROR_INVALID_VALUE;
		if (strlen(host) + 1 > PROXY_HOST_MAX)
			return VH_ERROR_OUT_OF_SIZE;
		unsigned short named = 0;
		if ((copy = proxy_host_of(host, &named)) == NULL)
			return VH_ERROR_OUT_OF_MEMORY;
		if (port == 0)
			port = named;
	}
	vh_lock();
	Object *object = find(id, KIND_FREE);
	int kind = object != NULL ? object->kind : KIND_FREE;
	vh_unlock();
	if (object == NULL || kind == KIND_REQUEST) {
		vh_free(copy);
		return VH_ERROR_INVALID_ID;
	}
	Settings network;
	memset(&network, 0, sizeof(network));
	int rc = proxy_from_network(&network);
	if (rc < 0) {
		vh_free(copy);
		vh_free(network.proxy_host);
		VH_LOG("sceHttpSetProxy(%d): the network configuration: 0x%08X", id, (unsigned)rc);
		return rc;
	}
	object = lock_object(id, 0);
	if (object == NULL) {
		vh_free(copy);
		vh_free(network.proxy_host);
		return VH_ERROR_INVALID_ID;
	}
	Settings *s = &object->settings;
	s->proxy_on = network.proxy_on;
	if (network.proxy_on) {
		vh_free(s->proxy_host);
		s->proxy_host = network.proxy_host;
		s->proxy_port = network.proxy_port;
		network.proxy_host = NULL;
	}
	if (!activate) {
		s->proxy_on = 0;
		s->proxy_auto = 0;
	} else if (mode == 0)
		s->proxy_auto = 1;
	else if (mode == 1) {
		vh_free(s->proxy_host);
		s->proxy_host = copy;
		copy = NULL;
		s->proxy_port = port;
		s->proxy_on = 1;
		s->proxy_auto = 0;
	}
	vh_unlock();
	vh_free(copy);
	vh_free(network.proxy_host);
	VH_LOG("sceHttpSetProxy(%d, %d, %d, %s, %u)", id, activate, mode, host != NULL ? host : "-", port);
	return 0;
}

/* As Sony's: mode 0 when the network configuration's proxy is used, 1 otherwise; a request answers
 * with its own settings */
int vh_sceHttpGetProxy(int id, int *activate, int *mode, char *host, unsigned int size, unsigned short *port)
{
	REQUIRE_INIT();
	if (activate == NULL || mode == NULL || host == NULL || port == NULL)
		return VH_ERROR_INVALID_VALUE;
	if (size < PROXY_HOST_MAX)
		return VH_ERROR_OUT_OF_SIZE;
	Object *object = lock_object(id, 1);
	if (object == NULL)
		return VH_ERROR_INVALID_ID;
	const Settings *s = &object->settings;
	*activate = s->proxy_on;
	if (s->proxy_on && s->proxy_host != NULL) {
		strncpy(host, s->proxy_host, PROXY_HOST_MAX - 1);
		host[PROXY_HOST_MAX - 1] = '\0';
		*port = s->proxy_port;
	}
	*mode = s->proxy_auto != 1;
	vh_unlock();
	return 0;
}

/* The app's allocator in place of the pool (realloc isn't needed: nothing here grows a block) */
int vh_sceHttpSetMallocFunction(void *allocate, void *release, void *reallocate)
{
	(void)reallocate;
	vh_pool_set_functions(allocate, release);
	VH_LOG("sceHttpSetMallocFunction(%p, %p): %s", allocate, release, vh_pool_is_app() ? "the app's" : "the pool");
	return 0;
}

/* Sony's 6.61 answers it with this error, whatever it's given (a debug log's callback, it seems):
 * the browser calls it as the address is typed */
int vh_sceHttp_A909F2AE(int a0, int a1, int a2, int a3)
{
	VH_VERBOSE("sceHttp_A909F2AE(0x%X, 0x%X, 0x%X, 0x%X): 0x804311FE, as Sony's", (unsigned)a0, (unsigned)a1,
	           (unsigned)a2, (unsigned)a3);
	return VH_ERROR_INVALID_VALUE;
}

/* ---- the module ---- */

int module_start(SceSize length, void *argument)
{
	(void)length, (void)argument;
	VH_LOG("vitals-http " VH_VERSION " started");
	return 0;
}

int module_stop(SceSize length, void *argument)
{
	(void)length, (void)argument;
	return 0;
}
