/* The PSP's sceHttp library (vh.h), the 83 exports Sony's 6.61 libhttp has (exports.exp): templates,
 * connections and requests in one ID space, each starting with its parent's settings; a request's
 * exchange over its own socket (and TLS, for https), closed once its body is read; redirects
 * followed while the setting allows. Not yet: keep-alive (each request has its own connection),
 * cookies, the cache, proxies and authentication, whose settings are kept and answered but change
 * nothing */

#include "vh.h"

#include <pspkernel.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

PSP_MODULE_INFO("SceHttp_Library", 0x0006, 0, 2);

#define OBJECT_MAX 256u
#define HEADERS_MAX 32u
#define HOST_MAX 256u
#define REDIRECTS_MAX 6
#define RESPONSE_HEADER_MAX (16u * 1024u)
#define PENDING_SIZE 4096u
/* The least a request to a host the redirect list sends others to waits for an answer, as on the
 * Vita: community servers can be slower than the official ones a game's timeouts were made for */
#define REDIRECT_RECV_TIMEOUT_US (30u * 1000u * 1000u)

enum { KIND_FREE, KIND_TEMPLATE, KIND_CONNECTION, KIND_REQUEST };
enum { METHOD_GET, METHOD_POST, METHOD_HEAD };
enum { STATE_CREATED, STATE_SENDING, STATE_RESPONDED, STATE_DONE, STATE_FAILED };
enum { BODY_NONE, BODY_LENGTH, BODY_CHUNKED, BODY_UNTIL_CLOSE };

typedef struct {
	char *name, *value;
} Header;

/* What every object carries and passes on to those made from it */
typedef struct {
	unsigned int resolve_timeout_us, connect_timeout_us, send_timeout_us, recv_timeout_us;
	int resolve_retry;
	int redirect, keep_alive, cookie, auth, cache;
	unsigned int header_max, recv_block;
	Header headers[HEADERS_MAX];
	unsigned int header_count;
} Settings;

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
};

static Object *objects[OBJECT_MAX];
static int next_id = 1;
static int initialized, https_initialized;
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
}

static int settings_copy(Settings *to, const Settings *from)
{
	*to = *from;
	to->header_count = 0;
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
	settings->keep_alive = 1;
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

static void request_reset(Object *request)
{
	vh_tls_close(request->tls);
	request->tls = NULL;
	vh_net_close(&request->socket);
	vh_free(request->response_header);
	request->response_header = NULL;
	vh_free(request->pending);
	request->pending = NULL;
	request->pending_offset = request->pending_size = 0;
}

static void destroy(Object *object)
{
	for (unsigned i = 0; i < OBJECT_MAX; ++i)
		if (objects[i] == object)
			objects[i] = NULL;
	request_reset(object);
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

typedef struct {
	int https;
	char host[HOST_MAX];
	unsigned short port;
	const char *path; /* into the URL, "" for none */
} Url;

static int parse_url(const char *url, Url *out)
{
	memset(out, 0, sizeof(*out));
	const char *at = url;
	if (strncasecmp(at, "https://", 8) == 0)
		out->https = 1, at += 8;
	else if (strncasecmp(at, "http://", 7) == 0)
		at += 7;
	else
		return strstr(url, "://") != NULL ? VH_ERROR_UNKNOWN_SCHEME : VH_ERROR_INVALID_URL;
	/* user:password@ is passed over */
	const char *end = at + strcspn(at, "/?#");
	const char *user = memchr(at, '@', (size_t)(end - at));
	if (user != NULL)
		at = user + 1;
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

static const char *method_name(int method)
{
	return method == METHOD_POST ? "POST" : method == METHOD_HEAD ? "HEAD" : "GET";
}

/* Everything a request sends with, taken under the lock */
typedef struct {
	int method, http_version;
	Settings settings;
	unsigned long long content_length;
} Plan;

static int exchange(Object *request, const Plan *plan, const Url *url, const void *body, size_t body_size)
{
	request_reset(request);
	request->socket.aborted = 0;
	request->socket.send_timeout_us = plan->settings.send_timeout_us;
	request->socket.recv_timeout_us = plan->settings.recv_timeout_us;
	request->ssl_error = 0;
	request->ssl_detail = 0;
	int rc = vh_net_connect(&request->socket, url->host, url->port, plan->settings.resolve_timeout_us,
	                        plan->settings.resolve_retry, plan->settings.connect_timeout_us);
	if (rc < 0)
		return rc;
	if (url->https) {
		rc = vh_tls_start(&request->tls, &request->socket, url->host, https_options, &request->ssl_error,
		                  &request->ssl_detail);
		if (rc < 0)
			return rc;
	}
	/* The request's head */
	size_t capacity = 512 + strlen(url->path) + strlen(url->host);
	for (unsigned i = 0; i < plan->settings.header_count; ++i)
		capacity += strlen(plan->settings.headers[i].name) + strlen(plan->settings.headers[i].value) + 4;
	char *head = vh_alloc(capacity);
	if (head == NULL)
		return VH_ERROR_OUT_OF_MEMORY;
	const char *path = url->path[0] == '\0' || url->path[0] == '?' ? "/" : url->path;
	size_t path_length = strcspn(path, "#");
	int used = snprintf(head, capacity, "%s %.*s%s HTTP/1.%d\r\n", method_name(plan->method), (int)path_length, path,
	                       url->path[0] == '?' ? url->path : "", plan->http_version);
	int default_port = url->port == (url->https ? 443 : 80);
	used += snprintf(head + used, capacity - (size_t)used, default_port ? "Host: %s\r\n" : "Host: %s:%u\r\n",
	                    url->host, url->port);
	int has_length = 0, has_connection = 0;
	for (unsigned i = 0; i < plan->settings.header_count; ++i) {
		const Header *h = &plan->settings.headers[i];
		has_length |= strcasecmp(h->name, "Content-Length") == 0;
		has_connection |= strcasecmp(h->name, "Connection") == 0;
		if (strcasecmp(h->name, "Host") == 0)
			continue;
		used += snprintf(head + used, capacity - (size_t)used, "%s: %s\r\n", h->name, h->value);
	}
	unsigned long long length = plan->content_length != 0 ? plan->content_length : body_size;
	if (!has_length && (plan->method == METHOD_POST || length != 0))
		used += snprintf(head + used, capacity - (size_t)used, "Content-Length: %llu\r\n", length);
	if (!has_connection)
		used += snprintf(head + used, capacity - (size_t)used, "Connection: close\r\n");
	used += snprintf(head + used, capacity - (size_t)used, "\r\n");
	VH_VERBOSE("request %d: %.*s", request->id, used > 2 ? used - 2 : used, head);
	rc = transport_send(request, head, (size_t)used);
	vh_free(head);
	if (rc == 0 && body != NULL && body_size != 0)
		rc = transport_send(request, body, body_size);
	if (rc < 0)
		return rc;
	unsigned int max = plan->settings.header_max != 0 ? plan->settings.header_max : RESPONSE_HEADER_MAX;
	if ((rc = read_response_header(request, max)) < 0)
		return rc;
	/* "HTTP/1.1 200 OK" */
	const char *space = strchr(request->response_header, ' ');
	request->status = space != NULL ? atoi(space + 1) : 0;
	if (strncmp(request->response_header, "HTTP/", 5) != 0 || request->status < 100)
		return VH_ERROR_BAD_RESPONSE;
	size_t value_length = 0;
	const char *value;
	request->response_length = -1;
	if (plan->method == METHOD_HEAD || request->status == 204 || request->status == 304 || request->status < 200)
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
	memcpy(request->reached_host, url->host, sizeof(request->reached_host));
	request->reached_port = url->port;
	request->reached_https = url->https;
	return 0;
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
		initialized = 1;
	vh_unlock();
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
	(void)auto_proxy;
	REQUIRE_INIT();
	/* As Sony's (6.61): the app's agent, as it is and only when it gave one, then three headers of
	 * its own, each a header of the template that the app can replace or delete */
	vh_lock();
	Object *object = create(KIND_TEMPLATE, NULL);
	int rc = VH_ERROR_OUT_OF_MEMORY;
	if (object != NULL) {
		object->http_version = http_version == 0 ? 0 : 1;
		Settings *s = &object->settings;
		if ((agent == NULL || add_header(s, "User-Agent", agent) == 0) &&
		    add_header(s, "Accept", "*/*;q=0.01") == 0 && add_header(s, "Accept-Encoding", "") == 0 &&
		    add_header(s, "Accept-Charset", "iso-8859-1;q=0.01") == 0)
			rc = object->id;
		else
			destroy(object);
	}
	vh_unlock();
	VH_VERBOSE("sceHttpCreateTemplate(%s, %d): %d", agent != NULL ? agent : "-", http_version, rc);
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
	return rc;
}

static int new_connection(int template_id, const char *host, int https, unsigned short port)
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
			rc = object->id;
		}
	}
	vh_unlock();
	return rc;
}

int vh_sceHttpCreateConnection(int template_id, const char *host, const char *scheme, unsigned int port, int keep_alive)
{
	(void)keep_alive;
	REQUIRE_INIT();
	if (host == NULL || scheme == NULL || host[0] == '\0' || strlen(host) >= HOST_MAX)
		return VH_ERROR_INVALID_VALUE;
	int https = strcasecmp(scheme, "https") == 0;
	if (!https && strcasecmp(scheme, "http") != 0)
		return VH_ERROR_UNKNOWN_SCHEME;
	int rc = new_connection(template_id, host, https, (unsigned short)(port != 0 ? port : https ? 443 : 80));
	VH_VERBOSE("sceHttpCreateConnection(%d, %s, %s, %u): %d", template_id, host, scheme, port, rc);
	return rc;
}

int vh_sceHttpCreateConnectionWithURL(int template_id, const char *url, int keep_alive)
{
	(void)keep_alive;
	REQUIRE_INIT();
	if (url == NULL)
		return VH_ERROR_INVALID_VALUE;
	Url parts;
	int rc = parse_url(url, &parts);
	if (rc == 0)
		rc = new_connection(template_id, parts.host, parts.https, parts.port);
	VH_VERBOSE("sceHttpCreateConnectionWithURL(%d, %s): %d", template_id, url, rc);
	return rc;
}

int vh_sceHttpDeleteConnection(int id)
{
	REQUIRE_INIT();
	vh_lock();
	int rc = delete_tree(id, KIND_CONNECTION);
	vh_unlock();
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
}

int vh_sceHttpSendRequest(int id, const void *data, unsigned int size)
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
	for (int redirects = 0; rc == 0; ++redirects) {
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
		plan.settings.recv_timeout_us = recv_timeout_us;
		if (recv_timeout_us != 0 && recv_timeout_us < REDIRECT_RECV_TIMEOUT_US && vh_redirect_is_target(parts.host)) {
			VH_VERBOSE("request %d: recv timeout %u -> %u us (redirected host)", id, recv_timeout_us,
			           REDIRECT_RECV_TIMEOUT_US);
			plan.settings.recv_timeout_us = REDIRECT_RECV_TIMEOUT_US;
		}
		rc = exchange(request, &plan, &parts, data, size);
		if (rc < 0)
			break;
		int status = request->status;
		size_t length = 0;
		const char *location = header_value(request->response_header, "Location", &length);
		if (!plan.settings.redirect || location == NULL || redirects >= REDIRECTS_MAX ||
		    (status != 301 && status != 302 && status != 303 && status != 307 && status != 308))
			break;
		char *next = vh_alloc(length + HOST_MAX + 512);
		if (next == NULL || redirect_target(&parts, location, length, next, length + HOST_MAX + 512) < 0) {
			vh_free(next);
			break;
		}
		VH_LOG("request %d: HTTP %d, to %s", id, status, next);
		vh_free(url);
		url = next;
		/* As browsers: a redirected POST becomes a GET, without its body, but for 307 and 308 */
		if (status != 307 && status != 308 && plan.method == METHOD_POST) {
			plan.method = METHOD_GET;
			plan.content_length = 0;
			data = NULL;
			size = 0;
		}
	}
	VH_LOG("%s %s: HTTP %d, 0x%08X, %u ms", method_name(plan.method), url != NULL ? url : "?", rc == 0 ? request->status : 0,
	       (unsigned)rc, (unsigned)((vh_clock_us() - started) / 1000u));
	vh_free(url);
	settings_free(&plan.settings);
	if (rc < 0) {
		request->state = STATE_FAILED;
		request->status = 0;
		/* The socket's error, as Sony's, in place of the abort's */
		if (request->socket.aborted)
			rc = VH_ERROR_ABORTED;
		request_reset(request);
	} else
		request->state = STATE_RESPONDED;
	give_back(request);
	return rc;
}

/* What the body gives next, into data: the bytes, 0 at its end, or an error */
static int read_body(Object *request, unsigned char *data, unsigned int size)
{
	switch (request->body_mode) {
	case BODY_NONE:
		return 0;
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
		/* The whole body read, or a failure: the connection's done with (the headers are kept) */
		if (rc <= 0) {
			vh_tls_close(request->tls);
			request->tls = NULL;
			vh_net_close(&request->socket);
		}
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
static void set_cache(Settings *s, unsigned int v) { s->cache = (int)v; }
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
int vh_sceHttpEnableCache(int id) { return with_settings(id, set_cache, 1); }
int vh_sceHttpDisableCache(int id) { return with_settings(id, set_cache, 0); }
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

/* ---- the exports: HTTPS ---- */

int vh_sceHttpsInit(int a0, int a1, int a2, int a3)
{
	(void)a0, (void)a1, (void)a2, (void)a3;
	REQUIRE_INIT();
	https_initialized = 1;
	VH_VERBOSE("sceHttpsInit");
	return 0;
}

int vh_sceHttpsInitWithPath(int a0, int a1, int a2)
{
	(void)a0, (void)a1, (void)a2;
	REQUIRE_INIT();
	https_initialized = 1;
	return 0;
}

int vh_sceHttpsEnd(void)
{
	REQUIRE_INIT();
	https_initialized = 0;
	return 0;
}

/* The flash's CAs are Sony's, from 2008: vitals' store is used in their place */
int vh_sceHttpsLoadDefaultCert(int a0, int a1)
{
	(void)a0, (void)a1;
	REQUIRE_INIT();
	return 0;
}

int vh_sceHttpsEnableOption(unsigned int options)
{
	REQUIRE_INIT();
	https_options |= options;
	VH_LOG("sceHttpsEnableOption(0x%X): 0x%X", options, https_options);
	return 0;
}

int vh_sceHttpsDisableOption(unsigned int options)
{
	REQUIRE_INIT();
	https_options &= ~options;
	VH_LOG("sceHttpsDisableOption(0x%X): 0x%X", options, https_options);
	return 0;
}

int vh_sceHttpsEnableOptionPrivate(unsigned int options)
{
	return vh_sceHttpsEnableOption(options);
}

int vh_sceHttpsDisableOptionPrivate(unsigned int options)
{
	return vh_sceHttpsDisableOption(options);
}

int vh_sceHttpsGetSslError(int id, int *error, unsigned int *detail)
{
	REQUIRE_INIT();
	vh_lock();
	Object *request = find(id, KIND_FREE);
	if (request != NULL) {
		if (error != NULL)
			*error = request->ssl_error;
		if (detail != NULL)
			*detail = request->ssl_detail;
	}
	vh_unlock();
	return request != NULL ? 0 : VH_ERROR_INVALID_ID;
}

int vh_sceHttpsGetCaList(void *list, unsigned int *count)
{
	(void)list;
	REQUIRE_INIT();
	if (count != NULL)
		*count = 0;
	return 0;
}

/* Kept for later: the app's own check of a certificate */
int vh_sceHttpsSetSslCallback(int id, void *callback, void *argument)
{
	(void)callback, (void)argument;
	REQUIRE_INIT();
	vh_lock();
	Object *object = find(id, KIND_FREE);
	vh_unlock();
	return object != NULL ? 0 : VH_ERROR_INVALID_ID;
}

/* ---- the exports answered without effect yet: cookies, the cache, proxies, authentication ---- */

#pragma GCC diagnostic ignored "-Wunused-parameter"

#define ACCEPTED(name, ...)                                                                               \
	int vh_##name(__VA_ARGS__)                                                                            \
	{                                                                                                     \
		REQUIRE_INIT();                                                                                   \
		VH_VERBOSE(#name " (no effect yet)");                                                             \
		return 0;                                                                                         \
	}

int vh_sceHttpSetMallocFunction(void *allocate, void *release, void *reallocate)
{
	(void)allocate, (void)release, (void)reallocate;
	return 0;
}

ACCEPTED(sceHttpInitCache, unsigned int size)
ACCEPTED(sceHttpEndCache, void)
ACCEPTED(sceHttpFlushCache, void)
ACCEPTED(sceHttpSetCacheContentLengthMaxSize, int id, unsigned int size)
ACCEPTED(sceHttpEnableExternalCache, int a0, int a1)
ACCEPTED(sceHttpInitExternalCache, int a0, int a1, int a2, int a3)
ACCEPTED(sceHttpEndExternalCache, void)
ACCEPTED(sceHttpFlushExternalCache, void)
ACCEPTED(sceHttpLoadSystemCookie, void)
ACCEPTED(sceHttpSaveSystemCookie, void)
ACCEPTED(sceHttpFlushCookie, void)
ACCEPTED(sceHttpAddCookie, const char *url, const char *cookie, unsigned int length)
ACCEPTED(sceHttpSetCookieRecvCallback, int id, void *callback, void *argument)
ACCEPTED(sceHttpSetCookieSendCallback, int id, void *callback, void *argument)
ACCEPTED(sceHttpLoadAuthList, void)
ACCEPTED(sceHttpSaveAuthList, void)
ACCEPTED(sceHttpFlushAuthList, void)
ACCEPTED(sceHttpSetAuthInfoCB, int id, void *callback)
ACCEPTED(sceHttpSetAuthInfoCallback, int id, void *callback, void *argument)
ACCEPTED(sceHttpEnableProxyAuth, int id)
ACCEPTED(sceHttpDisableProxyAuth, int id)
ACCEPTED(sceHttpSetProxy, int id, int activate, int mode, const char *host, unsigned short port)
ACCEPTED(sceHttpSetRedirectCallback, int id, void *callback, void *argument)
ACCEPTED(sceHttp_A909F2AE, int a0, int a1, int a2, int a3)
ACCEPTED(sceHttp_C0E69162, int a0, int a1, int a2, int a3)
ACCEPTED(sceHttp_CC920C12, int a0, int a1, int a2, int a3)
ACCEPTED(sceHttp_D29163DA, int a0, int a1, int a2, int a3)
ACCEPTED(sceHttp_D80BE761, int a0, int a1, int a2, int a3)

/* No cookie stored yet: an empty one */
int vh_sceHttpGetCookie(const char *url, char *cookie, unsigned int *length, int prepare, int secure)
{
	(void)url, (void)prepare, (void)secure;
	REQUIRE_INIT();
	if (length != NULL) {
		if (cookie != NULL && *length > 0)
			cookie[0] = '\0';
		*length = 0;
	}
	return 0;
}

int vh_sceHttpGetProxy(int id, int *activate, int *mode, char *host, unsigned int size, unsigned short *port)
{
	(void)id;
	REQUIRE_INIT();
	if (activate != NULL)
		*activate = 0;
	if (mode != NULL)
		*mode = 0;
	if (host != NULL && size > 0)
		host[0] = '\0';
	if (port != NULL)
		*port = 0;
	return 0;
}

/* Never in the cache: it isn't kept */
int vh_sceHttpIsRequestInCache(int id, int *in_cache, int a2)
{
	(void)id, (void)a2;
	REQUIRE_INIT();
	if (in_cache != NULL)
		*in_cache = 0;
	return 0;
}

int vh_sceHttpSendRequestInCacheFirstMode(int id, const void *data, unsigned int size)
{
	return vh_sceHttpSendRequest(id, data, size);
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
