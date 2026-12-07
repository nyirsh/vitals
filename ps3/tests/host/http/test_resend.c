/* A request sent again, on the PS3's libhttp on this machine: on a kept connection the server had
 * closed while it was idle (it reads the request, then closes without answering, as a keep-alive
 * timeout does), and after a 401 answered with credentials. Each time the whole request goes out
 * again, its body included; a body the game gave in pieces can't be, so the 401 is the game's.
 * probe_host.c's main sets up /dev_hdd0 and calls this one */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <cell/http.h>
#include <cell/ssl.h>

const char *vh_test_hdd(void);
int vitals_probe_main(void);

static int g_failed;
#define CHECK(condition)                                                              \
	do {                                                                                  \
		if (!(condition)) {                                                               \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition);                   \
			g_failed = 1;                                                                 \
		}                                                                                 \
	} while (0)

/* ---- the server: connections one after another, each with its answers in turn ---- */

#define CLOSE NULL /* the connection closed when its request is read, unanswered */
#define OK "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
#define ASK "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\n\r\n"

typedef struct Connection {
	int answers;
	const char *answer[4];
	int close_after; /* closed once answered, as a keep-alive timeout does, before another request */
} Connection;

typedef struct Request {
	char head[2048];
	char body[64]; /* the body's start */
	size_t body_length;
	int connection;
} Request;

typedef struct Server {
	int listener;
	unsigned port;
	const Connection *connections;
	int count;
	Request requests[8];
	int requests_read;
	pthread_t thread;
} Server;

/* One request off fd, head and Content-Length body: 1, or 0 when the connection ended */
static int read_request(int fd, Request *request)
{
	size_t have = 0;
	memset(request, 0, sizeof(*request));
	char *end = NULL;
	while ((end = strstr(request->head, "\r\n\r\n")) == NULL) {
		if (have == sizeof(request->head) - 1)
			return 0;
		ssize_t got = recv(fd, request->head + have, 1, 0);
		if (got <= 0)
			return 0;
		have += (size_t)got;
	}
	const char *length = strstr(request->head, "Content-Length: ");
	size_t want = length != NULL ? (size_t)atoi(length + strlen("Content-Length: ")) : 0;
	/* All of the body read, its start kept */
	while (request->body_length < want) {
		char chunk[16384];
		size_t room = want - request->body_length < sizeof(chunk) ? want - request->body_length : sizeof(chunk);
		ssize_t got = recv(fd, chunk, room, 0);
		if (got <= 0)
			return 0;
		size_t keep = sizeof(request->body) - 1;
		if (request->body_length < keep)
			memcpy(request->body + request->body_length, chunk,
			       (size_t)got < keep - request->body_length ? (size_t)got : keep - request->body_length);
		request->body_length += (size_t)got;
	}
	return 1;
}

/* How long the server waits for a connection or a read: a client that doesn't come (the test
 * failing) ends the test instead of hanging it */
#define SERVER_WAIT_SECONDS 5

static void *serve(void *argument)
{
	Server *server = argument;
	for (int c = 0; c < server->count; ++c) {
		struct pollfd ready = {server->listener, POLLIN, 0};
		if (poll(&ready, 1, SERVER_WAIT_SECONDS * 1000) != 1)
			return NULL;
		int fd = accept(server->listener, NULL, NULL);
		if (fd < 0)
			return NULL;
		struct timeval wait = {SERVER_WAIT_SECONDS, 0};
		(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof(wait));
		const Connection *connection = &server->connections[c];
		int open = 1;
		for (int a = 0; open && a < connection->answers; ++a) {
			Request *request = &server->requests[server->requests_read];
			if (!read_request(fd, request))
				break;
			request->connection = c;
			++server->requests_read;
			if (connection->answer[a] == CLOSE)
				open = 0;
			else
				(void)send(fd, connection->answer[a], strlen(connection->answer[a]), 0);
		}
		/* Then until the client closes it (a kept connection, when the client goes) */
		Request extra;
		while (open && !connection->close_after && read_request(fd, &extra))
			;
		close(fd);
	}
	return NULL;
}

static void server_start(Server *server, const Connection *connections, int count)
{
	memset(server, 0, sizeof(*server));
	server->connections = connections;
	server->count = count;
	server->listener = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in address;
	memset(&address, 0, sizeof(address));
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	CHECK(bind(server->listener, (struct sockaddr *)&address, sizeof(address)) == 0);
	CHECK(listen(server->listener, 4) == 0);
	socklen_t length = sizeof(address);
	CHECK(getsockname(server->listener, (struct sockaddr *)&address, &length) == 0);
	server->port = ntohs(address.sin_port);
	pthread_create(&server->thread, NULL, serve, server);
}

static void server_stop(Server *server)
{
	pthread_join(server->thread, NULL);
	close(server->listener);
}

/* ---- the client's side ---- */

static int answer_auth(CellHttpTransId transaction, const char *realm, const CellHttpUri *uri, char *username,
                       char *password, bool *save, void *argument)
{
	(void)transaction, (void)realm, (void)uri, (void)argument;
	strcpy(username, "user");
	strcpy(password, "secret");
	*save = false;
	return 0;
}

static CellHttpClientId new_client(void)
{
	CellHttpClientId client = 0;
	CHECK(cellHttpCreateClient(&client) == 0);
	/* A request the server waits on fails in seconds, not the default two minutes */
	CHECK(cellHttpClientSetRecvTimeout(client, 3 * 1000 * 1000) == 0);
	CHECK(cellHttpClientSetAuthenticationCallback(client, answer_auth, NULL) == 0);
	return client;
}

/* A request, its body given in the pieces listed (none: no body): the send's result, the status */
static int request(CellHttpClientId client, unsigned port, const char *method, const char *const *pieces, int32_t *status)
{
	CellHttpUri uri = {"http", "127.0.0.1", "", "", "/path", port, {0}};
	CellHttpTransId transaction = 0;
	CHECK(cellHttpCreateTransaction(&transaction, client, method, &uri) == 0);
	size_t total = 0;
	for (int i = 0; pieces != NULL && pieces[i] != NULL; ++i)
		total += strlen(pieces[i]);
	if (total != 0)
		CHECK(cellHttpRequestSetContentLength(transaction, total) == 0);
	size_t sent = 0;
	int rc = 0;
	if (total == 0)
		rc = cellHttpSendRequest(transaction, NULL, 0, &sent);
	for (int i = 0; rc == 0 && pieces != NULL && pieces[i] != NULL; ++i)
		rc = cellHttpSendRequest(transaction, pieces[i], strlen(pieces[i]), &sent);
	*status = 0;
	if (rc == 0) {
		CHECK(cellHttpResponseGetStatusCode(transaction, status) == 0);
		char data[64];
		size_t got = 0;
		do
			CHECK(cellHttpRecvResponse(transaction, data, sizeof(data), &got) == 0);
		while (got != 0);
	}
	CHECK(cellHttpDestroyTransaction(transaction) == 0);
	return rc;
}

/* A GET on a kept connection the server closed: asked again on a new one */
static void kept_closed_get(void)
{
	static const Connection connections[] = {{2, {OK, CLOSE}, 0}, {1, {OK}, 0}};
	Server server;
	server_start(&server, connections, 2);
	CellHttpClientId client = new_client();
	int32_t status = 0;
	CHECK(request(client, server.port, "GET", NULL, &status) == 0 && status == 200);
	int rc = request(client, server.port, "GET", NULL, &status);
	printf("GET on a closed kept connection: 0x%08x, %d\n", (unsigned)rc, status);
	CHECK(rc == 0 && status == 200);
	cellHttpDestroyClient(client);
	server_stop(&server);
	CHECK(server.requests_read == 3 && server.requests[2].connection == 1);
}

/* A POST, its body given whole, on a kept connection the server closed: the body goes again */
static void kept_closed_post(void)
{
	static const Connection connections[] = {{2, {OK, CLOSE}, 0}, {1, {OK}, 0}};
	static const char *const body[] = {"abcd", NULL};
	Server server;
	server_start(&server, connections, 2);
	CellHttpClientId client = new_client();
	int32_t status = 0;
	CHECK(request(client, server.port, "GET", NULL, &status) == 0 && status == 200);
	int rc = request(client, server.port, "POST", body, &status);
	printf("POST on a closed kept connection: 0x%08x, %d\n", (unsigned)rc, status);
	CHECK(rc == 0 && status == 200);
	cellHttpDestroyClient(client);
	server_stop(&server);
	CHECK(server.requests_read == 3 && strcmp(server.requests[2].body, "abcd") == 0);
}

/* A POST, its body given whole, on a kept connection the server closed before it was sent: the head
 * goes, the body's send fails (the server's reset), and the whole request goes again on a new one.
 * The body is more than the socket's buffers hold, so its send is still going when the reset comes
 * back (on the console a small one is enough: the reset comes back from the other side of the world
 * between the head's TLS record and the body's) */
#define BIG_BODY (2u * 1024u * 1024u)
static void kept_closed_before_body(void)
{
	static const Connection connections[] = {{1, {OK}, 1}, {1, {OK}, 0}};
	static char big[BIG_BODY + 1];
	memset(big, 'x', BIG_BODY);
	const char *const body[] = {big, NULL};
	Server server;
	server_start(&server, connections, 2);
	CellHttpClientId client = new_client();
	int32_t status = 0;
	CHECK(request(client, server.port, "GET", NULL, &status) == 0 && status == 200);
	usleep(200 * 1000); /* the server's close reaches this end */
	int rc = request(client, server.port, "POST", body, &status);
	printf("POST on a kept connection closed while idle: 0x%08x, %d\n", (unsigned)rc, status);
	CHECK(rc == 0 && status == 200);
	cellHttpDestroyClient(client);
	server_stop(&server);
	CHECK(server.requests_read == 2 && server.requests[1].connection == 1);
	CHECK(server.requests[1].body_length == BIG_BODY && server.requests[1].body[0] == 'x');
}

/* A POST, its body given whole, answered with a 401: asked again with credentials and the body
 * (it was the head alone, and the server waited for the body until the receive timeout) */
static void auth_post(void)
{
	static const Connection connections[] = {{2, {ASK, OK}, 0}};
	static const char *const body[] = {"abcd", NULL};
	Server server;
	server_start(&server, connections, 1);
	CellHttpClientId client = new_client();
	int32_t status = 0;
	int rc = request(client, server.port, "POST", body, &status);
	printf("POST answered with a 401: 0x%08x, %d\n", (unsigned)rc, status);
	CHECK(rc == 0 && status == 200);
	cellHttpDestroyClient(client);
	server_stop(&server);
	CHECK(server.requests_read == 2);
	CHECK(strstr(server.requests[1].head, "Authorization: Basic ") != NULL);
	CHECK(strcmp(server.requests[1].body, "abcd") == 0);
}

/* The same, the body given in two pieces: it can't go again, so the 401 is the game's */
static void auth_post_in_pieces(void)
{
	static const Connection connections[] = {{1, {ASK}, 0}};
	static const char *const body[] = {"ab", "cd", NULL};
	Server server;
	server_start(&server, connections, 1);
	CellHttpClientId client = new_client();
	int32_t status = 0;
	int rc = request(client, server.port, "POST", body, &status);
	printf("POST in pieces answered with a 401: 0x%08x, %d\n", (unsigned)rc, status);
	CHECK(rc == 0 && status == 401);
	cellHttpDestroyClient(client);
	server_stop(&server);
	CHECK(server.requests_read == 1 && strcmp(server.requests[0].body, "abcd") == 0);
}

int vitals_probe_main(void)
{
	static char ssl_pool[512 * 1024], http_pool[512 * 1024];
	CHECK(cellSslInit(ssl_pool, sizeof(ssl_pool)) == 0);
	CHECK(cellHttpInit(http_pool, sizeof(http_pool)) == 0);
	kept_closed_get();
	kept_closed_post();
	kept_closed_before_body();
	auth_post();
	auth_post_in_pieces();
	cellHttpEnd();
	cellSslEnd();
	puts(g_failed ? "resend tests FAILED" : "resend tests passed");
	return g_failed;
}
