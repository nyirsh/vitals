/* A transaction cancelled from another thread (cellHttpTransactionAbortConnection) while the
 * request runs, on the PS3's libhttp on this machine: the request fails with 0x80710024, as
 * Sony's, not with the closed socket's error. The server here answers too little, then closes its
 * end once the cancel is made: on the console the socket's close wakes the blocked read, which a
 * close from another thread doesn't do here. probe_host.c's main sets up /dev_hdd0 and calls
 * this one */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cell/http.h>
#include <cell/ssl.h>

const char *vh_test_hdd(void);
int vitals_probe_main(void);

#define ERROR_TRANS_ABORTED ((int)0x80710024)

static int g_failed;
#define CHECK(condition)                                                              \
	do {                                                                                  \
		if (!(condition)) {                                                               \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition);                   \
			g_failed = 1;                                                                 \
		}                                                                                 \
	} while (0)

/* ---- the server: one connection, the request read, then what's given, then waiting ---- */

typedef struct Server {
	int listener;
	unsigned port;
	const char *answer; /* sent once the request's head is read; NULL for none */
	pthread_mutex_t lock;
	pthread_cond_t changed;
	int cancelled, has_request;
	pthread_t thread;
} Server;

static void *serve(void *argument)
{
	Server *server = argument;
	int fd = accept(server->listener, NULL, NULL);
	if (fd < 0)
		return NULL;
	char head[2048];
	size_t have = 0;
	while (have < sizeof(head) - 1) {
		ssize_t got = recv(fd, head + have, sizeof(head) - 1 - have, 0);
		if (got <= 0)
			break;
		have += (size_t)got;
		head[have] = '\0';
		if (strstr(head, "\r\n\r\n") != NULL)
			break;
	}
	if (server->answer != NULL)
		(void)send(fd, server->answer, strlen(server->answer), 0);
	pthread_mutex_lock(&server->lock);
	server->has_request = 1;
	pthread_cond_broadcast(&server->changed);
	while (!server->cancelled)
		pthread_cond_wait(&server->changed, &server->lock);
	pthread_mutex_unlock(&server->lock);
	close(fd);
	return NULL;
}

static void server_start(Server *server, const char *answer)
{
	memset(server, 0, sizeof(*server));
	server->answer = answer;
	pthread_mutex_init(&server->lock, NULL);
	pthread_cond_init(&server->changed, NULL);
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

static void server_wait_request(Server *server)
{
	pthread_mutex_lock(&server->lock);
	while (!server->has_request)
		pthread_cond_wait(&server->changed, &server->lock);
	pthread_mutex_unlock(&server->lock);
}

/* The cancel made: the server's end closed, which wakes the client's read */
static void server_cancelled(Server *server)
{
	pthread_mutex_lock(&server->lock);
	server->cancelled = 1;
	pthread_cond_broadcast(&server->changed);
	pthread_mutex_unlock(&server->lock);
	pthread_join(server->thread, NULL);
	close(server->listener);
}

/* ---- the client's side, on a thread of its own ---- */

typedef struct Call {
	CellHttpTransId transaction;
	int receive; /* 0: cellHttpSendRequest; 1: cellHttpRecvResponse */
	int rc;
	size_t got;
	pthread_t thread;
} Call;

static void *call(void *argument)
{
	Call *c = argument;
	char data[256];
	if (c->receive)
		c->rc = cellHttpRecvResponse(c->transaction, data, sizeof(data), &c->got);
	else
		c->rc = cellHttpSendRequest(c->transaction, NULL, 0, &c->got);
	return NULL;
}

static CellHttpTransId transaction_to(CellHttpClientId client, unsigned port)
{
	CellHttpUri uri = {"http", "127.0.0.1", "", "", "/wait", port, {0}};
	CellHttpTransId transaction = 0;
	CHECK(cellHttpCreateTransaction(&transaction, client, "GET", &uri) == 0);
	return transaction;
}

/* Cancelled while it waits for the response's head: cellHttpSendRequest fails with the cancel's
 * error (it was 0x80710059, "no response", the closed socket's) */
static void cancelled_waiting_for_head(CellHttpClientId client)
{
	Server server;
	server_start(&server, NULL);
	Call c = {transaction_to(client, server.port), 0, 0, 0, 0};
	pthread_create(&c.thread, NULL, call, &c);
	server_wait_request(&server);
	usleep(100 * 1000);
	CHECK(cellHttpTransactionAbortConnection(c.transaction) == 0);
	server_cancelled(&server);
	pthread_join(c.thread, NULL);
	printf("waiting for the head: 0x%08x\n", (unsigned)c.rc);
	CHECK(c.rc == ERROR_TRANS_ABORTED);
	cellHttpDestroyTransaction(c.transaction);
}

/* Cancelled while it reads a body that ends with the connection: the read fails with the cancel's
 * error, instead of the body looking whole (0 bytes, 0) */
static void cancelled_reading_body(CellHttpClientId client)
{
	Server server;
	server_start(&server, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npart of it");
	CellHttpTransId transaction = transaction_to(client, server.port);
	size_t sent = 0;
	CHECK(cellHttpSendRequest(transaction, NULL, 0, &sent) == 0);
	char data[64];
	size_t got = 0;
	CHECK(cellHttpRecvResponse(transaction, data, sizeof(data), &got) == 0 && got == strlen("part of it"));
	Call c = {transaction, 1, 0, 0, 0};
	pthread_create(&c.thread, NULL, call, &c);
	usleep(100 * 1000);
	CHECK(cellHttpTransactionAbortConnection(transaction) == 0);
	server_cancelled(&server);
	pthread_join(c.thread, NULL);
	printf("reading the body: 0x%08x, %u bytes\n", (unsigned)c.rc, (unsigned)c.got);
	CHECK(c.rc == ERROR_TRANS_ABORTED && c.got == 0);
	cellHttpDestroyTransaction(transaction);
}

/* Not cancelled: the same body read to its end is whole (0 bytes, 0) */
static void whole_body(CellHttpClientId client)
{
	Server server;
	server_start(&server, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nall of it");
	CellHttpTransId transaction = transaction_to(client, server.port);
	size_t sent = 0, got = 0;
	CHECK(cellHttpSendRequest(transaction, NULL, 0, &sent) == 0);
	char data[64];
	CHECK(cellHttpRecvResponse(transaction, data, sizeof(data), &got) == 0 && got == strlen("all of it"));
	server_cancelled(&server); /* the server's end closed: the body's end */
	CHECK(cellHttpRecvResponse(transaction, data, sizeof(data), &got) == 0 && got == 0);
	cellHttpDestroyTransaction(transaction);
}

int vitals_probe_main(void)
{
	static char ssl_pool[512 * 1024], http_pool[512 * 1024];
	CHECK(cellSslInit(ssl_pool, sizeof(ssl_pool)) == 0);
	CHECK(cellHttpInit(http_pool, sizeof(http_pool)) == 0);
	CellHttpClientId client = 0;
	CHECK(cellHttpCreateClient(&client) == 0);
	cancelled_waiting_for_head(client);
	cancelled_reading_body(client);
	whole_body(client);
	cellHttpDestroyClient(client);
	cellHttpEnd();
	cellSslEnd();
	puts(g_failed ? "abort tests FAILED" : "abort tests passed");
	return g_failed;
}
