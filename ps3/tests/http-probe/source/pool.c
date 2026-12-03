/* The probe's half for the connection pools: how many connections a client may hold at once (its
 * total and per-host pool sizes), what a request past them gets, whether a kept connection counts,
 * and the connection wait (cellHttpClientSetConnectionWaitStatus). 18080 and the proxy's port,
 * 18081, which answers a plain request itself, are two hosts for the pool */

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>

#include <cell/http.h>

#define HOST "127.0.0.1"
#define PORT 18080
#define OTHER_PORT 18081

static void say(const char *format, ...) __attribute__((format(printf, 1, 2)));
static void say(const char *format, ...)
{
	char text[640];
	va_list arguments;
	va_start(arguments, format);
	vsnprintf(text, sizeof(text), format, arguments);
	va_end(arguments);
	printf("probe: %s\n", text);
}

/* A request sent, its response not read: the connection stays the transaction's */
static int held_at(CellHttpClientId client, const char *host, unsigned port, CellHttpTransId *transaction)
{
	CellHttpUri uri = {"http", host, "", "", "/plain", port, {0}};
	*transaction = 0;
	int rc = cellHttpCreateTransaction(transaction, client, "GET", &uri);
	if (rc < 0)
		return rc;
	size_t sent = 0;
	return cellHttpSendRequest(*transaction, NULL, 0, &sent);
}

/* The response read to its end: a keep-alive connection goes back to the client */
static int held(CellHttpClientId client, unsigned port, CellHttpTransId *transaction)
{
	return held_at(client, HOST, port, transaction);
}

static void drain(CellHttpTransId transaction)
{
	char body[256];
	size_t got = 0;
	while (cellHttpRecvResponse(transaction, body, sizeof(body), &got) == 0 && got != 0)
		;
}

static void destroy(CellHttpTransId transaction)
{
	if (transaction != 0)
		cellHttpDestroyTransaction(transaction);
}

static int64_t now(void)
{
	struct timeval time;
	gettimeofday(&time, NULL);
	return (int64_t)time.tv_sec * 1000000 + time.tv_usec;
}

/* count requests to one host, each holding its connection, with these settings (0: the default) */
static void series(const char *name, int keep_alive, size_t keep_alive_max, size_t per_host, size_t total, int count)
{
	CellHttpClientId client = 0;
	CellHttpTransId transactions[12];
	cellHttpCreateClient(&client);
	cellHttpClientSetKeepAlive(client, keep_alive);
	if (keep_alive_max != 0)
		cellHttpClientSetPerHostKeepAliveMax(client, keep_alive_max);
	if (per_host != 0)
		cellHttpClientSetPerHostPoolSize(client, per_host);
	if (total != 0)
		cellHttpClientSetTotalPoolSize(client, total);
	char results[160] = "";
	for (int i = 0; i < count; ++i) {
		int rc = held(client, PORT, &transactions[i]);
		snprintf(results + strlen(results), sizeof(results) - strlen(results), "%s%s",
		         i == 0 ? "" : " ", rc == 0 ? "ok" : rc == (int)0x80710012 ? "full" : "error");
	}
	say("pool %s: %s", name, results);
	for (int i = 0; i < count; ++i)
		destroy(transactions[i]);
	cellHttpDestroyClient(client);
}

void pool_probe(void)
{
	series("keep-alive, max 3", 1, 3, 0, 0, 5);
	series("keep-alive, max 3, per host 1", 1, 3, 1, 0, 5);
	series("keep-alive, max 8, per host 3", 1, 8, 3, 0, 9);
	series("keep-alive, max 1, per host 3", 1, 1, 3, 0, 5);
	series("keep-alive, max 8, total 3", 1, 8, 0, 3, 9);
	series("no keep-alive", 0, 0, 0, 0, 10);
	series("no keep-alive, per host 2", 0, 0, 2, 0, 4);
	series("no keep-alive, max 1, per host 4", 0, 1, 4, 0, 6);
	series("no keep-alive, total 3", 0, 0, 0, 3, 6);
	{
		/* Sizes of 0 */
		CellHttpClientId zero = 0;
		CellHttpTransId transaction = 0;
		cellHttpCreateClient(&zero);
		cellHttpClientSetKeepAlive(zero, false);
		cellHttpClientSetPerHostPoolSize(zero, 0);
		say("pool per host 0 rc=0x%08x", (unsigned)held(zero, PORT, &transaction));
		destroy(transaction);
		cellHttpDestroyClient(zero);
		cellHttpCreateClient(&zero);
		cellHttpClientSetTotalPoolSize(zero, 0);
		say("pool total 0 rc=0x%08x", (unsigned)held(zero, PORT, &transaction));
		destroy(transaction);
		cellHttpDestroyClient(zero);
	}

	CellHttpClientId client = 0;
	CellHttpTransId a = 0, b = 0, c = 0;
	bool wait = true;

	cellHttpCreateClient(&client);
	/* The call first: in one say() GCC reads wait before the call has written it */
	int wait_rc = cellHttpClientGetConnectionWaitStatus(client, &wait);
	say("pool default wait rc=0x%08x %d", (unsigned)wait_rc, wait);
	say("pool set per host 0 rc=0x%08x", (unsigned)cellHttpClientSetPerHostPoolSize(client, 0));
	say("pool set total 0 rc=0x%08x", (unsigned)cellHttpClientSetTotalPoolSize(client, 0));
	cellHttpDestroyClient(client);

	/* One a host: a second request to the host while the first holds its connection, then one to
	 * the other host, then the host again once the first's response is read */
	cellHttpCreateClient(&client);
	cellHttpClientSetPerHostPoolSize(client, 1);
	say("pool per host 1 first rc=0x%08x", (unsigned)held(client, PORT, &a));
	say("pool per host 1 second rc=0x%08x", (unsigned)held(client, PORT, &b));
	destroy(b);
	say("pool per host 1 other host rc=0x%08x", (unsigned)held(client, OTHER_PORT, &b));
	destroy(b);
	drain(a);
	say("pool per host 1 after the first's body rc=0x%08x", (unsigned)held(client, PORT, &c));
	destroy(c);
	destroy(a);
	cellHttpDestroyClient(client);

	/* One in all: the other host while a connection is held, then while it's only kept */
	cellHttpCreateClient(&client);
	cellHttpClientSetTotalPoolSize(client, 1);
	say("pool total 1 first rc=0x%08x", (unsigned)held(client, PORT, &a));
	say("pool total 1 other host held rc=0x%08x", (unsigned)held(client, OTHER_PORT, &b));
	destroy(b);
	drain(a);
	destroy(a);
	say("pool total 1 other host kept rc=0x%08x", (unsigned)held(client, OTHER_PORT, &b));
	drain(b);
	destroy(b);
	say("pool total 1 first host again rc=0x%08x", (unsigned)held(client, PORT, &c));
	destroy(c);
	cellHttpDestroyClient(client);

	/* A connection given to the game, and a refused one: do they still count */
	cellHttpCreateClient(&client);
	cellHttpClientSetPerHostPoolSize(client, 1);
	say("pool released first rc=0x%08x", (unsigned)held(client, PORT, &a));
	int socket = -1;
	say("pool released release rc=0x%08x", (unsigned)cellHttpTransactionReleaseConnection(a, &socket));
	say("pool released second rc=0x%08x", (unsigned)held(client, PORT, &b));
	destroy(b);
	destroy(a);
	CellHttpUri refused = {"http", HOST, "", "", "/", 1, {0}};
	size_t sent = 0;
	cellHttpCreateTransaction(&a, client, "GET", &refused);
	say("pool refused first rc=0x%08x", (unsigned)cellHttpSendRequest(a, NULL, 0, &sent));
	say("pool refused second rc=0x%08x", (unsigned)held(client, PORT, &b));
	destroy(b);
	destroy(a);
	cellHttpDestroyClient(client);

	/* More a host: 3 with 2 a host, and 9 with the default 8 */
	CellHttpTransId many[9];
	cellHttpCreateClient(&client);
	cellHttpClientSetPerHostPoolSize(client, 2);
	for (int i = 0; i < 3; ++i)
		say("pool per host 2 request %d rc=0x%08x", i + 1, (unsigned)held(client, PORT, &many[i]));
	for (int i = 0; i < 3; ++i)
		destroy(many[i]);
	cellHttpDestroyClient(client);
	cellHttpCreateClient(&client);
	for (int i = 0; i < 9; ++i)
		say("pool default request %d rc=0x%08x", i + 1, (unsigned)held(client, PORT, &many[i]));
	for (int i = 0; i < 9; ++i)
		destroy(many[i]);
	cellHttpDestroyClient(client);

	/* Two in all, over three hosts (localhost is another name for the pool) */
	cellHttpCreateClient(&client);
	cellHttpClientSetTotalPoolSize(client, 2);
	say("pool total 2 first rc=0x%08x", (unsigned)held(client, PORT, &a));
	say("pool total 2 second rc=0x%08x", (unsigned)held(client, OTHER_PORT, &b));
	say("pool total 2 third rc=0x%08x", (unsigned)held_at(client, "localhost", PORT, &c));
	destroy(c);
	destroy(b);
	destroy(a);
	cellHttpDestroyClient(client);

	/* A response read to its end with its transaction still there: does its connection count */
	cellHttpCreateClient(&client);
	cellHttpClientSetTotalPoolSize(client, 1);
	held(client, PORT, &a);
	drain(a);
	say("pool total 1 after the body, transaction kept rc=0x%08x", (unsigned)held(client, OTHER_PORT, &b));
	destroy(b);
	destroy(a);
	cellHttpDestroyClient(client);

	/* The wait: a second request while the first holds the connection waits for it, a second at most */
	cellHttpCreateClient(&client);
	cellHttpClientSetTotalPoolSize(client, 1);
	say("pool wait on rc=0x%08x", (unsigned)cellHttpClientSetConnectionWaitStatus(client, true));
	say("pool wait timeout rc=0x%08x", (unsigned)cellHttpClientSetConnectionWaitTimeout(client, 1000000));
	say("pool wait first rc=0x%08x", (unsigned)held(client, PORT, &a));
	int64_t started = now();
	int rc = held(client, OTHER_PORT, &b);
	int64_t waited = now() - started;
	say("pool wait second rc=0x%08x after %s", (unsigned)rc,
	    waited < 500000 ? "under 0.5 s" : waited < 3000000 ? "0.5 to 3 s" : "over 3 s");
	destroy(b);
	destroy(a);
	cellHttpDestroyClient(client);
}
