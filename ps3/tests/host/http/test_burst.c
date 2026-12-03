/* Many HTTPS requests at once on the PS3's libhttp and libssl, built with ThreadSanitizer: each round
 * starts every thread together, each with a request of its own on one client with keep-alive off
 * and room for all of them in its pools,
 * so every request is a new connection and a new handshake. The server's certificate is signed by a
 * root only Mozilla's bundle has (not the game's CA list, not Sony's), so every handshake looks its
 * issuer up in the bundle (ca_store.c's bundle_root), as games' handshakes to most servers do.
 * Then the same burst with a libssl pool too small for all of it at once: what doesn't fit must fail
 * as a request, with what it took given back. run_burst_test.py makes the certificates and the
 * bundle, and starts a server that handshakes on a thread per connection; probe_host.c's main sets
 * up /dev_hdd0 and calls this one */
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <cell/http.h>
#include <cell/ssl.h>

const char *vh_test_hdd(void);
int vitals_probe_main(void);

/* pool_posix.c's count of libssl's pool */
extern size_t vs_test_pool_used, vs_test_pool_peak;
size_t vs_test_pool_refused(void);
/* key_slot_size.c's: one of PSA's key slots */
size_t vs_test_key_slot_size(void);

static int g_failed;
#define CHECK(condition)                                                                                       \
	do {                                                                                                       \
		if (!(condition)) {                                                                                    \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition);                                        \
			g_failed = 1;                                                                                      \
		}                                                                                                      \
	} while (0)

#define THREADS 16
#define ROUNDS 3

typedef struct Request {
	int rc;
	int32_t status;
	int tls;
	char body[32];
	double milliseconds;
} Request;

static unsigned g_port;
static CellHttpClientId g_client;
/* A start line for the threads (macOS has no pthread_barrier_t) */
static pthread_mutex_t g_start_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_start_moved = PTHREAD_COND_INITIALIZER;
static int g_waiting, g_round;
static Request g_requests[THREADS];

static double now_ms(void)
{
	struct timespec time;
	clock_gettime(CLOCK_MONOTONIC, &time);
	return (double)time.tv_sec * 1000.0 + (double)time.tv_nsec / 1e6;
}

/* A GET of https://127.0.0.1:port/hello, read to its end */
static void fetch(Request *out)
{
	memset(out, 0, sizeof(*out));
	double started = now_ms();
	CellHttpUri uri = {"https", "127.0.0.1", "", "", "/hello", g_port, {0}};
	CellHttpTransId transaction = 0;
	out->rc = cellHttpCreateTransaction(&transaction, g_client, "GET", &uri);
	if (out->rc >= 0) {
		size_t sent = 0, have = 0, got = 0;
		out->rc = cellHttpSendRequest(transaction, NULL, 0, &sent);
		if (out->rc >= 0)
			out->rc = cellHttpResponseGetStatusCode(transaction, &out->status);
		while (out->rc >= 0 && have < sizeof(out->body) - 1 &&
		       cellHttpRecvResponse(transaction, out->body + have, sizeof(out->body) - 1 - have, &got) == 0 &&
		       got != 0)
			have += got;
		char cipher[64] = "";
		size_t required = 0;
		out->tls = cellHttpTransactionGetSslCipherName(transaction, cipher, sizeof(cipher), &required) == 0 &&
		           cipher[0] != '\0';
		cellHttpDestroyTransaction(transaction);
	}
	out->milliseconds = now_ms() - started;
}

static int fetched(const Request *request)
{
	return request->rc >= 0 && request->status == 200 && request->tls && strcmp(request->body, "hello world") == 0;
}

static void *thread_main(void *argument)
{
	Request *request = argument;
	pthread_mutex_lock(&g_start_lock);
	int round = g_round;
	if (++g_waiting == THREADS) {
		g_waiting = 0;
		++g_round;
		pthread_cond_broadcast(&g_start_moved);
	}
	while (g_round == round)
		pthread_cond_wait(&g_start_moved, &g_start_lock);
	pthread_mutex_unlock(&g_start_lock);
	fetch(request);
	return NULL;
}

/* Every thread's request at once; how many were fetched, and the slowest one's time */
static int burst(double *slowest)
{
	pthread_t threads[THREADS];
	for (int i = 0; i < THREADS; ++i)
		CHECK(pthread_create(&threads[i], NULL, thread_main, &g_requests[i]) == 0);
	int count = 0;
	*slowest = 0;
	for (int i = 0; i < THREADS; ++i) {
		pthread_join(threads[i], NULL);
		count += fetched(&g_requests[i]);
		if (g_requests[i].milliseconds > *slowest)
			*slowest = g_requests[i].milliseconds;
	}
	return count;
}

static char *read_file(const char *path, size_t *size)
{
	FILE *file = fopen(path, "rb");
	if (file == NULL)
		return NULL;
	static char data[16384];
	*size = fread(data, 1, sizeof(data) - 1, file);
	fclose(file);
	data[*size] = '\0';
	return data;
}

static char g_ssl_pool[1024 * 1024], g_http_pool[512 * 1024];

/* libssl and libhttp set up as a game does, with a libssl pool of ssl_size, and the client: keep-alive
 * off, so each request connects */
static void start(size_t ssl_size, const CellHttpsData *list)
{
	CHECK(cellSslInit(g_ssl_pool, ssl_size) == 0);
	CHECK(cellHttpInit(g_http_pool, sizeof(g_http_pool)) == 0);
	CHECK(cellHttpsInit(1, list) == 0);
	CHECK(cellHttpCreateClient(&g_client) == 0);
	CHECK(cellHttpClientSetKeepAlive(g_client, false) == 0);
	/* All 16 at once to the one host: past the default 8 a host, as a game may set it */
	CHECK(cellHttpClientSetPerHostPoolSize(g_client, THREADS) == 0);
}

static void stop(void)
{
	cellHttpDestroyClient(g_client);
	cellHttpsEnd();
	cellHttpEnd();
	cellSslEnd();
}

int vitals_probe_main(void)
{
	const char *port = getenv("VITALS_BURST_PORT"), *ca_path = getenv("VITALS_BURST_GAME_CA");
	if (port == NULL || ca_path == NULL) {
		puts("VITALS_BURST_PORT and VITALS_BURST_GAME_CA are needed (run_burst_test.py)");
		return 2;
	}
	g_port = (unsigned)atoi(port);
	/* The game's CA list: a CA that didn't sign the server's certificate, so the bundle is asked */
	size_t size = 0;
	char *ca = read_file(ca_path, &size);
	CHECK(ca != NULL);
	if (ca == NULL)
		return 1;
	CellHttpsData list = {ca, (uint32_t)size};

	/* One request alone first: the bundle's index is built, and what a handshake takes is known */
	start(sizeof(g_ssl_pool), &list);
	size_t before = vs_test_pool_used;
	Request alone;
	fetch(&alone);
	CHECK(fetched(&alone));
	size_t settled = vs_test_pool_used, handshake = vs_test_pool_peak - settled;
	printf("one request: %.0f ms, %zu bytes of libssl's pool kept (the bundle's index, the client's context),"
	       " %zu more at its peak\n",
	       alone.milliseconds, settled - before, handshake);

	/* Bursts with all the pool needs: every request fetched, and the pool back where it was. Not
	 * quite: PSA keeps the key slots that many handshakes at once needed (its key store grows in
	 * slices of 16, 32, 64... slots, each kept until psa_crypto_free), and cellSslEnd gives it all
	 * back. How many keys are alive at once depends on how the threads happen to overlap, so a later
	 * burst can need a slice the first didn't: from one burst to the next, the pool may only grow by
	 * whole slices, each one not had before (the first, 16 slots, came with the request alone) */
	size_t steady = 0, slice = 16 * vs_test_key_slot_size();
	unsigned grown = 0;
	for (int round = 0; round < ROUNDS; ++round) {
		double slowest = 0;
		int count = burst(&slowest);
		printf("burst %d: %d of %d fetched, the slowest in %.0f ms, the pool's peak %zu bytes, %zu held after\n",
		       round + 1, count, THREADS, slowest, vs_test_pool_peak, vs_test_pool_used);
		CHECK(count == THREADS);
		for (int i = 0; i < THREADS; ++i)
			if (!fetched(&g_requests[i]))
				printf("  request %d: rc 0x%08X, status %d, tls %d\n", i, (unsigned)g_requests[i].rc,
				       (int)g_requests[i].status, g_requests[i].tls);
		size_t held = vs_test_pool_used;
		if (round > 0) {
			/* In slices: bit i for the slice of 16 << i slots */
			CHECK(held >= steady && (held - steady) % slice == 0);
			size_t slices = held >= steady ? (held - steady) / slice : 0;
			CHECK((slices & 1) == 0 && (slices & grown) == 0);
			grown |= (unsigned)slices;
		}
		steady = held;
		CHECK(steady - settled < 16384);
	}
	CHECK(vs_test_pool_refused() == 0);
	stop();
	CHECK(vs_test_pool_used == 0);

	/* A pool with room for about three handshakes at once past what stays: some of the burst's
	 * handshakes find no memory, and fail as requests; the rest are fetched, and what failed is
	 * given back */
	size_t small = steady + 3 * handshake;
	start(small, &list);
	fetch(&alone);
	CHECK(fetched(&alone));
	int total = 0;
	for (int round = 0; round < ROUNDS; ++round) {
		double slowest = 0;
		total += burst(&slowest);
		for (int i = 0; i < THREADS; ++i)
			CHECK(fetched(&g_requests[i]) || g_requests[i].rc < 0 || g_requests[i].status == 0);
		CHECK(vs_test_pool_used <= steady);
	}
	printf("a pool of %zu bytes: %d of %d fetched, %zu allocations refused\n", small, total, ROUNDS * THREADS,
	       vs_test_pool_refused());
	CHECK(total > 0 && vs_test_pool_refused() > 0);
	stop();
	CHECK(vs_test_pool_used == 0);

	puts(g_failed ? "Burst: FAILED"
	              : "Burst: concurrent handshakes through Mozilla's bundle, and a pool too small for them: PASS");
	return g_failed;
}
