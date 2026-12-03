/* The burst: many HTTPS requests at once through libhttp and libssl, in RPCS3 (tools/http_burst.sh),
 * or on a console. First requests one at a time, then rounds of THREADS PPU threads started together,
 * each with one request on a client with keep-alive off, so every request is a connection and a
 * handshake of its own (with settings.txt's keep-alive on, the client reuses the ones it kept). Against tools/http_burst.sh's server on this machine (127.0.0.1:PORT: RPCS3's
 * sockets are the host's), whose certificate a root signs that only /dev_hdd0/vitals/custom-certs.pem
 * has with vitals (game.pem, the game's CA list, is another CA), so every handshake looks its issuer
 * up in the CA store's bundle as most games' do; with Sony's libssl, game.pem is that root. Each
 * line starts "burst: ": times in milliseconds, and the least of libssl's pool found free while a
 * request's connection was open. On a console (tools/http_burst.sh console), the server is on the
 * machine named by /dev_hdd0/vitals-burst/server.txt, and the lines also go to
 * /dev_hdd0/vitals-burst/burst.txt, as a console's output goes nowhere. settings.txt there, when
 * it's there, has "<threads> <libssl's pool in KB> <libhttp's pool in KB> [keep-alive, 0 or 1]" in place of THREADS and
 * the pools' sizes, to find where requests get refused (tools/http_burst.sh console stress) */

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sys/ppu_thread.h>
#include <sys/process.h>
#include <sys/sys_time.h>
#include <sys/timer.h>

#include <net/net.h>

#include <cell/cell_fs.h>
#include <cell/http.h>
#include <cell/ssl.h>
#include <cell/sysmodule.h>

SYS_PROCESS_PARAM(1001, 0x10000);

/* Not in PS3DK's headers: libssl's pool, its free size first (vitals-ssl/src/public.c) */
int cellSslGetMemoryInfo(uint32_t *free_size, uint32_t *arena, uint32_t *mallinfo);

#define HOST "127.0.0.1"
#define FOLDER "/dev_hdd0/vitals-burst"
#define PORT 18443
#define THREADS 8
#define MOST_THREADS 64
#define ROUNDS 3
#define ALONE 8
#define SSL_POOL_SIZE (512 * 1024)
#define HTTP_POOL_SIZE (512 * 1024)

/* burst.txt, while open */
static int g_out = -1;
/* The server: server.txt's first line, else HOST */
static char g_host[64] = HOST;

static void line(const char *format, ...) __attribute__((format(printf, 1, 2)));
static void line(const char *format, ...)
{
	char text[512 + 1];
	va_list arguments;
	va_start(arguments, format);
	vsnprintf(text, sizeof(text) - 1, format, arguments);
	va_end(arguments);
	printf("burst: %s\n", text);
	if (g_out >= 0) {
		uint64_t written = 0;
		size_t length = strlen(text);
		text[length] = '\n';
		cellFsWrite(g_out, text, length + 1, &written);
	}
}

typedef struct Request {
	int rc;
	int32_t status;
	int fetched;
	uint32_t ms;
	uint32_t free_open;
} Request;

static CellHttpClientId g_client;
static Request g_requests[MOST_THREADS];
static int g_threads = THREADS;
/* settings.txt's fourth value: requests reuse the connections libhttp keeps (keep-alive) */
static int g_keep_alive;
static uint32_t g_ssl_size = SSL_POOL_SIZE, g_http_size = HTTP_POOL_SIZE;
static volatile int g_go;
static volatile uint32_t g_ready;

static uint32_t ssl_free(void)
{
	uint32_t free_size = 0, arena = 0, info[10];
	return cellSslGetMemoryInfo(&free_size, &arena, info) == 0 ? free_size : 0;
}

/* A GET of https://HOST:PORT/hello, read to its end */
static void fetch(Request *out)
{
	memset(out, 0, sizeof(*out));
	system_time_t started = sys_time_get_system_time();
	CellHttpUri uri = {"https", g_host, "", "", "/hello", PORT, {0}};
	CellHttpTransId transaction = 0;
	out->rc = cellHttpCreateTransaction(&transaction, g_client, "GET", &uri);
	if (out->rc >= 0) {
		size_t sent = 0;
		out->rc = cellHttpSendRequest(transaction, NULL, 0, &sent);
		/* The connection is open and its handshake done: what libssl's pool has left now */
		out->free_open = ssl_free();
		if (out->rc >= 0)
			out->rc = cellHttpResponseGetStatusCode(transaction, &out->status);
		char body[32];
		size_t have = 0, got = 0;
		while (out->rc >= 0 && have < sizeof(body) - 1 &&
		       cellHttpRecvResponse(transaction, body + have, sizeof(body) - 1 - have, &got) == 0 && got != 0)
			have += got;
		body[have] = '\0';
		out->fetched = out->rc >= 0 && out->status == 200 && strcmp(body, "hello world") == 0;
		cellHttpDestroyTransaction(transaction);
	}
	out->ms = (uint32_t)((sys_time_get_system_time() - started) / 1000);
}

static void thread_main(uint64_t argument)
{
	__sync_fetch_and_add(&g_ready, 1);
	while (!g_go)
		sys_timer_usleep(200);
	fetch(&g_requests[argument]);
	sys_ppu_thread_exit(0);
}

static int by_time(const void *a, const void *b)
{
	uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
	return x < y ? -1 : x > y;
}

static void summary(const char *name, const Request *requests, int count, uint32_t wall)
{
	uint32_t times[MOST_THREADS > ALONE ? MOST_THREADS : ALONE];
	uint32_t lowest = UINT32_MAX;
	int fetched = 0;
	for (int i = 0; i < count; ++i) {
		times[i] = requests[i].ms;
		fetched += requests[i].fetched;
		if (requests[i].free_open != 0 && requests[i].free_open < lowest)
			lowest = requests[i].free_open;
		if (!requests[i].fetched)
			line("%s request %d failed: rc=0x%08x status=%d", name, i, (unsigned)requests[i].rc,
			     (int)requests[i].status);
	}
	qsort(times, (size_t)count, sizeof(times[0]), by_time);
	line("%s: %d of %d fetched in %u ms; each %u min, %u median, %u max; libssl's pool %u free at the least", name,
	     fetched, count, (unsigned)wall, (unsigned)times[0], (unsigned)times[count / 2], (unsigned)times[count - 1],
	     lowest == UINT32_MAX ? 0u : (unsigned)lowest);
}

static int read_file(const char *path, char *data, size_t size, size_t *length)
{
	int fd = -1;
	CellFsStat status;
	uint64_t read = 0;
	if (cellFsOpen(path, CELL_FS_O_RDONLY, &fd, NULL, 0) != CELL_FS_SUCCEEDED)
		return -1;
	int ok = cellFsFstat(fd, &status) == CELL_FS_SUCCEEDED && status.st_size < size &&
	         cellFsRead(fd, data, status.st_size, &read) == CELL_FS_SUCCEEDED;
	cellFsClose(fd);
	*length = (size_t)read;
	data[*length] = '\0';
	return ok ? 0 : -1;
}

int main(void)
{
	cellSysmoduleLoadModule(CELL_SYSMODULE_FS);
	if (cellFsOpen(FOLDER "/burst.txt", CELL_FS_O_WRONLY | CELL_FS_O_CREAT | CELL_FS_O_TRUNC, &g_out, NULL, 0) !=
	    CELL_FS_SUCCEEDED)
		g_out = -1;
	line("start");
	cellSysmoduleLoadModule(CELL_SYSMODULE_NET);
	cellSysmoduleLoadModule(CELL_SYSMODULE_HTTP);
	cellSysmoduleLoadModule(CELL_SYSMODULE_SSL);
	netInitialize();

	char server[sizeof(g_host)];
	size_t server_length = 0;
	if (read_file(FOLDER "/server.txt", server, sizeof(server), &server_length) == 0) {
		server[strcspn(server, "\r\n \t")] = '\0';
		if (server[0] != '\0')
			strcpy(g_host, server);
	}
	line("server %s:%d", g_host, PORT);

	static char ca[8192];
	size_t ca_length = 0;
	if (read_file(FOLDER "/game.pem", ca, sizeof(ca), &ca_length) != 0) {
		line("no " FOLDER "/game.pem (tools/http_burst.sh puts it there)");
		if (g_out >= 0)
			cellFsClose(g_out);
		return 1;
	}
	char settings[64];
	size_t settings_length = 0;
	if (read_file(FOLDER "/settings.txt", settings, sizeof(settings), &settings_length) == 0) {
		unsigned threads = 0, ssl_kb = 0, http_kb = 0, keep = 0;
		int given = sscanf(settings, "%u %u %u %u", &threads, &ssl_kb, &http_kb, &keep);
		if (given >= 3 && threads >= 1 && threads <= MOST_THREADS && ssl_kb >= 16 && ssl_kb <= 4096 &&
		    http_kb >= 16 && http_kb <= 4096 && keep <= 1) {
			g_threads = (int)threads;
			g_keep_alive = (int)keep;
			g_ssl_size = ssl_kb * 1024;
			g_http_size = http_kb * 1024;
		} else {
			line("settings.txt: \"<threads, 1 to %d> <libssl's pool in KB> <libhttp's in KB, 16 to 4096> [keep-alive, 0 or 1]\"",
			     MOST_THREADS);
		}
	}
	line("%d threads, libssl's pool %u KB, libhttp's %u KB, keep-alive %s", g_threads, (unsigned)(g_ssl_size / 1024),
	     (unsigned)(g_http_size / 1024), g_keep_alive ? "on" : "off");
	void *ssl_pool = malloc(g_ssl_size);
	void *http_pool = malloc(g_http_size);
	if (ssl_pool == NULL || http_pool == NULL) {
		line("no memory for the pools");
		if (g_out >= 0)
			cellFsClose(g_out);
		return 1;
	}
	line("SslInit rc=0x%08x", (unsigned)cellSslInit(ssl_pool, g_ssl_size));
	line("Init rc=0x%08x", (unsigned)cellHttpInit(http_pool, g_http_size));
	CellHttpsData list = {ca, (uint32_t)ca_length};
	line("HttpsInit rc=0x%08x", (unsigned)cellHttpsInit(1, &list));
	line("CreateClient rc=0x%08x", (unsigned)cellHttpCreateClient(&g_client));
	cellHttpClientSetKeepAlive(g_client, g_keep_alive != 0);
	/* With keep-alive, as many connections to the server as threads, not Sony's default 2, so a
	 * round's requests run together as they do without it */
	if (g_keep_alive)
		cellHttpClientSetPerHostKeepAliveMax(g_client, (uint32_t)g_threads);
	line("libssl's pool %u free of %u", (unsigned)ssl_free(), (unsigned)g_ssl_size);

	/* One at a time: what a request takes alone (the first also builds the bundle's index) */
	static Request alone[ALONE];
	system_time_t started = sys_time_get_system_time();
	for (int i = 0; i < ALONE; ++i)
		fetch(&alone[i]);
	summary("one at a time", alone, ALONE,
	        (uint32_t)((sys_time_get_system_time() - started) / 1000));

	for (int round = 1; round <= ROUNDS; ++round) {
		sys_ppu_thread_t threads[MOST_THREADS];
		g_go = 0;
		g_ready = 0;
		int created = 0;
		/* Packed: a thread that can't be made leaves no gap in threads and g_requests */
		for (int i = 0; i < g_threads; ++i)
			if (sys_ppu_thread_create(&threads[created], thread_main, (uint64_t)created, 1000, 64 * 1024,
			                          SYS_PPU_THREAD_CREATE_JOINABLE, "burst") == 0)
				++created;
		while (g_ready < (uint32_t)created)
			sys_timer_usleep(1000);
		started = sys_time_get_system_time();
		g_go = 1;
		for (int i = 0; i < created; ++i) {
			uint64_t exit_code = 0;
			sys_ppu_thread_join(threads[i], &exit_code);
		}
		char name[32];
		snprintf(name, sizeof(name), "%d at once, round %d", created, round);
		summary(name, g_requests, created, (uint32_t)((sys_time_get_system_time() - started) / 1000));
	}
	line("libssl's pool %u free after", (unsigned)ssl_free());

	cellHttpDestroyClient(g_client);
	cellHttpsEnd();
	cellHttpEnd();
	cellSslEnd();
	line("done");
	if (g_out >= 0)
		cellFsClose(g_out);
	return 0;
}
