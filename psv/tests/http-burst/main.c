/* The burst on the Vita: many HTTPS requests at once through SceHttp and SceSsl (vitals', when it's
 * installed, as for any game), in Vita3K or on a Vita (tools/http_burst.sh). The PS3's
 * (../../../ps3/tests/http-burst) on the Vita's API: first requests one at a time, then rounds of
 * threads started together, each with one request on a connection of its own with keep-alive off,
 * so every request is a connection and a handshake of its own (with settings.txt's keep-alive, each
 * request still has a connection object of its own, as many games make them, and reuses the sockets
 * the template kept). Against tools/http_burst.sh's server
 * (the PS3's tests/http-burst/server.py), whose certificate a root signs that only
 * ux0:data/vitals/custom-certs.pem has with vitals (game.pem, loaded with sceHttpsLoadCert as a
 * game's own CA, is another CA), so every handshake looks its issuer up in the CA store as most
 * games' do; with Sony's libssl, game.pem is that root.
 *
 * Its folder, ux0:data/vitals-burst, has server.txt (the server's address, else 127.0.0.1: Vita3K's
 * sockets are the host's), game.pem, and settings.txt when it's there, "<threads> <libssl's pool in
 * KB> <libhttp's pool in KB> [keep-alive, 0 or 1]" in place of THREADS and the pools' sizes. Its lines go to burst.txt
 * there, and to the TTY (Vita3K's log), each starting "burst: ": times in milliseconds, and the most
 * of libssl's pool in use while a request's connection was open. "done" is the last */

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#include <psp2/kernel/clib.h>
#include <psp2/kernel/processmgr.h>
#include <psp2/kernel/threadmgr.h>
#include <psp2/libssl.h>
#include <psp2/net/http.h>
#include <psp2/net/net.h>
#include <psp2/net/netctl.h>
#include <psp2/sysmodule.h>

#define HOST "127.0.0.1"
#define FOLDER "ux0:data/vitals-burst"
#define PORT 18443
#define THREADS 8
#define MOST_THREADS 64
#define ROUNDS 3
#define ALONE 8
#define SSL_POOL_SIZE (512 * 1024)
#define HTTP_POOL_SIZE (512 * 1024)
#define NET_MEMORY (1024 * 1024)
#define VERIFY_FLAGS (SCE_HTTPS_FLAG_SERVER_VERIFY | SCE_HTTPS_FLAG_CN_CHECK)

/* burst.txt, while open */
static SceUID g_out = -1;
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
	sceClibPrintf("burst: %s\n", text);
	if (g_out >= 0) {
		size_t length = strlen(text);
		text[length] = '\n';
		sceIoWrite(g_out, text, length + 1);
	}
}

typedef struct Request {
	int rc;
	int status;
	int fetched;
	uint32_t ms;
	/* Where the time went: sending (connecting, the handshake and the response's header), reading
	 * the body, deleting the request and connection */
	uint32_t send_ms, read_ms, delete_ms;
	uint32_t in_use_open;
} Request;

static int g_template = -1;
static Request g_requests[MOST_THREADS];
static int g_threads = THREADS;
/* settings.txt's fourth value: requests reuse the connections libhttp keeps (keep-alive) */
static int g_keep_alive;
static uint32_t g_ssl_size = SSL_POOL_SIZE, g_http_size = HTTP_POOL_SIZE;
static volatile int g_go;
static volatile uint32_t g_ready;

static uint32_t ms_since(SceUInt64 started)
{
	return (uint32_t)((sceKernelGetProcessTimeWide() - started) / 1000);
}

static uint32_t ssl_in_use(void)
{
	SceSslMemoryPoolStats stats;
	memset(&stats, 0, sizeof(stats));
	return sceSslGetMemoryPoolStats(&stats) >= 0 ? stats.currentInuseSize : 0;
}

/* A GET of https://host:PORT/hello on a connection of its own, read to its end */
static void fetch(Request *out)
{
	memset(out, 0, sizeof(*out));
	SceUInt64 started = sceKernelGetProcessTimeWide();
	char url[128];
	snprintf(url, sizeof(url), "https://%s:%d/hello", g_host, PORT);
	int connection = sceHttpCreateConnectionWithURL(g_template, url, g_keep_alive ? SCE_HTTP_ENABLE : SCE_HTTP_DISABLE);
	int request = connection >= 0 ? sceHttpCreateRequestWithURL(connection, SCE_HTTP_METHOD_GET, url, 0) : connection;
	out->rc = request;
	if (request >= 0) {
		out->rc = sceHttpSendRequest(request, NULL, 0);
		out->send_ms = ms_since(started);
		/* The connection is open and its handshake done: what libssl's pool holds now */
		out->in_use_open = ssl_in_use();
		if (out->rc >= 0)
			out->rc = sceHttpGetStatusCode(request, &out->status);
		char body[32];
		int have = 0;
		while (out->rc >= 0 && have < (int)sizeof(body) - 1) {
			int got = sceHttpReadData(request, body + have, sizeof(body) - 1 - (unsigned)have);
			if (got < 0)
				out->rc = got;
			if (got <= 0)
				break;
			have += got;
		}
		body[have] = '\0';
		out->read_ms = ms_since(started) - out->send_ms;
		out->fetched = out->rc >= 0 && out->status == 200 && strcmp(body, "hello world") == 0;
		sceHttpDeleteRequest(request);
	}
	if (connection >= 0)
		sceHttpDeleteConnection(connection);
	out->ms = ms_since(started);
	out->delete_ms = out->ms - out->send_ms - out->read_ms;
}

static int thread_main(SceSize size, void *argument)
{
	(void)size;
	int index = *(const int *)argument;
	__atomic_fetch_add(&g_ready, 1, __ATOMIC_SEQ_CST);
	while (!g_go)
		sceKernelDelayThread(200);
	fetch(&g_requests[index]);
	return 0;
}

static int by_time(const void *a, const void *b)
{
	uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
	return x < y ? -1 : x > y;
}

static void summary(const char *name, const Request *requests, int count, uint32_t wall)
{
	uint32_t times[MOST_THREADS > ALONE ? MOST_THREADS : ALONE];
	uint32_t most = 0;
	int fetched = 0;
	if (count == 0) {
		line("%s: no threads", name);
		return;
	}
	for (int i = 0; i < count; ++i) {
		times[i] = requests[i].ms;
		fetched += requests[i].fetched;
		if (requests[i].in_use_open > most)
			most = requests[i].in_use_open;
		if (!requests[i].fetched)
			line("%s request %d failed: rc=0x%08x status=%d", name, i, (unsigned)requests[i].rc, requests[i].status);
	}
	qsort(times, (size_t)count, sizeof(times[0]), by_time);
	line("%s: %d of %d fetched in %u ms; each %u min, %u median, %u max; libssl's pool %u in use at the most", name,
	     fetched, count, (unsigned)wall, (unsigned)times[0], (unsigned)times[count / 2], (unsigned)times[count - 1],
	     (unsigned)most);
	/* Each request's send/read/delete in ms, in the order they were made */
	char each[MOST_THREADS > ALONE ? 16 * MOST_THREADS : 16 * ALONE] = "";
	size_t used = 0;
	for (int i = 0; i < count && used < sizeof(each); ++i)
		used += (size_t)snprintf(each + used, sizeof(each) - used, " %u/%u/%u", (unsigned)requests[i].send_ms,
		                         (unsigned)requests[i].read_ms, (unsigned)requests[i].delete_ms);
	line("%s: send/read/delete ms:%s", name, each);
}

static int read_file(const char *path, char *data, size_t size, size_t *length)
{
	*length = 0;
	data[0] = '\0';
	SceUID fd = sceIoOpen(path, SCE_O_RDONLY, 0);
	if (fd < 0)
		return -1;
	int read = sceIoRead(fd, data, (SceSize)(size - 1));
	sceIoClose(fd);
	if (read < 0 || (size_t)read >= size - 1)
		return -1;
	*length = (size_t)read;
	data[*length] = '\0';
	return 0;
}

static void finish(int code)
{
	if (g_out >= 0)
		sceIoClose(g_out);
	sceKernelExitProcess(code);
}

static int start_network(void)
{
	int rc = sceSysmoduleLoadModule(SCE_SYSMODULE_NET);
	if (rc < 0)
		return rc;
	static char memory[NET_MEMORY];
	SceNetInitParam net = {memory, NET_MEMORY, 0};
	rc = sceNetInit(&net);
	if (rc < 0 && (unsigned)rc != 0x80410201u) /* already initialized */
		return rc;
	rc = sceNetCtlInit();
	if (rc < 0)
		return rc;
	/* Connected, within 10 s */
	for (int i = 0; i < 100; ++i) {
		int state = 0;
		if (sceNetCtlInetGetState(&state) >= 0 && state == SCE_NETCTL_STATE_CONNECTED)
			return 0;
		sceKernelDelayThread(100000);
	}
	return -1;
}

int main(void)
{
	sceIoMkdir(FOLDER, 0777);
	g_out = sceIoOpen(FOLDER "/burst.txt", SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0666);
	line("start");
	int rc = start_network();
	if (rc < 0) {
		line("no network: 0x%08x", (unsigned)rc);
		finish(1);
	}
	/* HTTPS brings in libhttp and libssl, which vitals (when installed) replaces */
	line("HTTPS module rc=0x%08x", (unsigned)sceSysmoduleLoadModule(SCE_SYSMODULE_HTTPS));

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
		finish(1);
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
	line("SslInit rc=0x%08x", (unsigned)sceSslInit(g_ssl_size));
	line("Init rc=0x%08x", (unsigned)sceHttpInit(g_http_size));
	SceHttpsData game = {ca, (unsigned)ca_length};
	const SceHttpsData *list[] = {&game};
	line("HttpsLoadCert rc=0x%08x", (unsigned)sceHttpsLoadCert(1, list, NULL, NULL));
	line("HttpsEnableOption rc=0x%08x", (unsigned)sceHttpsEnableOption(VERIFY_FLAGS));
	g_template = sceHttpCreateTemplate("vitals-burst/1.0", SCE_HTTP_VERSION_1_1, SCE_HTTP_DISABLE);
	line("CreateTemplate rc=0x%08x", (unsigned)g_template);
	if (g_template < 0)
		finish(1);
	sceHttpSetConnectTimeOut(g_template, 10000000);
	sceHttpSetSendTimeOut(g_template, 30000000);
	sceHttpSetRecvTimeOut(g_template, 30000000);
	line("libssl's pool %u in use of %u", (unsigned)ssl_in_use(), (unsigned)g_ssl_size);

	/* One at a time: what a request takes alone */
	static Request alone[ALONE];
	SceUInt64 started = sceKernelGetProcessTimeWide();
	for (int i = 0; i < ALONE; ++i)
		fetch(&alone[i]);
	summary("one at a time", alone, ALONE, ms_since(started));

	static int indexes[MOST_THREADS];
	for (int round = 1; round <= ROUNDS; ++round) {
		SceUID threads[MOST_THREADS];
		g_go = 0;
		g_ready = 0;
		int created = 0;
		/* Packed: a thread that can't be made or started leaves no gap in threads and g_requests */
		for (int i = 0; i < g_threads; ++i) {
			SceUID thread = sceKernelCreateThread("burst", thread_main, 0x10000100, 64 * 1024, 0, 0, NULL);
			if (thread < 0)
				continue;
			indexes[created] = created;
			if (sceKernelStartThread(thread, sizeof(int), &indexes[created]) < 0) {
				sceKernelDeleteThread(thread);
				continue;
			}
			threads[created++] = thread;
		}
		while (g_ready < (uint32_t)created)
			sceKernelDelayThread(1000);
		started = sceKernelGetProcessTimeWide();
		g_go = 1;
		for (int i = 0; i < created; ++i) {
			int status = 0;
			sceKernelWaitThreadEnd(threads[i], &status, NULL);
			sceKernelDeleteThread(threads[i]);
		}
		char name[32];
		snprintf(name, sizeof(name), "%d at once, round %d", created, round);
		summary(name, g_requests, created, ms_since(started));
	}
	SceSslMemoryPoolStats ssl;
	SceHttpMemoryPoolStats http;
	memset(&ssl, 0, sizeof(ssl));
	memset(&http, 0, sizeof(http));
	sceSslGetMemoryPoolStats(&ssl);
	sceHttpGetMemoryPoolStats(&http);
	line("libssl's pool %u in use after, %u at the most; libhttp's %u after, %u at the most",
	     (unsigned)ssl.currentInuseSize, (unsigned)ssl.maxInuseSize, (unsigned)http.currentInuseSize,
	     (unsigned)http.maxInuseSize);

	sceHttpDeleteTemplate(g_template);
	sceHttpsUnloadCert();
	sceHttpTerm();
	/* libssl again, as a game that ends its network and starts it later: its pool must be freed */
	line("SslTerm rc=0x%08x", (unsigned)sceSslTerm());
	line("SslInit again rc=0x%08x", (unsigned)sceSslInit(g_ssl_size));
	line("SslTerm again rc=0x%08x", (unsigned)sceSslTerm());
	line("done");
	finish(0);
	return 0;
}
