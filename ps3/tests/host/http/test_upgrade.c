/* Upgrades to https in the redirect list on the PS3's libhttp (vitals-http/src/redirect.c and
 * transaction.c's take_uri), on this machine against the Vita's libhttp test server
 * (psv/vitals-http/tests/server.py: plain HTTP on VITALS_UPGRADE_PORT, HTTPS on the next port).
 * run_upgrade_test.py writes the list: upgrade.vitals.test, which doesn't exist, all of it, and
 * /only-this on the plain server, both to the HTTPS port. probe_host.c's main sets up /dev_hdd0 and
 * calls this one */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

#define UPGRADED_HOST "upgrade.vitals.test"

typedef struct Fetched {
	int rc;
	int32_t status;
	char body[128];
	int tls;
	/* What cellHttpTransactionGetUri gives the game back */
	char scheme[16], host[128];
	unsigned port;
} Fetched;

static unsigned g_port;

/* A GET for http://host:port/path, read to its end */
static void fetch(CellHttpClientId client, const char *host, const char *path, Fetched *out)
{
	memset(out, 0, sizeof(*out));
	CellHttpUri uri = {"http", host, "", "", path, g_port, {0}};
	CellHttpTransId transaction = 0;
	out->rc = cellHttpCreateTransaction(&transaction, client, "GET", &uri);
	if (out->rc < 0)
		return;
	size_t sent = 0, have = 0, got = 0;
	out->rc = cellHttpSendRequest(transaction, NULL, 0, &sent);
	if (out->rc >= 0)
		out->rc = cellHttpResponseGetStatusCode(transaction, &out->status);
	while (out->rc >= 0 && have < sizeof(out->body) - 1 &&
	       cellHttpRecvResponse(transaction, out->body + have, sizeof(out->body) - 1 - have, &got) == 0 && got != 0)
		have += got;
	char cipher[64] = "";
	size_t required = 0;
	out->tls = cellHttpTransactionGetSslCipherName(transaction, cipher, sizeof(cipher), &required) == 0 &&
	           cipher[0] != '\0';
	char pool[512];
	CellHttpUri back;
	if (cellHttpTransactionGetUri(transaction, &back, pool, sizeof(pool), &required) == 0) {
		snprintf(out->scheme, sizeof(out->scheme), "%s", back.scheme != NULL ? back.scheme : "");
		snprintf(out->host, sizeof(out->host), "%s", back.hostname != NULL ? back.hostname : "");
		out->port = back.port;
	}
	cellHttpDestroyTransaction(transaction);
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

/* flags/tls.off in /dev_hdd0/vitals, there or not */
static void tls_off(int there)
{
	char path[600];
	snprintf(path, sizeof(path), "%s/vitals/flags", vh_test_hdd());
	char command[700];
	snprintf(command, sizeof(command), "mkdir -p '%s'", path);
	CHECK(system(command) == 0);
	snprintf(path, sizeof(path), "%s/vitals/flags/tls.off", vh_test_hdd());
	if (there) {
		FILE *file = fopen(path, "w");
		CHECK(file != NULL);
		if (file != NULL)
			fclose(file);
	} else
		unlink(path);
}

int vitals_probe_main(void)
{
	const char *port = getenv("VITALS_UPGRADE_PORT"), *ca_path = getenv("VITALS_UPGRADE_CA");
	if (port == NULL || ca_path == NULL) {
		puts("VITALS_UPGRADE_PORT and VITALS_UPGRADE_CA are needed (run_upgrade_test.py)");
		return 2;
	}
	g_port = (unsigned)atoi(port);
	static char ssl_pool[512 * 1024], http_pool[512 * 1024];
	CHECK(cellSslInit(ssl_pool, sizeof(ssl_pool)) == 0);
	CHECK(cellHttpInit(http_pool, sizeof(http_pool)) == 0);
	Fetched f;

	/* Before the game sets https up there's no TLS to upgrade over: the host doesn't exist */
	CellHttpClientId client = 0;
	CHECK(cellHttpCreateClient(&client) == 0);
	fetch(client, UPGRADED_HOST, "/hello", &f);
	CHECK(f.rc < 0);
	cellHttpDestroyClient(client);

	/* The server's own certificate as the game's CA list */
	size_t size = 0;
	char *ca = read_file(ca_path, &size);
	CHECK(ca != NULL);
	CellHttpsData list = {ca, (uint32_t)size};
	CHECK(cellHttpsInit(1, &list) == 0);
	CHECK(cellHttpCreateClient(&client) == 0);
	CHECK(cellHttpClientSetAutoRedirect(client, true) == 0);

	/* A whole host: over TLS, and the URI the game reads back is still http on its port */
	fetch(client, UPGRADED_HOST, "/hello", &f);
	CHECK(f.rc >= 0 && f.status == 200 && strcmp(f.body, "hello world") == 0 && f.tls);
	CHECK(strcmp(f.scheme, "http") == 0 && f.port == g_port);

	/* One path: under it over TLS, beside it and elsewhere as plain HTTP (404s here) */
	fetch(client, "127.0.0.1", "/only-this/x", &f);
	CHECK(f.rc >= 0 && f.status == 404 && f.tls);
	fetch(client, "127.0.0.1", "/only-thisx", &f);
	CHECK(f.rc >= 0 && f.status == 404 && !f.tls);
	fetch(client, "127.0.0.1", "/hello", &f);
	CHECK(f.rc >= 0 && f.status == 200 && !f.tls);

	/* A redirect libhttp follows to an http URL the list upgrades */
	fetch(client, "127.0.0.1", "/redirect-upgrade", &f);
	CHECK(f.rc >= 0 && f.status == 200 && strcmp(f.body, "hello world") == 0 && f.tls);

	/* While tls.off is there, nothing is upgraded: the host doesn't exist, so the request fails */
	tls_off(1);
	fetch(client, UPGRADED_HOST, "/hello", &f);
	CHECK(f.rc < 0);
	tls_off(0);

	cellHttpDestroyClient(client);
	cellHttpEnd();
	puts(g_failed ? "upgrades: FAILED" : "upgrades: whole host, one path, a redirect followed, none without TLS: PASS");
	return g_failed;
}
