/* vitals' additions, as the Vita's vitals-http has them (its redirect.c and useragent.c):
 *
 * - The host redirect list, /dev_hdd0/vitals/redirects.txt: "old-host new-host" pairs, one a
 *   line, '#' comments, 32 at most (shared/src/redirect_rules.c, the Vita's too).
 *   A transaction's host goes through it wherever it's set (cellHttpCreateTransaction,
 *   cellHttpTransactionSetUri, a redirect followed), so the connection, the Host header, the
 *   certificate check and the URI the game reads back are all the new host's, as on the Vita.
 *   cellHttpClientCloseConnections takes an old host too. A redirected host's receive timeout is
 *   30 seconds at least, as on the Vita: community servers can be slow.
 * - The User-Agent: the first line of /dev_hdd0/vitals/useragent.txt that isn't empty or a '#'
 *   comment, trimmed, at most 127 printable ASCII characters, takes the place of the library's part
 *   of the default agent ("libhttp/4.9.3-000 (CellOS)" after "PS3Application", or the build's
 *   USER_AGENT). A game that sets its own agent keeps it, as on the Vita.
 *
 * - URL rewrites, in the same list: "scheme://host[:port][/prefix] scheme://host[:port][/path]
 *   [downgrade]" lines (shared/src/host_map.c). A transaction whose scheme, host and port match one,
 *   and whose path starts with its prefix where a segment ends, goes to the line's scheme, host and
 *   port, its path with the line's in place of the prefix when it gives one (transaction.c's
 *   take_uri, so a redirect followed too). It's changed in place, as a host redirect's host is: the
 *   connection, the Host header, the cookies and the URI the game reads back all go by it. From
 *   http to https only once the game has set https up (cellHttpsInit) and while tls.off isn't
 *   there: the boot plugin loaded vitals' libssl. From https to http only with "downgrade".
 *
 * Both are read once per cellHttpInit, on first use, into the pool. A missing file changes nothing.
 * While /dev_hdd0/vitals/flags/redirects.off is there, the list isn't read: no host is redirected
 * and no URL rewritten */

#include "vh.h"

#include "vitals/redirect_rules.h"
#include "vitals/useragent_line.h"
#include "vitals_paths.h"

#include <string.h>

#define REDIRECTS_PATH VITALS_REDIRECTS
#define USER_AGENT_PATH VITALS_USER_AGENT
#define AGENT_PREFIX "PS3Application "
/* The build sets it (make http USER_AGENT=...); Sony's by default, and for the host run */
#ifndef VH_DEFAULT_SUFFIX
#define VH_DEFAULT_SUFFIX "libhttp/4.9.3-000 (CellOS)"
#endif
#define SUFFIX_MAX 128u

/* ---- the host redirect list ---- */

static VitalsRedirectRules g_rules;
static int g_loaded;

static int read_redirects(unsigned int offset, void *buffer, unsigned int size)
{
	return vh_platform_file_read(REDIRECTS_PATH, offset, buffer, size);
}

/* The list, read on first use with the lock held; a missing or unreadable one has no rules */
static void load(void)
{
	/* Before cellHttpInit there's no pool to read it into */
	if (g_loaded || !vh_initialized())
		return;
	g_loaded = 1;
	if (vh_platform_stat(VITALS_REDIRECTS_OFF) == 0) {
		VITALS_LOG("redirects.off is there: no host redirects or URL rewrites");
		return;
	}
	int result = vitals_redirect_rules_load(&g_rules, read_redirects, vh_alloc, vh_free);
	if (result != 0)
		VITALS_LOG("redirect list not read: 0x%08x",
		           (unsigned)(result == VITALS_REDIRECT_RULES_NO_MEMORY ? VH_ERROR_NO_MEMORY : result));
	else
		VITALS_LOG("redirects: %u, rewrites: %u", (unsigned)g_rules.hosts.count, (unsigned)g_rules.rewrites.count);
}

const char *vh_redirect_host(const char *host)
{
	if (host == NULL)
		return NULL;
	vh_lock();
	load();
	size_t length = 0;
	while (length <= VITALS_HOST_MAP_MAX_HOST && host[length] != '\0')
		++length;
	const VitalsHostRule *rule = vitals_host_map_find(&g_rules.hosts, host, length);
	vh_unlock();
	if (rule == NULL)
		return host;
	VITALS_LOG("redirect host %s -> %s", rule->from, rule->to);
	return rule->to;
}

/* A rewrite from http to https goes over TLS only when the game set https up (cellHttpsInit, which
 * needs its cellSslInit) and vitals' libssl is the one the boot plugin loaded: not while tls.off is
 * there, as Sony's TLS is too old for most servers it would go to */
const VitalsRewriteRule *vh_rewrite_find(int https, const char *host, unsigned port, const char *path)
{
	if (host == NULL)
		return NULL;
	vh_lock();
	load();
	size_t path_length = path != NULL ? strlen(path) : 0;
	const VitalsRewriteRule *rule = vitals_rewrite_find(&g_rules.rewrites, https, host, strlen(host), port, path, path_length);
	int ready = rule != NULL && (!rule->to_https || https || (vh_tls_initialized() && vh_platform_stat(VITALS_TLS_OFF) != 0));
	vh_unlock();
	/* The servers' names only, never the path, which can carry a session or a token */
	if (rule != NULL && !ready)
		VITALS_LOG("rewrite http://%s:%u not made: the game has no https set up, or tls.off is there", host, port);
	else if (ready)
		VITALS_LOG("rewrite %s://%s:%u -> %s://%s:%u", https ? "https" : "http", host, port,
		           rule->to_https ? "https" : "http", rule->to, rule->to_port);
	return ready ? rule : NULL;
}

size_t vh_rewrite_targets(int https, const char *host, unsigned port, const VitalsRewriteRule **found, size_t max)
{
	size_t count = 0;
	if (host == NULL)
		return 0;
	vh_lock();
	load();
	for (size_t i = 0; i < g_rules.rewrites.count && count < max; ++i) {
		const VitalsRewriteRule *rule = &g_rules.rewrites.rules[i];
		if ((rule->from_https != 0) == (https != 0) && rule->from_port == port && strlen(host) == rule->from_length &&
		    vh_equal_nocase(host, rule->from))
			found[count++] = rule;
	}
	vh_unlock();
	return count;
}

int vh_redirect_is_target(const char *host)
{
	vh_lock();
	load();
	int found = vitals_redirect_rules_is_target(&g_rules, host);
	vh_unlock();
	return found;
}

/* ---- the User-Agent ---- */

static char g_agent[sizeof(AGENT_PREFIX) + SUFFIX_MAX];
static int g_agent_loaded;

/* The file's line (../../shared/src/useragent_line.c), after the prefix in g_agent; 0 when there's
 * none */
static int pick_line(const char *text, size_t length)
{
	return vitals_useragent_line(text, length, g_agent + sizeof(AGENT_PREFIX) - 1, SUFFIX_MAX) >= 0;
}

const char *vh_default_user_agent(void)
{
	vh_lock();
	if (!g_agent_loaded) {
		char text[256];
		g_agent_loaded = 1;
		memcpy(g_agent, AGENT_PREFIX, sizeof(AGENT_PREFIX) - 1);
		int read = vh_platform_file_read(USER_AGENT_PATH, 0, text, sizeof(text));
		if (read > 0 && pick_line(text, (size_t)read))
			VITALS_VERBOSE("user agent from useragent.txt: %s", g_agent);
		else {
			if (read > 0)
				VITALS_LOG("useragent.txt ignored: no usable line");
			memcpy(g_agent + sizeof(AGENT_PREFIX) - 1, VH_DEFAULT_SUFFIX, sizeof(VH_DEFAULT_SUFFIX));
		}
	}
	vh_unlock();
	return g_agent;
}

/* At cellHttpEnd: both read again at the next cellHttpInit */
void vh_redirect_end(void)
{
	vitals_redirect_rules_clear(&g_rules, vh_free);
	g_loaded = 0;
	g_agent_loaded = 0;
}
