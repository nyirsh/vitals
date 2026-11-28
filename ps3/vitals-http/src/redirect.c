/* vitals' additions, as the Vita's vitals-http has them (its redirect.c and useragent.c):
 *
 * - The host redirect list, /dev_hdd0/vitals/redirects.txt: "old-host new-host" pairs, one a
 *   line, '#' comments, 32 at most (shared/src/host_map.c and redirect_list.c, the Vita's too).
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
 * - Upgrades to https, in the same list: "http://host[:port][/prefix] https://host[:port]" lines
 *   (shared/src/host_map.c). A transaction for an http URI whose host and port match one, and
 *   whose path starts with its prefix where a segment ends, goes over TLS to the line's server
 *   (transaction.c's take_uri, so a redirect followed too), while its scheme, host and port stay
 *   the game's view: the URI it reads back and the Host header. Only once the game has set https
 *   up (cellHttpsInit) and while tls.off isn't there: the boot plugin loaded vitals' libssl.
 *
 * Both are read once per cellHttpInit, on first use, into the pool. A missing file changes nothing.
 * While /dev_hdd0/vitals/flags/redirects.off is there, the list isn't read: no host is redirected
 * or upgraded */

#include "vh.h"

#include "vitals/host_map.h"
#include "vitals/redirect_list.h"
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

static VitalsHostMap g_map;
static char *g_names;
static VitalsUpgradeMap g_upgrades;
static char *g_upgrade_text;
static int g_loaded;

typedef struct ListReader {
	char *names;
	size_t used, capacity;
	size_t from[VITALS_HOST_MAP_MAX_RULES], to[VITALS_HOST_MAP_MAX_RULES];
	size_t from_length[VITALS_HOST_MAP_MAX_RULES], to_length[VITALS_HOST_MAP_MAX_RULES];
	size_t count;
	/* The upgrades to https: each one's three texts in upgrade_text, by offset until the reading ends */
	char *upgrade_text;
	size_t upgrade_used, upgrade_capacity;
	VitalsUpgradeRule upgrades[VITALS_UPGRADE_MAX_RULES];
	size_t upgrade_count;
	int failed;
} ListReader;

/* Appends length bytes and a NUL to text, grown as needed: their offset, or (size_t)-1 */
static size_t append(char **text, size_t *used, size_t *capacity, const char *data, size_t length)
{
	if (*used + length + 1u > *capacity) {
		size_t grown_capacity = (*used + length + 1u) * 2;
		char *grown = vh_alloc(grown_capacity);
		if (grown == NULL)
			return (size_t)-1;
		if (*text != NULL)
			memcpy(grown, *text, *used);
		vh_free(*text);
		*text = grown;
		*capacity = grown_capacity;
	}
	size_t at = *used;
	memcpy(*text + at, data, length);
	(*text)[at + length] = '\0';
	*used += length + 1u;
	return at;
}

/* Keeps one pair while there's room: 1 when memory ran out */
static int keep_rule(ListReader *reader, const VitalsHostRule *rule)
{
	if (reader->count == VITALS_HOST_MAP_MAX_RULES)
		return 0;
	size_t from = append(&reader->names, &reader->used, &reader->capacity, rule->from, rule->from_length);
	size_t to = from == (size_t)-1 ? from
	                               : append(&reader->names, &reader->used, &reader->capacity, rule->to, rule->to_length);
	if (to == (size_t)-1)
		return reader->failed = 1;
	reader->from[reader->count] = from;
	reader->from_length[reader->count] = rule->from_length;
	reader->to[reader->count] = to;
	reader->to_length[reader->count] = rule->to_length;
	++reader->count;
	return 0;
}

/* Keeps one upgrade while there's room, its texts as offsets for now: 1 when memory ran out */
static int keep_upgrade(ListReader *reader, const VitalsUpgradeRule *rule)
{
	if (reader->upgrade_count == VITALS_UPGRADE_MAX_RULES)
		return 0;
	size_t from = append(&reader->upgrade_text, &reader->upgrade_used, &reader->upgrade_capacity, rule->from,
	                     rule->from_length);
	size_t prefix = from == (size_t)-1 ? from
	                                   : append(&reader->upgrade_text, &reader->upgrade_used,
	                                            &reader->upgrade_capacity, rule->prefix, rule->prefix_length);
	size_t to = prefix == (size_t)-1 ? prefix
	                                 : append(&reader->upgrade_text, &reader->upgrade_used, &reader->upgrade_capacity,
	                                          rule->to, rule->to_length);
	if (to == (size_t)-1)
		return reader->failed = 1;
	VitalsUpgradeRule *kept = &reader->upgrades[reader->upgrade_count++];
	*kept = *rule;
	kept->from = (const char *)from;
	kept->prefix = (const char *)prefix;
	kept->to = (const char *)to;
	return 0;
}

/* One line of the list: a host pair, an upgrade, or neither */
static int keep_line(void *context, const char *line, size_t length)
{
	VitalsHostRule pair;
	VitalsUpgradeRule upgrade;
	if (vitals_host_map_parse_line(line, length, &pair))
		return keep_rule(context, &pair);
	if (vitals_upgrade_parse_line(line, length, &upgrade))
		return keep_upgrade(context, &upgrade);
	return 0;
}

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
		VITALS_LOG("redirects.off is there: no host redirects or upgrades");
		return;
	}
	ListReader *reader = vh_alloc(sizeof(*reader));
	char *work = vh_alloc(VITALS_REDIRECT_LIST_WORK_SIZE);
	if (reader == NULL || work == NULL) {
		vh_free(reader);
		vh_free(work);
		return;
	}
	memset(reader, 0, sizeof(*reader));
	int result = vitals_redirect_list_read_lines(read_redirects, work, keep_line, reader);
	vh_free(work);
	if (result < 0)
		VITALS_LOG("redirect list not read: 0x%08x", (unsigned)result);
	if (result < 0 || reader->failed) {
		vh_free(reader->names);
		vh_free(reader->upgrade_text);
		vh_free(reader);
		return;
	}
	if (reader->count > 0) {
		for (size_t i = 0; i < reader->count; ++i)
			g_map.rules[i] = (VitalsHostRule){reader->names + reader->from[i], reader->names + reader->to[i],
			                                  reader->from_length[i], reader->to_length[i]};
		g_map.count = reader->count;
		g_names = reader->names;
	} else
		vh_free(reader->names);
	if (reader->upgrade_count > 0) {
		for (size_t i = 0; i < reader->upgrade_count; ++i) {
			VitalsUpgradeRule *rule = &g_upgrades.rules[i];
			*rule = reader->upgrades[i];
			rule->from = reader->upgrade_text + (size_t)rule->from;
			rule->prefix = reader->upgrade_text + (size_t)rule->prefix;
			rule->to = reader->upgrade_text + (size_t)rule->to;
		}
		g_upgrades.count = reader->upgrade_count;
		g_upgrade_text = reader->upgrade_text;
	} else
		vh_free(reader->upgrade_text);
	VITALS_LOG("redirects: %u, upgrades: %u", (unsigned)g_map.count, (unsigned)g_upgrades.count);
	vh_free(reader);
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
	const VitalsHostRule *rule = vitals_host_map_find(&g_map, host, length);
	vh_unlock();
	if (rule == NULL)
		return host;
	VITALS_LOG("redirect host %s -> %s", rule->from, rule->to);
	return rule->to;
}

/* An upgrade goes over TLS only when the game set https up (cellHttpsInit, which needs its
 * cellSslInit) and vitals' libssl is the one the boot plugin loaded: not while tls.off is there,
 * as Sony's TLS is too old for most servers that would be upgraded to */
int vh_upgrade_find(const char *host, unsigned port, const char *path, const char **to, unsigned *to_port)
{
	if (host == NULL)
		return 0;
	vh_lock();
	load();
	size_t path_length = path != NULL ? strlen(path) : 0;
	const VitalsUpgradeRule *rule = vitals_upgrade_find(&g_upgrades, host, strlen(host), port, path, path_length);
	int ready = rule != NULL && vh_tls_initialized() && vh_platform_stat(VITALS_TLS_OFF) != 0;
	if (ready) {
		*to = rule->to;
		*to_port = rule->to_port;
	}
	vh_unlock();
	/* The server's name only, never the path, which can carry a session or a token */
	if (rule != NULL && !ready)
		VITALS_LOG("upgrade http://%s:%u not made: the game has no https set up, or tls.off is there", host, port);
	else if (ready)
		VITALS_LOG("upgrade http://%s:%u -> https://%s:%u", host, port, *to, *to_port);
	return ready;
}

size_t vh_upgrade_targets(const char *host, unsigned port, const char **to, unsigned *to_port, size_t max)
{
	size_t found = 0;
	if (host == NULL)
		return 0;
	vh_lock();
	load();
	for (size_t i = 0; i < g_upgrades.count && found < max; ++i) {
		const VitalsUpgradeRule *rule = &g_upgrades.rules[i];
		if (rule->from_port == port && strlen(host) == rule->from_length && vh_equal_nocase(host, rule->from)) {
			to[found] = rule->to;
			to_port[found++] = rule->to_port;
		}
	}
	vh_unlock();
	return found;
}

int vh_redirect_is_target(const char *host)
{
	int found = 0;
	vh_lock();
	load();
	for (size_t i = 0; i < g_map.count && !found; ++i)
		found = strlen(host) == g_map.rules[i].to_length && vh_equal_nocase(host, g_map.rules[i].to);
	vh_unlock();
	return found;
}

/* ---- the User-Agent ---- */

static char g_agent[sizeof(AGENT_PREFIX) + SUFFIX_MAX];
static int g_agent_loaded;

/* The first line that holds something, trimmed, after the prefix in g_agent; 0 when there's none */
static int pick_line(const char *text, size_t length)
{
	size_t prefix = sizeof(AGENT_PREFIX) - 1;
	for (size_t at = 0; at < length;) {
		size_t end = at;
		while (end < length && text[end] != '\n')
			++end;
		size_t start = at, stop = end;
		at = end + 1;
		while (start < stop && (text[start] == ' ' || text[start] == '\t'))
			++start;
		while (stop > start && (text[stop - 1] == ' ' || text[stop - 1] == '\t' || text[stop - 1] == '\r'))
			--stop;
		if (start == stop || text[start] == '#')
			continue;
		if (stop - start >= SUFFIX_MAX)
			return 0;
		for (size_t i = start; i < stop; ++i)
			if ((unsigned char)text[i] < 0x20 || (unsigned char)text[i] > 0x7e)
				return 0;
		memcpy(g_agent + prefix, text + start, stop - start);
		g_agent[prefix + stop - start] = '\0';
		return 1;
	}
	return 0;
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
	vh_free(g_names);
	g_names = NULL;
	memset(&g_map, 0, sizeof(g_map));
	vh_free(g_upgrade_text);
	g_upgrade_text = NULL;
	memset(&g_upgrades, 0, sizeof(g_upgrades));
	g_loaded = 0;
	g_agent_loaded = 0;
}
