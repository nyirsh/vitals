/* The host redirect list (ms0:/vitals/redirects.txt), as the Vita's vitals-http applies it, through
 * the same shared code (host_map.c, redirect_list.c): "from-host to-host" pairs, and
 * "scheme://host[:port][/prefix] scheme://host[:port][/path] [downgrade]" URL rewrites. A request's
 * URL goes through it before each exchange, a redirect's Location too: a rewrite first, else a host
 * pair. Games can open the memory card, so libhttp reads the file itself. Read once per sceHttpInit,
 * on the first request, into the pool until sceHttpEnd; not read while flags/redirects.off is there */

#include "vh.h"

#include "vitals/host_map.h"
#include "vitals/path.h"
#include "vitals/redirect_list.h"
#include "vitals/storage.h"
#include "vitals_psp.h"

#include <pspiofilemgr.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define REDIRECTS_PATH VITALS_DIRECTORY "/redirects.txt"
#define REDIRECTS_OFF VITALS_DIRECTORY "/flags/redirects.off"

static VitalsHostMap g_map;
static char *g_names;
static VitalsRewriteMap g_rewrites;
static char *g_rewrite_text;
static int g_loaded;
/* The list's file while it's read */
static SceUID g_list = -1;

typedef struct {
	char *names;
	size_t used, capacity;
	size_t from[VITALS_HOST_MAP_MAX_RULES], to[VITALS_HOST_MAP_MAX_RULES];
	size_t from_length[VITALS_HOST_MAP_MAX_RULES], to_length[VITALS_HOST_MAP_MAX_RULES];
	size_t count;
	/* The URL rewrites: each one's four texts in rewrite_text, by offset until the reading ends */
	char *rewrite_text;
	size_t rewrite_used, rewrite_capacity;
	VitalsRewriteRule rewrites[VITALS_REWRITE_MAX_RULES];
	size_t rewrite_count;
	int failed;
} ListReader;

static int read_list(unsigned int offset, void *buffer, unsigned int size)
{
	if (sceIoLseek32(g_list, (int)offset, PSP_SEEK_SET) < 0)
		return -1;
	return sceIoRead(g_list, buffer, size);
}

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

/* Keeps one rewrite while there's room, its texts as offsets for now: 1 when memory ran out */
static int keep_rewrite(ListReader *reader, const VitalsRewriteRule *rule)
{
	if (reader->rewrite_count == VITALS_REWRITE_MAX_RULES)
		return 0;
	const char *texts[4] = {rule->from, rule->prefix, rule->to, rule->to_path};
	size_t lengths[4] = {rule->from_length, rule->prefix_length, rule->to_length, rule->to_path_length};
	size_t at[4];
	for (int i = 0; i < 4; ++i) {
		at[i] = append(&reader->rewrite_text, &reader->rewrite_used, &reader->rewrite_capacity, texts[i], lengths[i]);
		if (at[i] == (size_t)-1)
			return reader->failed = 1;
	}
	VitalsRewriteRule *kept = &reader->rewrites[reader->rewrite_count++];
	*kept = *rule;
	kept->from = (const char *)at[0];
	kept->prefix = (const char *)at[1];
	kept->to = (const char *)at[2];
	kept->to_path = (const char *)at[3];
	return 0;
}

/* One line of the list: a host pair, a URL rewrite, or neither */
static int keep_line(void *context, const char *line, size_t length)
{
	VitalsHostRule pair;
	VitalsRewriteRule rewrite;
	if (vitals_host_map_parse_line(line, length, &pair))
		return keep_rule(context, &pair);
	if (vitals_rewrite_parse_line(line, length, &rewrite))
		return keep_rewrite(context, &rewrite);
	return 0;
}

/* The list, read on first use, with the lock held; a missing or unreadable one has no rules */
static void load(void)
{
	if (g_loaded)
		return;
	g_loaded = 1;
	SceIoStat status;
	char path[VITALS_STORAGE_PATH_MAX];
	if (sceIoGetstat(vitals_psp_path(REDIRECTS_OFF, path, sizeof(path)), &status) >= 0) {
		VH_LOG("redirects off (flags/redirects.off)");
		return;
	}
	if ((g_list = sceIoOpen(vitals_psp_path(REDIRECTS_PATH, path, sizeof(path)), PSP_O_RDONLY, 0)) < 0) {
		VH_VERBOSE("no redirect list (%08X)", (unsigned)g_list);
		g_list = -1;
		return;
	}
	ListReader *reader = vh_calloc(1, sizeof(*reader));
	char *work = vh_alloc(VITALS_REDIRECT_LIST_WORK_SIZE);
	int result = reader != NULL && work != NULL
	                 ? vitals_redirect_list_read_lines(read_list, work, keep_line, reader)
	                 : VH_ERROR_OUT_OF_MEMORY;
	sceIoClose(g_list);
	g_list = -1;
	vh_free(work);
	if (result < 0)
		VH_LOG("redirect list not read: rc=%08X", (unsigned)result);
	if (reader == NULL)
		return;
	if (result < 0 || reader->failed) {
		vh_free(reader->names);
		vh_free(reader->rewrite_text);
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
	if (reader->rewrite_count > 0) {
		for (size_t i = 0; i < reader->rewrite_count; ++i) {
			VitalsRewriteRule *rule = &g_rewrites.rules[i];
			*rule = reader->rewrites[i];
			rule->from = reader->rewrite_text + (size_t)rule->from;
			rule->prefix = reader->rewrite_text + (size_t)rule->prefix;
			rule->to = reader->rewrite_text + (size_t)rule->to;
			rule->to_path = reader->rewrite_text + (size_t)rule->to_path;
		}
		g_rewrites.count = reader->rewrite_count;
		g_rewrite_text = reader->rewrite_text;
	} else
		vh_free(reader->rewrite_text);
	VH_LOG("redirects loaded=%u rewrites=%u", (unsigned)g_map.count, (unsigned)g_rewrites.count);
	vh_free(reader);
}

void vh_redirect_clear(void)
{
	vh_lock();
	vh_free(g_names);
	g_names = NULL;
	memset(&g_map, 0, sizeof(g_map));
	vh_free(g_rewrite_text);
	g_rewrite_text = NULL;
	memset(&g_rewrites, 0, sizeof(g_rewrites));
	g_loaded = 0;
	vh_unlock();
}

int vh_redirect_is_target(const char *host)
{
	vh_lock();
	load();
	int found = 0;
	size_t length = strlen(host);
	for (size_t i = 0; i < g_map.count && !found; ++i)
		found = length == g_map.rules[i].to_length && strncasecmp(host, g_map.rules[i].to, length) == 0;
	for (size_t i = 0; i < g_rewrites.count && !found; ++i)
		found = length == g_rewrites.rules[i].to_length && strncasecmp(host, g_rewrites.rules[i].to, length) == 0;
	vh_unlock();
	return found;
}

/* The URL rule sends a request for path to: a new one, or NULL */
static char *rewrite(const VitalsRewriteRule *rule, const char *path, size_t path_length)
{
	char rewritten[VITALS_REWRITE_MAX_PATH + 512];
	long length = vitals_rewrite_path(rule, path, path_length, rewritten, sizeof(rewritten));
	if (length < 0)
		return NULL;
	size_t size = rule->to_length + (size_t)length + 32;
	char *out = vh_alloc(size);
	if (out == NULL)
		return NULL;
	int used = snprintf(out, size, "%s://%.*s", rule->to_https ? "https" : "http", (int)rule->to_length, rule->to);
	if (rule->to_port != (rule->to_https ? 443u : 80u))
		used += snprintf(out + used, size - (size_t)used, ":%u", rule->to_port);
	snprintf(out + used, size - (size_t)used, "%s", rewritten);
	return out;
}

char *vh_redirect_url(const char *url)
{
	if (url == NULL)
		return NULL;
	/* scheme://host[:port], then the path with its query, "" for none */
	int https = strncasecmp(url, "https://", 8) == 0;
	if (!https && strncasecmp(url, "http://", 7) != 0)
		return NULL;
	const char *host = url + (https ? 8 : 7);
	size_t authority = strcspn(host, "/?#");
	const char *colon = memchr(host, ':', authority);
	size_t host_length = colon != NULL ? (size_t)(colon - host) : authority;
	unsigned port = colon != NULL ? (unsigned)strtoul(colon + 1, NULL, 10) : https ? 443u : 80u;
	const char *path = host + authority;
	size_t path_length = strcspn(path, "#");
	vh_lock();
	load();
	char *out = NULL;
	const VitalsRewriteRule *rule = vitals_rewrite_find(&g_rewrites, https, host, host_length, port, path, path_length);
	/* The servers' names only, never the path, which can carry a session or a token */
	if (rule != NULL && rule->to_https && !https && !vh_tls_upgrade_ready())
		VH_LOG("rewrite http://%.*s:%u not made: the app hasn't set libssl up (sceSslInit)", (int)host_length, host,
		       port);
	else if (rule != NULL) {
		out = rewrite(rule, path, path_length);
		VH_LOG("rewrite %s://%.*s:%u -> %s://%.*s:%u%s", https ? "https" : "http", (int)host_length, host, port,
		       rule->to_https ? "https" : "http", (int)rule->to_length, rule->to, rule->to_port,
		       out != NULL ? "" : " (out of memory)");
	} else {
		size_t needed = 0;
		if (vitals_host_map_rewrite_url(&g_map, url, NULL, 0, &needed) == -1 && (out = vh_alloc(needed)) != NULL &&
		    vitals_host_map_rewrite_url(&g_map, url, out, needed, &needed) != 1) {
			vh_free(out);
			out = NULL;
		}
		const VitalsHostRule *pair = out != NULL ? vitals_host_map_find(&g_map, host, host_length) : NULL;
		if (pair != NULL)
			VH_LOG("redirect host %.*s -> %.*s", (int)host_length, host, (int)pair->to_length, pair->to);
	}
	vh_unlock();
	return out;
}
