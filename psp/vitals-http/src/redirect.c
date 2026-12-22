/* The host redirect list (ms0:/vitals/redirects.txt), as the Vita's vitals-http applies it, through
 * the same shared code (redirect_rules.c): "from-host to-host" pairs, and
 * "scheme://host[:port][/prefix] scheme://host[:port][/path] [downgrade]" URL rewrites. A request's
 * URL goes through it before each exchange, a redirect's Location too: a rewrite first, else a host
 * pair. Games can open the memory card, so libhttp reads the file itself. Read once per sceHttpInit,
 * on the first request, into the pool until sceHttpEnd; not read while flags/redirects.off is there */

#include "vh.h"

#include "vitals/path.h"
#include "vitals/redirect_rules.h"
#include "vitals/storage.h"
#include "vitals_psp.h"

#include <pspiofilemgr.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define REDIRECTS_PATH VITALS_DIRECTORY "/redirects.txt"
#define REDIRECTS_OFF VITALS_DIRECTORY "/flags/redirects.off"

static VitalsRedirectRules g_rules;
static int g_loaded;
/* The list's file while it's read */
static SceUID g_list = -1;

static int read_list(unsigned int offset, void *buffer, unsigned int size)
{
	if (sceIoLseek32(g_list, (int)offset, PSP_SEEK_SET) < 0)
		return -1;
	return sceIoRead(g_list, buffer, size);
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
	int result = vitals_redirect_rules_load(&g_rules, read_list, vh_alloc, vh_free);
	sceIoClose(g_list);
	g_list = -1;
	if (result != 0)
		VH_LOG("redirect list not read: rc=%08X",
		       (unsigned)(result == VITALS_REDIRECT_RULES_NO_MEMORY ? VH_ERROR_OUT_OF_MEMORY : result));
	else
		VH_LOG("redirects loaded=%u rewrites=%u", (unsigned)g_rules.hosts.count, (unsigned)g_rules.rewrites.count);
}

void vh_redirect_clear(void)
{
	vh_lock();
	vitals_redirect_rules_clear(&g_rules, vh_free);
	g_loaded = 0;
	vh_unlock();
}

int vh_redirect_is_target(const char *host)
{
	vh_lock();
	load();
	int found = vitals_redirect_rules_is_target(&g_rules, host);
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
	const VitalsRewriteRule *rule = vitals_rewrite_find(&g_rules.rewrites, https, host, host_length, port, path, path_length);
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
		if (vitals_host_map_rewrite_url(&g_rules.hosts, url, NULL, 0, &needed) == -1 && (out = vh_alloc(needed)) != NULL &&
		    vitals_host_map_rewrite_url(&g_rules.hosts, url, out, needed, &needed) != 1) {
			vh_free(out);
			out = NULL;
		}
		const VitalsHostRule *pair = out != NULL ? vitals_host_map_find(&g_rules.hosts, host, host_length) : NULL;
		if (pair != NULL)
			VH_LOG("redirect host %.*s -> %.*s", (int)host_length, host, (int)pair->to_length, pair->to);
	}
	vh_unlock();
	return out;
}
