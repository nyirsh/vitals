#include "vh.h"

#include "vitals/log.h"
#include "vitals/redirect_rules.h"

#include <string.h>

/* The host redirect list (ux0:data/vitals/redirects.txt), as the HTTP provider applied it: read
 * through the kernel plugin, since games can't open ux0:data, and applied to the host names
 * connections and URL requests are made with. Read once per sceHttpInit, into the pool's memory
 * but outside its accounting: apps wait for an empty pool, as Sony's is once all is deleted */

static VitalsRedirectRules g_rules;
static int g_loaded;

/* The list, read on first use, with the lock held; a missing or unreadable one has no rules */
static void load(void)
{
    /* Before sceHttpInit there is no pool to read it into */
    if (g_loaded || vh_initialized() != 0)
        return;
    g_loaded = 1;
    int result = vitals_redirect_rules_load(&g_rules, vh_platform_redirects_read, vh_platform_alloc, vh_platform_free);
    if (result != 0)
        VITALS_LOG("redirect list not read: rc=%08X",
                   (unsigned int)(result == VITALS_REDIRECT_RULES_NO_MEMORY ? (int)SCE_HTTP_ERROR_OUT_OF_MEMORY : result));
    else
        VITALS_LOG("redirects loaded=%u rewrites=%u", (unsigned int)g_rules.hosts.count,
                   (unsigned int)g_rules.rewrites.count);
}

void vh_redirect_clear(void)
{
    vitals_redirect_rules_clear(&g_rules, vh_platform_free);
    g_loaded = 0;
}

/* Whether host is one the list sends others to, with the lock held */
int vh_redirect_is_target(const char *host)
{
    load();
    return vitals_redirect_rules_is_target(&g_rules, host);
}

const char *vh_redirect_host(const char *host)
{
    if (host == NULL)
        return NULL;
    load();
    size_t length = 0;
    while (length <= VITALS_HOST_MAP_MAX_HOST && host[length] != '\0')
        ++length;
    const VitalsHostRule *rule = vitals_host_map_find(&g_rules.hosts, host, length);
    if (rule == NULL)
        return host;
    VITALS_LOG("redirect host %s -> %s", rule->from, rule->to);
    return rule->to;
}

char *vh_redirect_url(const char *url)
{
    size_t needed = 0;
    if (url == NULL)
        return NULL;
    load();
    if (vitals_host_map_rewrite_url(&g_rules.hosts, url, NULL, 0, &needed) != -1)
        return NULL;
    /* The caller's, freed with vh_free */
    char *copy = vh_alloc(needed);
    if (copy == NULL || vitals_host_map_rewrite_url(&g_rules.hosts, url, copy, needed, &needed) != 1) {
        vh_free(copy);
        return NULL;
    }
    VITALS_VERBOSE("redirect %s -> %s", url, copy);
    return copy;
}

const char *vh_redirect_from(const char *host, size_t length)
{
    if (host == NULL)
        return NULL;
    load();
    const VitalsHostRule *rule = vitals_host_map_find(&g_rules.hosts, host, length);
    return rule != NULL ? rule->from : NULL;
}

const VitalsRewriteRule *vh_rewrite_find(int https, const char *host, size_t host_length, unsigned short port,
                                         const char *path, size_t path_length)
{
    if (host == NULL)
        return NULL;
    load();
    const VitalsRewriteRule *rule = vitals_rewrite_find(&g_rules.rewrites, https, host, host_length, port, path, path_length);
    if (rule == NULL)
        return NULL;
    /* The servers' names only, never the path, which can carry a session or a token */
    if (rule->to_https && !https && !vh_tls_upgrade_ready()) {
        VITALS_LOG("rewrite http://%.*s:%u not made: the app has no TLS set up, or it isn't vitals'", (int)host_length,
                   host, (unsigned int)port);
        return NULL;
    }
    VITALS_LOG("rewrite %s://%.*s:%u -> %s://%s:%u", https ? "https" : "http", (int)host_length, host,
               (unsigned int)port, rule->to_https ? "https" : "http", rule->to, rule->to_port);
    return rule;
}
