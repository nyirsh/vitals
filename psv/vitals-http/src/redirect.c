#include "vh.h"

#include "vitals/log.h"
#include "vitals/host_map.h"
#include "vitals/redirect_list.h"

#include <string.h>

/* The host redirect list (ux0:data/vitals/redirects.txt), as the HTTP provider applied it: read
 * through the kernel plugin, since games can't open ux0:data, and applied to the host names
 * connections and URL requests are made with. Read once per sceHttpInit, into the pool's memory
 * but outside its accounting: apps wait for an empty pool, as Sony's is once all is deleted */

static VitalsHostMap g_map;
static char *g_names;
static VitalsRewriteMap g_rewrites;
static char *g_rewrite_text;
static int g_loaded;

typedef struct ListReader
{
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

/* Appends length bytes and a NUL to text, grown as needed: their offset, or (size_t)-1 */
static size_t append(char **text, size_t *used, size_t *capacity, const char *data, size_t length)
{
    if (*used + length + 1u > *capacity) {
        size_t grown_capacity = (*used + length + 1u) * 2;
        char *grown = vh_platform_alloc(grown_capacity);
        if (grown == NULL)
            return (size_t)-1;
        if (*text != NULL)
            memcpy(grown, *text, *used);
        vh_platform_free(*text);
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
    size_t to = from == (size_t)-1 ? from : append(&reader->names, &reader->used, &reader->capacity, rule->to,
                                                   rule->to_length);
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
    /* Before sceHttpInit there is no pool to read it into */
    if (g_loaded || vh_initialized() != 0)
        return;
    g_loaded = 1;
    ListReader *reader = vh_platform_alloc(sizeof(*reader));
    char *work = vh_platform_alloc(VITALS_REDIRECT_LIST_WORK_SIZE);
    if (reader == NULL || work == NULL) {
        vh_platform_free(reader);
        vh_platform_free(work);
        return;
    }
    memset(reader, 0, sizeof(*reader));
    int result = vitals_redirect_list_read_lines(vh_platform_redirects_read, work, keep_line, reader);
    vh_platform_free(work);
    if (result < 0)
        VITALS_LOG("redirect list not read: rc=%08X", (unsigned int)result);
    if (result < 0 || reader->failed) {
        vh_platform_free(reader->names);
        vh_platform_free(reader->rewrite_text);
        vh_platform_free(reader);
        return;
    }
    if (reader->count > 0) {
        for (size_t i = 0; i < reader->count; ++i)
            g_map.rules[i] = (VitalsHostRule){reader->names + reader->from[i], reader->names + reader->to[i],
                                              reader->from_length[i], reader->to_length[i]};
        g_map.count = reader->count;
        g_names = reader->names;
    } else
        vh_platform_free(reader->names);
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
        vh_platform_free(reader->rewrite_text);
    VITALS_LOG("redirects loaded=%u rewrites=%u", (unsigned int)g_map.count, (unsigned int)g_rewrites.count);
    vh_platform_free(reader);
}

void vh_redirect_clear(void)
{
    vh_platform_free(g_names);
    g_names = NULL;
    memset(&g_map, 0, sizeof(g_map));
    vh_platform_free(g_rewrite_text);
    g_rewrite_text = NULL;
    memset(&g_rewrites, 0, sizeof(g_rewrites));
    g_loaded = 0;
}

/* Whether host is one the list sends others to, with the lock held */
int vh_redirect_is_target(const char *host)
{
    load();
    for (size_t i = 0; i < g_map.count; ++i)
        if (strlen(host) == g_map.rules[i].to_length && vh_equal_nocase(host, g_map.rules[i].to, g_map.rules[i].to_length))
            return 1;
    return 0;
}

const char *vh_redirect_host(const char *host)
{
    if (host == NULL)
        return NULL;
    load();
    size_t length = 0;
    while (length <= VITALS_HOST_MAP_MAX_HOST && host[length] != '\0')
        ++length;
    const VitalsHostRule *rule = vitals_host_map_find(&g_map, host, length);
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
    if (vitals_host_map_rewrite_url(&g_map, url, NULL, 0, &needed) != -1)
        return NULL;
    /* The caller's, freed with vh_free */
    char *copy = vh_alloc(needed);
    if (copy == NULL || vitals_host_map_rewrite_url(&g_map, url, copy, needed, &needed) != 1) {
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
    const VitalsHostRule *rule = vitals_host_map_find(&g_map, host, length);
    return rule != NULL ? rule->from : NULL;
}

const VitalsRewriteRule *vh_rewrite_find(int https, const char *host, size_t host_length, unsigned short port,
                                         const char *path, size_t path_length)
{
    if (host == NULL)
        return NULL;
    load();
    const VitalsRewriteRule *rule = vitals_rewrite_find(&g_rewrites, https, host, host_length, port, path, path_length);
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
