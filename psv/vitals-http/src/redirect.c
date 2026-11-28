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
static VitalsUpgradeMap g_upgrades;
static char *g_upgrade_text;
static int g_loaded;

typedef struct ListReader
{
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
                                     : append(&reader->upgrade_text, &reader->upgrade_used,
                                              &reader->upgrade_capacity, rule->to, rule->to_length);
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
        vh_platform_free(reader->upgrade_text);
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
        vh_platform_free(reader->upgrade_text);
    VITALS_LOG("redirects loaded=%u upgrades=%u", (unsigned int)g_map.count, (unsigned int)g_upgrades.count);
    vh_platform_free(reader);
}

void vh_redirect_clear(void)
{
    vh_platform_free(g_names);
    g_names = NULL;
    memset(&g_map, 0, sizeof(g_map));
    vh_platform_free(g_upgrade_text);
    g_upgrade_text = NULL;
    memset(&g_upgrades, 0, sizeof(g_upgrades));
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

int vh_upgrade_find(const char *host, size_t host_length, unsigned short port, const char *path,
                    size_t path_length, const char **to, unsigned short *to_port, const char **from)
{
    if (host == NULL)
        return 0;
    load();
    const VitalsUpgradeRule *rule = vitals_upgrade_find(&g_upgrades, host, host_length, port, path, path_length);
    if (rule == NULL)
        return 0;
    /* The server's name only, never the path, which can carry a session or a token */
    if (!vh_tls_upgrade_ready()) {
        VITALS_LOG("upgrade http://%.*s:%u not made: the app has no TLS set up, or it isn't vitals'", (int)host_length,
                   host, (unsigned int)port);
        return 0;
    }
    VITALS_LOG("upgrade http://%.*s:%u -> https://%s:%u", (int)host_length, host, (unsigned int)port, rule->to,
               rule->to_port);
    *to = rule->to;
    *to_port = (unsigned short)rule->to_port;
    *from = rule->from;
    return 1;
}
