#include "vitals/host_map.h"

#include <stdint.h>

/* URLs longer than this are left alone */
#define URL_LIMIT 8192u

static int is_space(char c) {
    return c == ' ' || c == '\t' || c == '\r';
}

static char lower(char c) {
    return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

static int valid_host(const char *host, size_t length) {
    size_t index;

    if (length == 0 || length > VITALS_HOST_MAP_MAX_HOST || host[0] == '.' || host[0] == '-') {
        return 0;
    }
    for (index = 0; index < length; ++index) {
        char c = lower(host[index]);
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-')) {
            return 0;
        }
    }
    return 1;
}

/* Splits one line into its whitespace-separated words; returns how many there are, at most
 * three (a third word makes the line invalid) */
static size_t split_words(const char *line, size_t length, const char *words[2], size_t lengths[2]) {
    size_t count = 0, index = 0;

    while (index < length) {
        while (index < length && is_space(line[index])) {
            ++index;
        }
        if (index == length) {
            break;
        }
        if (count == 2) {
            return 3;
        }
        words[count] = line + index;
        while (index < length && !is_space(line[index])) {
            ++index;
        }
        lengths[count] = (size_t)(line + index - words[count]);
        ++count;
    }
    return count;
}

int vitals_host_map_parse_line(const char *line, size_t length, VitalsHostRule *rule) {
    const char *words[2];
    size_t lengths[2];

    if (line == NULL || rule == NULL) {
        return 0;
    }
    for (size_t index = 0; index < length; ++index) {
        if (line[index] == '#') {
            length = index;
            break;
        }
    }
    if (split_words(line, length, words, lengths) != 2 || !valid_host(words[0], lengths[0]) ||
        !valid_host(words[1], lengths[1])) {
        return 0;
    }
    rule->from = words[0];
    rule->to = words[1];
    rule->from_length = lengths[0];
    rule->to_length = lengths[1];
    return 1;
}

size_t vitals_host_map_parse(VitalsHostMap *map, char *text, size_t length) {
    size_t start = 0;

    if (map == NULL) {
        return 0;
    }
    map->count = 0;
    if (text == NULL) {
        return 0;
    }
    while (start < length && map->count < VITALS_HOST_MAP_MAX_RULES) {
        size_t end = start;

        while (end < length && text[end] != '\n' && text[end] != '\0') {
            ++end;
        }
        const int last = end == length || text[end] == '\0';
        VitalsHostRule *rule = &map->rules[map->count];
        if (vitals_host_map_parse_line(text + start, end - start, rule)) {
            /* Each name is followed by a separator or the line end, which becomes its NUL */
            text[rule->from + rule->from_length - text] = '\0';
            text[rule->to + rule->to_length - text] = '\0';
            ++map->count;
        }
        if (last) {
            break;
        }
        start = end + 1;
    }
    return map->count;
}

const VitalsHostRule *vitals_host_map_find(const VitalsHostMap *map, const char *host, size_t length) {
    size_t rule_index, index;

    if (map == NULL || host == NULL) {
        return NULL;
    }
    for (rule_index = 0; rule_index < map->count; ++rule_index) {
        const VitalsHostRule *rule = &map->rules[rule_index];
        if (rule->from_length != length) {
            continue;
        }
        for (index = 0; index < length && lower(host[index]) == lower(rule->from[index]); ++index) {
        }
        if (index == length) {
            return rule;
        }
    }
    return NULL;
}

int vitals_host_map_rewrite_url(const VitalsHostMap *map, const char *url, char *output, size_t capacity,
    size_t *needed) {
    size_t scheme_end = 0, host_start, host_end, url_length = 0, index;
    const VitalsHostRule *rule;

    if (needed != NULL) {
        *needed = 0;
    }
    if (map == NULL || url == NULL || map->count == 0) {
        return 0;
    }
    while (url_length < URL_LIMIT && url[url_length] != '\0') {
        ++url_length;
    }
    if (url_length == URL_LIMIT) {
        return 0;
    }
    /* scheme: letters, digits, '+', '-' and '.', followed by "://" */
    while (scheme_end < url_length) {
        char c = lower(url[scheme_end]);
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.')) {
            break;
        }
        ++scheme_end;
    }
    if (scheme_end == 0 || url_length - scheme_end < 3 || url[scheme_end] != ':' ||
        url[scheme_end + 1] != '/' || url[scheme_end + 2] != '/') {
        return 0;
    }
    host_start = scheme_end + 3;
    host_end = host_start;
    while (host_end < url_length && url[host_end] != ':' && url[host_end] != '/' &&
           url[host_end] != '?' && url[host_end] != '#') {
        /* URLs carrying credentials are left alone */
        if (url[host_end] == '@') {
            return 0;
        }
        ++host_end;
    }
    rule = vitals_host_map_find(map, url + host_start, host_end - host_start);
    if (rule == NULL) {
        return 0;
    }
    size_t total = url_length - rule->from_length + rule->to_length + 1;
    if (needed != NULL) {
        *needed = total;
    }
    if (output == NULL || capacity < total) {
        return -1;
    }
    for (index = 0; index < host_start; ++index) {
        output[index] = url[index];
    }
    for (index = 0; index < rule->to_length; ++index) {
        output[host_start + index] = rule->to[index];
    }
    for (index = host_end; index <= url_length; ++index) {
        output[host_start + rule->to_length + index - host_end] = url[index];
    }
    return 1;
}

/* ---- URL rewrites ---- */

/* "http://" or "https://" at the start of word, compared without case: what follows it, or NULL,
 * with *https. No table of names: the PS3's DNS kernel plugin links this file, and its image must
 * need no relocating wherever it's loaded */
static const char *after_scheme(const char *word, size_t length, int *https) {
    size_t index = 4;

    if (length < 7 || lower(word[0]) != 'h' || lower(word[1]) != 't' || lower(word[2]) != 't' ||
        lower(word[3]) != 'p') {
        return NULL;
    }
    *https = lower(word[4]) == 's';
    if (*https) {
        ++index;
    }
    if (length - index < 3 || word[index] != ':' || word[index + 1] != '/' || word[index + 2] != '/') {
        return NULL;
    }
    return word + index + 3;
}

/* host[:port] from at up to end or the first '/': 1 with the parts, 0 when invalid */
static int host_port(const char *at, const char *end, const char **host, size_t *host_length, unsigned int *port,
    unsigned int default_port, const char **rest) {
    const char *cursor = at;

    while (cursor < end && *cursor != ':' && *cursor != '/') {
        ++cursor;
    }
    if (!valid_host(at, (size_t)(cursor - at))) {
        return 0;
    }
    *host = at;
    *host_length = (size_t)(cursor - at);
    *port = default_port;
    if (cursor < end && *cursor == ':') {
        unsigned int value = 0;
        const char *digits = ++cursor;
        while (cursor < end && *cursor >= '0' && *cursor <= '9' && cursor - digits < 5) {
            value = value * 10u + (unsigned int)(*cursor - '0');
            ++cursor;
        }
        if (cursor == digits || value == 0 || value > 65535u || (cursor < end && *cursor != '/')) {
            return 0;
        }
        *port = value;
    }
    *rest = cursor;
    return 1;
}

/* A path from rest to end: printable, not too long */
static int valid_path(const char *rest, const char *end) {
    if ((size_t)(end - rest) > VITALS_REWRITE_MAX_PATH) {
        return 0;
    }
    for (const char *c = rest; c < end; ++c) {
        if ((unsigned char)*c <= 0x20 || (unsigned char)*c >= 0x7f) {
            return 0;
        }
    }
    return 1;
}

/* Splits one line into up to three whitespace-separated words: how many (4 for more) */
static size_t split_three(const char *line, size_t length, const char *words[3], size_t lengths[3]) {
    size_t count = 0, index = 0;

    while (index < length) {
        while (index < length && is_space(line[index])) {
            ++index;
        }
        if (index == length) {
            break;
        }
        if (count == 3) {
            return 4;
        }
        words[count] = line + index;
        while (index < length && !is_space(line[index])) {
            ++index;
        }
        lengths[count] = (size_t)(line + index - words[count]);
        ++count;
    }
    return count;
}

int vitals_rewrite_parse_line(const char *line, size_t length, VitalsRewriteRule *rule) {
    const char *words[3], *rest, *from_end, *to_end, *start;
    size_t lengths[3], count;

    if (line == NULL || rule == NULL) {
        return 0;
    }
    for (size_t index = 0; index < length; ++index) {
        if (line[index] == '#') {
            length = index;
            break;
        }
    }
    count = split_three(line, length, words, lengths);
    if (count != 2 && count != 3) {
        return 0;
    }
    if (count == 3) {
        static const char downgrade[] = "downgrade";
        size_t index = 0;
        if (lengths[2] != sizeof(downgrade) - 1) {
            return 0;
        }
        while (index < lengths[2] && lower(words[2][index]) == downgrade[index]) {
            ++index;
        }
        if (index != lengths[2]) {
            return 0;
        }
    }
    from_end = words[0] + lengths[0];
    to_end = words[1] + lengths[1];
    start = after_scheme(words[0], lengths[0], &rule->from_https);
    if (start == NULL || !host_port(start, from_end, &rule->from, &rule->from_length, &rule->from_port,
                                    rule->from_https ? 443u : 80u, &rest) ||
        !valid_path(rest, from_end)) {
        return 0;
    }
    /* "/" alone is every path */
    rule->prefix = rest;
    rule->prefix_length = (size_t)(from_end - rest) == 1 ? 0 : (size_t)(from_end - rest);
    start = after_scheme(words[1], lengths[1], &rule->to_https);
    if (start == NULL || !host_port(start, to_end, &rule->to, &rule->to_length, &rule->to_port,
                                    rule->to_https ? 443u : 80u, &rest) ||
        !valid_path(rest, to_end)) {
        return 0;
    }
    rule->to_path = rest;
    rule->to_path_length = (size_t)(to_end - rest);
    rule->to_has_path = rule->to_path_length != 0;
    /* Leaving TLS behind is for the user to ask for, and only that is */
    return (rule->from_https && !rule->to_https) == (count == 3);
}

const VitalsRewriteRule *vitals_rewrite_find(const VitalsRewriteMap *map, int https, const char *host,
    size_t host_length, unsigned int port, const char *path, size_t path_length) {
    const VitalsRewriteRule *best = NULL;

    if (map == NULL || host == NULL || (path == NULL && path_length != 0)) {
        return NULL;
    }
    for (size_t rule_index = 0; rule_index < map->count; ++rule_index) {
        const VitalsRewriteRule *rule = &map->rules[rule_index];
        size_t index;

        if ((rule->from_https != 0) != (https != 0) || rule->from_port != port || rule->from_length != host_length) {
            continue;
        }
        for (index = 0; index < host_length && lower(host[index]) == lower(rule->from[index]); ++index) {
        }
        if (index != host_length) {
            continue;
        }
        if (rule->prefix_length != 0) {
            /* The path starts with it, case and all, and a segment ends where it does */
            if (path_length < rule->prefix_length) {
                continue;
            }
            for (index = 0; index < rule->prefix_length && path[index] == rule->prefix[index]; ++index) {
            }
            if (index != rule->prefix_length) {
                continue;
            }
            if (rule->prefix[rule->prefix_length - 1] != '/' && path_length > rule->prefix_length) {
                char next = path[rule->prefix_length];
                if (next != '/' && next != '?' && next != '#') {
                    continue;
                }
            }
        }
        if (best == NULL || rule->prefix_length > best->prefix_length) {
            best = rule;
        }
    }
    return best;
}

long vitals_rewrite_path(const VitalsRewriteRule *rule, const char *path, size_t path_length, char *out,
    size_t capacity) {
    const char *head = path, *tail = "";
    size_t head_length = path_length, tail_length = 0, length;
    int slash = 0;

    if (rule == NULL || out == NULL || (path == NULL && path_length != 0)) {
        return -1;
    }
    if (rule->to_has_path) {
        /* The target's path, then what followed the prefix, one '/' between them */
        size_t skip = rule->prefix_length <= path_length ? rule->prefix_length : path_length;
        head = rule->to_path;
        head_length = rule->to_path_length;
        tail = path + skip;
        tail_length = path_length - skip;
        if (head_length > 0 && head[head_length - 1] == '/' && tail_length > 0 && tail[0] == '/') {
            ++tail;
            --tail_length;
        } else if (head_length > 0 && head[head_length - 1] != '/' && tail_length > 0 && tail[0] != '/' &&
                   tail[0] != '?' && tail[0] != '#') {
            slash = 1;
        }
    }
    length = head_length + (size_t)slash + tail_length;
    /* An empty path is "/" */
    if (length == 0) {
        head = "/";
        head_length = length = 1;
    }
    if (length + 1 > capacity) {
        return -1;
    }
    for (size_t index = 0; index < head_length; ++index) {
        out[index] = head[index];
    }
    if (slash) {
        out[head_length] = '/';
    }
    for (size_t index = 0; index < tail_length; ++index) {
        out[head_length + (size_t)slash + index] = tail[index];
    }
    out[length] = '\0';
    return (long)length;
}
