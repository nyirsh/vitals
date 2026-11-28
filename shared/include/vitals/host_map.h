#ifndef VITALS_HOST_MAP_H
#define VITALS_HOST_MAP_H

#include <stddef.h>

/* Host redirects read from a text file: one "old-host new-host" pair per line, and '#' starts
 * a comment
 * Lines that are not exactly two valid host names are skipped */
#define VITALS_HOST_MAP_MAX_RULES 32u
#define VITALS_HOST_MAP_MAX_HOST 253u

typedef struct VitalsHostRule {
    const char *from;
    const char *to;
    size_t from_length;
    size_t to_length;
} VitalsHostRule;

typedef struct VitalsHostMap {
    VitalsHostRule rules[VITALS_HOST_MAP_MAX_RULES];
    size_t count;
} VitalsHostMap;

#ifdef __cplusplus
extern "C" {
#endif

/* Finds the pair on one line (without its newline): returns 1 when the line holds exactly two
 * valid host names before any '#', with rule pointing at them inside line (not NUL-terminated),
 * and 0 otherwise */
int vitals_host_map_parse_line(const char *line, size_t length, VitalsHostRule *rule);
/* Parses text in place: host names are NUL-terminated inside text, which must outlive map
 * text[length] must be writable (the caller allocates length + 1 bytes)
 * Returns the number of rules */
size_t vitals_host_map_parse(VitalsHostMap *map, char *text, size_t length);
/* The rule for host (compared without case), or NULL */
const VitalsHostRule *vitals_host_map_find(const VitalsHostMap *map, const char *host, size_t length);
/* Rewrites the host of url ("scheme://host[:port][/...]") into output
 * Returns 1 when rewritten, 0 when no rule applies (output untouched), -1 when output is too
 * small; *needed receives the size the rewritten URL needs, including its NUL */
int vitals_host_map_rewrite_url(const VitalsHostMap *map, const char *url, char *output, size_t capacity,
    size_t *needed);

/* Upgrades to https, in the same list: "http://host[:port][/prefix] https://host[:port]" sends the
 * http requests for that host and port (80 unless given) whose path starts with the prefix, where a
 * path segment ends, over TLS to the second host and port (443 unless given), the path and query
 * kept. A prefix of "/", or none, takes every path. Lines that aren't exactly that are skipped by
 * these, as the host pairs above skip these lines */
#define VITALS_UPGRADE_MAX_RULES 32u
#define VITALS_UPGRADE_MAX_PREFIX 255u

typedef struct VitalsUpgradeRule {
    const char *from;
    size_t from_length;
    unsigned int from_port;
    /* Without its leading part up to the host: "/v1", or empty for every path */
    const char *prefix;
    size_t prefix_length;
    const char *to;
    size_t to_length;
    unsigned int to_port;
} VitalsUpgradeRule;

typedef struct VitalsUpgradeMap {
    VitalsUpgradeRule rules[VITALS_UPGRADE_MAX_RULES];
    size_t count;
} VitalsUpgradeMap;

/* Finds the rule on one line (without its newline): 1 with rule pointing inside line (nothing
 * NUL-terminated), 0 for any other line */
int vitals_upgrade_parse_line(const char *line, size_t length, VitalsUpgradeRule *rule);
/* The rule for an http request to host (compared without case) on port for path (with its query,
 * or empty for "/"): the longest prefix that matches, or NULL */
const VitalsUpgradeRule *vitals_upgrade_find(const VitalsUpgradeMap *map, const char *host, size_t host_length,
    unsigned int port, const char *path, size_t path_length);

#ifdef __cplusplus
}
#endif

#endif
