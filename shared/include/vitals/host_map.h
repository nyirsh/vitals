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

/* URL rewrites, in the same list: "scheme://host[:port][/prefix] scheme://host[:port][/path]
 * [downgrade]", the schemes http or https. A request whose scheme, host and port (the scheme's own
 * unless given) match the first, and whose path starts with its prefix where a path segment ends,
 * goes to the second: its scheme, host and port (that scheme's own unless given), and its path in
 * place of the prefix when it gives one, else the request's path as it is; the query is kept. A
 * prefix of "/", or none, takes every path. From https to http only with "downgrade" after them,
 * as the request then crosses the network unencrypted. Lines that aren't exactly that are skipped
 * by these, as the host pairs above skip these lines */
#define VITALS_REWRITE_MAX_RULES 32u
#define VITALS_REWRITE_MAX_PATH 255u

typedef struct VitalsRewriteRule {
    int from_https;
    const char *from;
    size_t from_length;
    unsigned int from_port;
    /* The path from the first '/' on: "/v1", or empty for every path */
    const char *prefix;
    size_t prefix_length;
    int to_https;
    const char *to;
    size_t to_length;
    unsigned int to_port;
    /* Whether the target gives a path, which then takes the prefix's place (it may be "/") */
    int to_has_path;
    const char *to_path;
    size_t to_path_length;
} VitalsRewriteRule;

typedef struct VitalsRewriteMap {
    VitalsRewriteRule rules[VITALS_REWRITE_MAX_RULES];
    size_t count;
} VitalsRewriteMap;

/* Finds the rule on one line (without its newline): 1 with rule pointing inside line (nothing
 * NUL-terminated), 0 for any other line */
int vitals_rewrite_parse_line(const char *line, size_t length, VitalsRewriteRule *rule);
/* The rule for a request with that scheme to host (compared without case) and port, for path (with
 * its query, or empty for "/"): the longest prefix that matches, or NULL */
const VitalsRewriteRule *vitals_rewrite_find(const VitalsRewriteMap *map, int https, const char *host,
    size_t host_length, unsigned int port, const char *path, size_t path_length);
/* path as rule sends it, NUL-terminated into out (capacity bytes): its length, or -1 when out is too
 * small. path must be one rule matched */
long vitals_rewrite_path(const VitalsRewriteRule *rule, const char *path, size_t path_length, char *out,
    size_t capacity);

#ifdef __cplusplus
}
#endif

#endif
