#include "vitals/redirect_rules.h"

#include <string.h>

typedef struct Loader {
    VitalsRedirectRules *rules;
    void *(*alloc)(size_t size);
    void (*release)(void *memory);
    size_t used, capacity;
    int failed;
} Loader;

/* Copies *text into the rules' block with a NUL after it, the block grown as needed. *text becomes
 * the copy's offset in it until the reading ends, as growing moves the block */
static void keep_text(Loader *loader, const char **text, size_t length) {
    char **block = &loader->rules->text;
    size_t at = loader->used, end = at + length + 1u;

    if (loader->failed) {
        return;
    }
    if (end > loader->capacity) {
        char *grown = loader->alloc(end * 2u);
        if (grown == NULL) {
            loader->failed = 1;
            return;
        }
        if (at != 0) {
            memcpy(grown, *block, at);
        }
        loader->release(*block);
        *block = grown;
        loader->capacity = end * 2u;
    }
    memcpy(*block + at, *text, length);
    (*block)[end - 1u] = '\0';
    loader->used = end;
    *text = (const char *)at;
}

/* One line of the list: a host pair, a URL rewrite, or neither; nonzero when memory ran out */
static int keep_line(void *context, const char *line, size_t length) {
    Loader *loader = context;
    VitalsHostMap *hosts = &loader->rules->hosts;
    VitalsRewriteMap *rewrites = &loader->rules->rewrites;
    VitalsHostRule pair;
    VitalsRewriteRule rewrite;

    if (vitals_host_map_parse_line(line, length, &pair)) {
        if (hosts->count < VITALS_HOST_MAP_MAX_RULES) {
            keep_text(loader, &pair.from, pair.from_length);
            keep_text(loader, &pair.to, pair.to_length);
            hosts->rules[hosts->count++] = pair;
        }
    } else if (vitals_rewrite_parse_line(line, length, &rewrite) && rewrites->count < VITALS_REWRITE_MAX_RULES) {
        keep_text(loader, &rewrite.from, rewrite.from_length);
        keep_text(loader, &rewrite.prefix, rewrite.prefix_length);
        keep_text(loader, &rewrite.to, rewrite.to_length);
        keep_text(loader, &rewrite.to_path, rewrite.to_path_length);
        rewrites->rules[rewrites->count++] = rewrite;
    }
    return loader->failed;
}

int vitals_redirect_rules_load(VitalsRedirectRules *rules, VitalsRedirectListRead read, void *(*alloc)(size_t size),
    void (*release)(void *memory)) {
    Loader loader = {rules, alloc, release, 0, 0, 0};
    char *work = alloc(VITALS_REDIRECT_LIST_WORK_SIZE);
    int result;

    if (work == NULL) {
        return VITALS_REDIRECT_RULES_NO_MEMORY;
    }
    result = vitals_redirect_list_read_lines(read, work, keep_line, &loader);
    release(work);
    if (loader.failed) {
        result = VITALS_REDIRECT_RULES_NO_MEMORY;
    }
    if (result != 0) {
        vitals_redirect_rules_clear(rules, release);
        return result;
    }
    /* The block stays where it is now: the offsets become the texts */
    for (size_t i = 0; i < rules->hosts.count; ++i) {
        VitalsHostRule *pair = &rules->hosts.rules[i];
        pair->from = rules->text + (size_t)pair->from;
        pair->to = rules->text + (size_t)pair->to;
    }
    for (size_t i = 0; i < rules->rewrites.count; ++i) {
        VitalsRewriteRule *rewrite = &rules->rewrites.rules[i];
        rewrite->from = rules->text + (size_t)rewrite->from;
        rewrite->prefix = rules->text + (size_t)rewrite->prefix;
        rewrite->to = rules->text + (size_t)rewrite->to;
        rewrite->to_path = rules->text + (size_t)rewrite->to_path;
    }
    return 0;
}

void vitals_redirect_rules_clear(VitalsRedirectRules *rules, void (*release)(void *memory)) {
    release(rules->text);
    memset(rules, 0, sizeof(*rules));
}

static char lower(char c) {
    return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
}

static int same_host(const char *a, const char *b) {
    while (*a != '\0' && lower(*a) == lower(*b)) {
        ++a, ++b;
    }
    return *a == *b;
}

int vitals_redirect_rules_is_target(const VitalsRedirectRules *rules, const char *host) {
    for (size_t i = 0; i < rules->hosts.count; ++i) {
        if (same_host(host, rules->hosts.rules[i].to)) {
            return 1;
        }
    }
    for (size_t i = 0; i < rules->rewrites.count; ++i) {
        if (same_host(host, rules->rewrites.rules[i].to)) {
            return 1;
        }
    }
    return 0;
}
