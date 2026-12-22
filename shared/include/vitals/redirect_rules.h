#ifndef VITALS_REDIRECT_RULES_H
#define VITALS_REDIRECT_RULES_H

#include "vitals/host_map.h"
#include "vitals/redirect_list.h"

/* The host redirect list as each console's libhttp keeps it: its host pairs and its URL rewrites
 * (host_map.h), their texts copied into one block of the library's memory. The file, the lock and
 * when it's read are the library's */
typedef struct VitalsRedirectRules {
    VitalsHostMap hosts;
    VitalsRewriteMap rewrites;
    /* Every rule's texts, each NUL-terminated; NULL with no rules */
    char *text;
} VitalsRedirectRules;

/* What vitals_redirect_rules_load returns when alloc gave nothing: no read error is above 0 */
#define VITALS_REDIRECT_RULES_NO_MEMORY 1

#ifdef __cplusplus
extern "C" {
#endif

/* Reads the list into rules, which must hold none (all zero, or cleared): 0, the read's error (below
 * 0) or VITALS_REDIRECT_RULES_NO_MEMORY, both of which leave no rules. Pairs and rewrites past their
 * limits are left out. release must take NULL */
int vitals_redirect_rules_load(VitalsRedirectRules *rules, VitalsRedirectListRead read, void *(*alloc)(size_t size),
    void (*release)(void *memory));
/* Frees the texts and forgets every rule */
void vitals_redirect_rules_clear(VitalsRedirectRules *rules, void (*release)(void *memory));
/* Whether a host pair or a URL rewrite sends requests to host (compared without case) */
int vitals_redirect_rules_is_target(const VitalsRedirectRules *rules, const char *host);

#ifdef __cplusplus
}
#endif

#endif
