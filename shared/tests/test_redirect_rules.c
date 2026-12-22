/* The host redirect list as each console's libhttp keeps it (shared/src/redirect_rules.c): pairs and
 * rewrites read together, their limits, a read that fails, and memory that runs out at any point */

#include "vitals/redirect_rules.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *list;
static unsigned fail_at;
static int blocks, allocs_left;

static int list_read(unsigned int offset, void *buffer, unsigned int size)
{
	if (offset >= fail_at)
		return -5;
	size_t length = strlen(list), count = offset < length ? length - offset : 0;
	if (count > size)
		count = size;
	memcpy(buffer, list + offset, count);
	return (int)count;
}

static void *block_alloc(size_t size)
{
	if (allocs_left == 0)
		return NULL;
	--allocs_left;
	++blocks;
	return malloc(size);
}

static void block_free(void *memory)
{
	if (memory != NULL)
		--blocks;
	free(memory);
}

static int load(VitalsRedirectRules *rules, const char *text, unsigned fail, int allocs)
{
	list = text;
	fail_at = fail;
	allocs_left = allocs;
	return vitals_redirect_rules_load(rules, list_read, block_alloc, block_free);
}

static void check_empty(const VitalsRedirectRules *rules)
{
	assert(rules->hosts.count == 0 && rules->rewrites.count == 0 && rules->text == NULL && blocks == 0);
	assert(!vitals_redirect_rules_is_target(rules, "new.test"));
}

static const char both[] = "# a comment\n"
                           "old.test New.test # pair\r\n"
                           "not a rule at all\n"
                           "http://up.test/v1 https://Moved.test:8443/v2\n"
                           "second.test other.test\n"
                           "https://down.test http://plain.test downgrade";

static void test_both(void)
{
	static VitalsRedirectRules rules;
	assert(load(&rules, both, ~0u, -1) == 0);
	assert(rules.hosts.count == 2 && rules.rewrites.count == 2 && blocks == 1);
	const VitalsHostRule *pair = vitals_host_map_find(&rules.hosts, "OLD.test", 8);
	assert(pair != NULL && strcmp(pair->from, "old.test") == 0 && strcmp(pair->to, "New.test") == 0);
	pair = vitals_host_map_find(&rules.hosts, "second.test", 11);
	assert(pair != NULL && strcmp(pair->to, "other.test") == 0);
	const VitalsRewriteRule *rule = vitals_rewrite_find(&rules.rewrites, 0, "up.test", 7, 80, "/v1/x?q", 7);
	assert(rule != NULL && strcmp(rule->from, "up.test") == 0 && strcmp(rule->prefix, "/v1") == 0);
	assert(strcmp(rule->to, "Moved.test") == 0 && strcmp(rule->to_path, "/v2") == 0 && rule->to_port == 8443);
	rule = vitals_rewrite_find(&rules.rewrites, 1, "down.test", 9, 443, "/", 1);
	assert(rule != NULL && rule->prefix[0] == '\0' && rule->to_path[0] == '\0' && !rule->to_https);

	/* The hosts either kind sends to, whatever the case; not those they send from, nor parts of them */
	assert(vitals_redirect_rules_is_target(&rules, "new.TEST") && vitals_redirect_rules_is_target(&rules, "other.test"));
	assert(vitals_redirect_rules_is_target(&rules, "moved.test") && vitals_redirect_rules_is_target(&rules, "plain.test"));
	assert(!vitals_redirect_rules_is_target(&rules, "old.test") && !vitals_redirect_rules_is_target(&rules, "up.test"));
	assert(!vitals_redirect_rules_is_target(&rules, "new.tes") && !vitals_redirect_rules_is_target(&rules, "new.test2"));
	assert(!vitals_redirect_rules_is_target(&rules, ""));

	/* Cleared, then read again */
	vitals_redirect_rules_clear(&rules, block_free);
	check_empty(&rules);
	vitals_redirect_rules_clear(&rules, block_free);
	assert(load(&rules, "a.test b.test", ~0u, -1) == 0 && rules.hosts.count == 1 && rules.rewrites.count == 0);
	vitals_redirect_rules_clear(&rules, block_free);
	assert(load(&rules, "", ~0u, -1) == 0);
	check_empty(&rules);
}

/* As many of each as there's room for: the first ones, in order, and none of the rest */
static void test_limits(void)
{
	static VitalsRedirectRules rules;
	static char text[16384];
	size_t used = 0;
	for (unsigned i = 0; i < VITALS_HOST_MAP_MAX_RULES + 3; ++i)
		used += (size_t)snprintf(text + used, sizeof(text) - used,
		                         "from%u.test to%u.test\nhttp://r%u.test/p%u http://t%u.test/q%u\n", i, i, i, i, i, i);
	assert(used < sizeof(text));
	assert(load(&rules, text, ~0u, -1) == 0);
	assert(rules.hosts.count == VITALS_HOST_MAP_MAX_RULES && rules.rewrites.count == VITALS_REWRITE_MAX_RULES);
	for (unsigned i = 0; i < VITALS_HOST_MAP_MAX_RULES; ++i) {
		char expected[32];
		snprintf(expected, sizeof(expected), "to%u.test", i);
		assert(strcmp(rules.hosts.rules[i].to, expected) == 0);
		snprintf(expected, sizeof(expected), "/q%u", i);
		assert(strcmp(rules.rewrites.rules[i].to_path, expected) == 0);
	}
	assert(!vitals_redirect_rules_is_target(&rules, "to32.test") && !vitals_redirect_rules_is_target(&rules, "t32.test"));
	vitals_redirect_rules_clear(&rules, block_free);
	check_empty(&rules);

	/* A read that fails, at once or after the first piece: no rules, and its error */
	assert(load(&rules, text, 0, -1) == -5);
	check_empty(&rules);
	assert(load(&rules, text, 1, -1) == -5);
	check_empty(&rules);
}

static void test_no_memory(void)
{
	static VitalsRedirectRules rules;
	int allocs = 0;
	while (load(&rules, both, ~0u, allocs) != 0) {
		check_empty(&rules);
		assert(++allocs < 32);
	}
	/* The reader's work, the block and at least one growth, each of which failed once */
	assert(allocs >= 3 && rules.hosts.count == 2 && rules.rewrites.count == 2);
	vitals_redirect_rules_clear(&rules, block_free);
	check_empty(&rules);
}

int main(void)
{
	test_both();
	test_limits();
	test_no_memory();
	puts("redirect rules: PASS");
	return 0;
}
