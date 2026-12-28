#include "test_name_query.c"

static void clean_context(void) {
    assert(!query_live && query_allocations == query_frees);
    assert(!argument_live && argument_allocations == argument_frees);
    assert(!locked);
}

/* libssl is loaded into the process before the provider, unless it is there; without it there is
 * no provider */
static void test_libssl_first(void) {
    reset();
    assert(vitals_kernel_loader_init() == 0);
    provider_name_result = NAME_NOT_FOUND;
    ssl_name_result = NAME_NOT_FOUND;
    assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) == 0);
    assert(ssl_loads == 1 && loads == 1);
    clean_context();
    ssl_name_result = 0;
    assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) == 0);
    assert(ssl_loads == 1 && loads == 2);
    ssl_name_result = NAME_NOT_FOUND;
    ssl_load_error = 1;
    assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) == -457);
    ssl_load_error = 0;
    ssl_start_error = 1;
    assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) < 0 && ssl_unloads == 1);
    ssl_start_error = 0;
    ssl_name_result = -42;
    assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) < 0);
    ssl_name_result = NAME_NOT_FOUND;
    assert(loads == 2 && ssl_loads == 3);
    clean_context();
    reset();
}

/* Sony's engine is known by its module ID, on each firmware from 3.60 to 3.74; any other gets nothing */
static void test_known_engines(void) {
    const uint32_t known[] = {
        UINT32_C(0xb7a91a44), UINT32_C(0x19d2f500), UINT32_C(0xc8cbf52f), UINT32_C(0xc69549bb), /* 3.60 to 3.65 */
        UINT32_C(0xca79380c), UINT32_C(0x80cece95), UINT32_C(0x23185978), UINT32_C(0xc0dc2aa2), /* 3.67 to 3.70 */
        UINT32_C(0x9d3d43ac), UINT32_C(0x81fec64e), UINT32_C(0xf59f30f3), UINT32_C(0x37567865), /* 3.71 to 3.74 */
    };
    const int count = sizeof(known) / sizeof(known[0]);
    const uint32_t others[] = {UINT32_C(0xc69549bc), UINT32_C(0x12345678), 0};
    reset();
    provider_name_result = NAME_NOT_FOUND;
    assert(vitals_kernel_loader_init() == 0 && vitals_kernel_browser_loader_ready());
    for (size_t i = 0; i < sizeof(known) / sizeof(known[0]); ++i) {
        target_name_nid = known[i];
        assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) == 0 && loads == (int)i + 1);
        clean_context();
    }
    for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); ++i) {
        target_name_nid = others[i];
        assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) < 0 && loads == count);
        clean_context();
    }
    reset();
}

int main(void) {
    reset();
    assert(vitals_kernel_loader_init() == 0);
    assert(vitals_kernel_browser_loader_ready());
    expected_path = VITALS_BROWSER_PROVIDER_BOOT_PATH;
    unsigned int before_loads = (unsigned int)loads, before_stack = stack_calls;
    unsigned int before_queries = target_queries;
    /* Injected once, on the native stack, after one narrow lookup of the target */
    assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) == 0);
    assert((unsigned int)loads == before_loads + 1);
    assert(stack_calls == before_stack + 1 && target_queries == before_queries + 1);
    clean_context();
    /* Already resident: nothing loaded again */
    provider_name_result = 0;
    assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) == 0);
    assert((unsigned int)loads == before_loads + 1);
    clean_context();
    /* A failed lookup is not taken for absence */
    provider_name_result = -42;
    assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) < 0);
    assert((unsigned int)loads == before_loads + 1);
    clean_context();
    /* A native-stack call that never ran fails */
    provider_name_result = NAME_NOT_FOUND;
    stack_skip = 1;
    assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) < 0);
    assert((unsigned int)loads == before_loads + 1);
    clean_context();
    stack_skip = 0;
    assert(name_target_calls == 3 && name_provider_calls == 3);
    reset();
    test_extended_stack_contract();
    test_query_workspace_failures();
    test_loader_failure_paths();
    test_provider_appears_later();
    test_libssl_first();
    test_known_engines();
    puts("browser provider: native stack, narrow lookup, duplicate/failure gates PASS");
    return 0;
}
