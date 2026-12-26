#include "tls13_loader.h"
#include "native_module_api.h"
#include "vitals/browser_abi.h"
#include "vitals/sony_abi.h"
#include <kernel_mock.h>
#include "vitals/path.h"
#include <assert.h>
#include <stdio.h>

#include <taihen.h>

/* The provider is there */
static int browser_file = 1;
static int locked, mutex_live, loads, unloads;
static int load_error, start_error, reenter;
/* The libssl load before the provider's */
static int ssl_loads, ssl_unloads, ssl_load_error, ssl_start_error;
static int target_info_error, target_user_id = 188;
static int target_wrong_name;
static unsigned int target_queries;
static const char *expected_path;
/* The ID of the ScePsp2Compat in the process: 3.65's */
static uint32_t target_name_nid = UINT32_C(0xc69549bb);
static _Alignas(16) unsigned char query_memory[4096];
static int query_live, query_alloc_fail, query_base_fail, query_null_base, query_free_fail;
static unsigned int query_allocations, query_frees;
static unsigned int stack_calls;
static int stack_error, stack_skip, stack_error_after;
static _Alignas(16) unsigned char argument_memory[4096];
static int argument_live, argument_alloc_fail, argument_base_fail, argument_null_base;
static int argument_copy_fail, argument_readback_fail, argument_corrupt, argument_free_fail;
static unsigned int argument_allocations, argument_frees, argument_copies;
static SceUID argument_current_pid = 99;

static void require_query_workspace(const void *data, size_t size) {
    uintptr_t address = (uintptr_t)data, base = (uintptr_t)query_memory;
    assert(query_live && address >= base && size <= sizeof(query_memory));
    assert(address - base <= sizeof(query_memory) - size);
}

int ksceDebugPrintf(const char *format, ...) { (void)format; return 0; }
int ksceKernelRunWithStack(SceSize size, int (*callback)(void *), void *argument) {
    assert(size == 16384 && !locked);
    assert(callback != NULL && argument != NULL);
    ++stack_calls;
    if (stack_error) return -141;
    if (stack_skip) return 0;
    assert(callback(argument) == 0);
    return stack_error_after ? -142 : 0;
}

SceUID ksceKernelAllocMemBlock(const char *name, int type, SceSize size, const void *options) {
    assert(!locked);
    if (strcmp(name, "vitals start arguments") == 0) {
        const SceKernelAllocMemBlockKernelOpt *opt = options;
        SceKernelAllocMemBlockKernelOpt expected = {.size = sizeof(expected),
            .attr = SCE_KERNEL_ALLOC_MEMBLOCK_ATTR_HAS_PID, .pid = 99};
        assert(type == SCE_KERNEL_MEMBLOCK_TYPE_USER_RW && size == sizeof(argument_memory));
        assert(opt != NULL && memcmp(opt, &expected, sizeof(expected)) == 0);
        assert(!argument_live && query_live);
        if (argument_alloc_fail) return -161;
        memset(argument_memory, 0, sizeof(argument_memory));
        argument_live = 1;
        ++argument_allocations;
        return 44;
    }
    if (strcmp(name, "vitals query workspace") == 0) {
        assert(type == SCE_KERNEL_MEMBLOCK_TYPE_KERNEL_RW);
        assert(size == sizeof(query_memory) && options == NULL && !query_live);
        if (query_alloc_fail) return -133;
        ++query_allocations;
        query_live = 1;
        memset(query_memory, 0xa5, sizeof(query_memory));
        return 43;
    }
    assert(!"an allocation the loader doesn't make");
    return -1;
}

int ksceKernelGetMemBlockBase(SceUID uid, void **base) {
    assert(!locked);
    if (uid == 44) {
        assert(argument_live && base != NULL);
        if (argument_base_fail) return -162;
        *base = argument_null_base ? NULL : argument_memory;
        return 0;
    }
    if (uid == 43) {
        assert(query_live && base != NULL);
        if (query_base_fail) return -134;
        *base = query_null_base ? NULL : query_memory;
        return 0;
    }
    assert(!"a block the loader doesn't have");
    return -1;
}

int ksceKernelFreeMemBlock(SceUID uid) {
    assert(!locked);
    if (uid == 44) {
        assert(argument_live);
        ++argument_frees;
        argument_live = 0;
        return argument_free_fail ? -165 : 0;
    }
    if (uid == 43) {
        assert(query_live);
        ++query_frees;
        query_live = 0;
        return query_free_fail ? -135 : 0;
    }
    assert(!"a block the loader doesn't have");
    return -1;
}

int ksceIoGetstat(const char *path, SceIoStat *status) {
    (void)status;
    /* The one file looked for */
    assert(strcmp(path, VITALS_BROWSER_PROVIDER_BOOT_PATH) == 0 && !locked);
    return browser_file ? 0 : -151;
}
SceUID ksceKernelGetProcessId(void) { return argument_current_pid; }
int ksceKernelCopyToUserProc(SceUID pid, void *destination, const void *source, SceSize size) {
    assert(pid == 99 && argument_live && destination == argument_memory && source != destination);
    assert(size == sizeof(VitalsBrowserStartArgs) && !locked && query_live);
    ++argument_copies;
    memcpy(destination, source, size);
    return argument_copy_fail ? -163 : 0;
}
int ksceKernelCopyFromUserProc(SceUID pid, void *destination, const void *source, SceSize size) {
    assert(pid == 99 && argument_live && source == argument_memory);
    assert(size == sizeof(VitalsBrowserStartArgs) && !locked);
    require_query_workspace(destination, size);
    memcpy(destination, source, size);
    if (argument_corrupt) *(unsigned char *)destination ^= 1;
    return argument_readback_fail ? -164 : 0;
}
SceUID ksceKernelCreateMutex(const char *name, unsigned int attr, int count, const void *options) {
    (void)name; (void)attr; (void)options;
    assert(!mutex_live && count == 0);
    mutex_live = 1;
    return 1;
}
int ksceKernelDeleteMutex(SceUID id) { assert(id == 1 && mutex_live && !locked); mutex_live = 0; return 0; }
int ksceKernelLockMutex(SceUID id, int count, unsigned int *timeout) {
    assert(id == 1 && count == 1 && timeout == NULL && mutex_live && !locked);
    locked = 1;
    return 0;
}
int ksceKernelUnlockMutex(SceUID id, int count) { assert(id == 1 && count == 1 && locked); locked = 0; return 0; }
int ksceKernelGetModuleInfo(SceUID pid, SceUID id, SceKernelModuleInfo *info) {
    /* The loader only queries the target module it was handed */
    assert(pid == 99 && id == 88 && info->size == sizeof(*info));
    require_query_workspace(info, sizeof(*info));
    assert(info->module_name[sizeof(info->module_name) - 1] == 0);
    ++target_queries;
    if (target_info_error) return -1;
    info->modid = target_user_id;
    info->segments[0].vaddr = (void *)(uintptr_t)0x81000000;
    strcpy(info->module_name, target_wrong_name ? "unexpected" : "ScePsp2Compat");
    return 0;
}
SceUID ksceKernelLoadStartModuleForPid(SceUID pid, const char *path, SceSize size, const void *data,
    int flags, const void *options, int *status) {
    const VitalsBrowserStartArgs *args = data;
    assert(pid == 99 && size == sizeof(*args) && options == NULL && !locked);
    assert(argument_live && data == argument_memory);
    assert(flags == 0);
    assert(args->compat_modid == 188 && args->reserved == 0);
    assert(args->version == 1 && strcmp(path, VITALS_BROWSER_PROVIDER_BOOT_PATH) == 0);
    assert(args->magic == VITALS_BROWSER_START_MAGIC);
    ++loads;
    if (reenter) {
        assert(vitals_kernel_inject_browser_for_pid(pid, 88, expected_path) == 1);
    }
    if (load_error) return load_error == 2 ? 0 : -456;
    *status = start_error ? SCE_KERNEL_START_FAILED : SCE_KERNEL_START_SUCCESS;
    return 777;
}
/* libssl, as the system loads it (main.c), then started */
SceUID vitals_kernel_load_system_libssl(SceUID pid, int *started, int *status) {
    assert(pid == 99 && !locked);
    ++ssl_loads;
    if (ssl_load_error) return -457;
    *started = 0;
    *status = ssl_start_error ? SCE_KERNEL_START_FAILED : SCE_KERNEL_START_SUCCESS;
    return 555;
}
int ksceKernelUnloadModuleForPid(SceUID pid, SceUID id, int flags, const void *options) {
    assert(pid == 99 && (id == 777 || id == 555) && flags == 0 && options == NULL && !locked);
    if (id == 555) {
        ++ssl_unloads;
        return 0;
    }
    ++unloads;
    return 0;
}

static void reset(void) {
    vitals_kernel_loader_destroy();
    assert(!argument_live && argument_allocations == argument_frees);
    assert(!query_live && query_allocations == query_frees);
    loads = unloads = 0;
    ssl_loads = ssl_unloads = ssl_load_error = ssl_start_error = 0;
    load_error = start_error = reenter = 0;
    target_info_error = 0;
    target_wrong_name = 0;
    target_user_id = 188;
    browser_file = 1;
    target_name_nid = UINT32_C(0xc69549bb);
    expected_path = VITALS_BROWSER_PROVIDER_BOOT_PATH;
}

static void test_query_workspace_failures(void) {
    int *const failures[] = {&query_alloc_fail, &query_base_fail, &query_null_base, &query_free_fail};
    reset();
    assert(vitals_kernel_loader_init() == 0);
    for (size_t i = 0; i < sizeof(failures) / sizeof(failures[0]); ++i) {
        *failures[i] = 1;
        unsigned int before = (unsigned int)loads;
        assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) < 0);
        assert(!query_live && query_allocations == query_frees);
        assert(!locked);
        if (i < 3) assert((unsigned int)loads == before);
        *failures[i] = 0;
        assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) == 0);
    }
    reset();
}

static void test_extended_stack_contract(void) {
    int *const failures[] = {&stack_error, &stack_skip, &stack_error_after};
    reset();
    assert(vitals_kernel_loader_init() == 0);
    for (size_t i = 0; i < sizeof(failures) / sizeof(failures[0]); ++i) {
        unsigned int before = stack_calls, before_alloc = query_allocations;
        int before_loads = loads, before_unloads = unloads;
        *failures[i] = 1;
        assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) < 0);
        /* An error reported after the native-stack call ran comes after the provider loaded */
        assert(stack_calls == before + 1 && loads == before_loads + (i == 2) && unloads == before_unloads);
        assert(!query_live && query_allocations == query_frees);
        assert(!locked);
        if (i < 2) assert(query_allocations == before_alloc);
        *failures[i] = 0;
        assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) == 0);
    }
    reset();
}

/* The provider on ux0 not there at boot (an SD2Vita's card not mapped yet): the loader isn't ready,
 * nothing is injected, and it becomes ready at the first engine load after the file appears */
static void test_provider_appears_later(void) {
    reset();
    browser_file = 0;
    assert(vitals_kernel_loader_init() < 0);
    assert(!vitals_kernel_browser_loader_ready());
    assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) < 0 && loads == 0);
    browser_file = 1;
    assert(vitals_kernel_browser_loader_ready());
    assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) == 0 && loads == 1);
    reset();
    assert(!mutex_live && !locked);
}

/* Failure paths the loader must survive, run by the production test */
static void test_loader_failure_paths(void) {
    reset();
    assert(vitals_kernel_loader_init() == 0);
    assert(vitals_kernel_browser_loader_ready());
    reenter = 1;
    assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) == 0 && loads == 1);
    reenter = 0;
    target_name_nid = UINT32_C(0x12345678);
    assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) < 0 && loads == 1);
    target_name_nid = UINT32_C(0xc69549bb);
    assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) == 0 && loads == 2);
    start_error = 1;
    assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) < 0 && loads == 3 && unloads == 1);
    start_error = 0; load_error = 1;
    assert(vitals_kernel_inject_browser_for_pid(99, 88, expected_path) == -456 && loads == 4);
    reset();
    assert(!mutex_live && !locked);
}
