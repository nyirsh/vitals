#define VITALS_LOG_NAME "vitals-boot"
#define VITALS_LOG_KERNEL
#include "vitals/log.h"
#include "tls13_loader.h"
#include "native_module_api.h"

#include <psp2kern/kernel/debug.h>
#include <psp2kern/io/stat.h>
#include <psp2kern/kernel/modulemgr.h>
#include <psp2kern/kernel/sysclib.h>
#include <psp2kern/kernel/sysmem.h>
#include <psp2kern/kernel/sysroot.h>
#include <psp2kern/kernel/threadmgr/misc.h>
#include <psp2kern/kernel/threadmgr/mutex.h>

#include <stddef.h>
#include <stdint.h>

#include "vitals/sony_abi.h"
#include "vitals/browser_abi.h"
#include "vitals/firmware_profiles.h"
#include "vitals/path.h"

#include <taihen.h>
#if defined(__arm__)
_Static_assert(sizeof(tai_module_info_t) == 0x38, "taiHEN ARM32 module-info extent");
#endif

#define VITALS_MAX_PROCESS_MODULES UINT32_C(256)
#define VITALS_QUERY_WORKSPACE_SIZE UINT32_C(4096)
#define VITALS_ARGUMENT_WORKSPACE_SIZE UINT32_C(4096)

_Static_assert(sizeof(SceKernelAllocMemBlockKernelOpt) == 0x58, "Native allocation option extent");
_Static_assert(offsetof(SceKernelAllocMemBlockKernelOpt, pid) == 0x24, "Native allocation PID offset");

static uint8_t ready;
static struct
{
    SceUID pid;
} in_flight[64];
static SceUID g_injection_mutex = -1;

typedef struct QueryWorkspace
{
    SceUID module_ids[VITALS_MAX_PROCESS_MODULES];
    SceKernelModuleInfo info;
    SceKernelAllocMemBlockKernelOpt argument_options;
    VitalsBrowserStartArgs argument_echo;
    tai_module_info_t name_info;
    SceUID name_target_uid;
    uint32_t name_target_nid;
} QueryWorkspace;

_Static_assert(sizeof(QueryWorkspace) <= VITALS_QUERY_WORKSPACE_SIZE,
               "module query workspace exceeds its bounded allocation");

static int named_module_matches(const tai_module_info_t *info, const char *name)
{
    return info->modid > 0 && memchr(info->name, '\0', sizeof(info->name)) != NULL &&
           strcmp(info->name, name) == 0;
}

static int lookup_name(SceUID pid, const char *name, tai_module_info_t *info)
{
    memset(info, 0, sizeof(*info));
    info->size = sizeof(*info);
    return taiGetModuleInfoForKernel(pid, name, info);
}

static int provider_is_loaded_by_name(SceUID pid, const char *target_name,
                                      const char *provider_name, QueryWorkspace *workspace)
{
    tai_module_info_t *info = &workspace->name_info;
    int result = lookup_name(pid, target_name, info);
    if (result != 0 || !named_module_matches(info, target_name))
        return -1;
    workspace->name_target_uid = info->modid;
    workspace->name_target_nid = info->module_nid;
    result = lookup_name(pid, provider_name, info);
    /* Only taiHEN's explicit not-found result establishes absence */
    if (result == (int32_t)UINT32_C(0x90010002))
        return 0;
    return result == 0 && named_module_matches(info, provider_name) ? 1 : -1;
}

/* The provider's TLS is the libssl module's (vitals-ssl), which the browser engine's process doesn't
 * load: it is loaded and started first, unless it is there already, as the system loads it for an
 * app (shared: the libhttp there imports from it). 0, or the loader's error */
static int ensure_libssl(SceUID pid, QueryWorkspace *workspace)
{
    tai_module_info_t *info = &workspace->name_info;
    int result = lookup_name(pid, "SceLibSsl", info);
    if (result == 0 && named_module_matches(info, "SceLibSsl"))
        return 0;
    /* Only taiHEN's explicit not-found result establishes absence */
    if (result != (int32_t)UINT32_C(0x90010002))
        return -1;
    int status = SCE_KERNEL_START_FAILED, started = -1;
    SceUID modid = vitals_kernel_load_system_libssl(pid, &started, &status);
    VITALS_LOG("libssl for the browser pid=0x%X modid=0x%08X start=0x%08X status=%d", pid, modid,
                    started, status);
    if (modid <= 0)
        return modid < 0 ? modid : -1;
    if (started < 0 || status != SCE_KERNEL_START_SUCCESS)
    {
        (void)ksceKernelUnloadModuleForPid(pid, modid, 0, NULL);
        return -1;
    }
    return 0;
}

/* Sony's ScePsp2Compat on a firmware vitals supports, by the ID of the module that is loaded. The provider
 * checks its sizes and its code at every place it uses before it hooks anything */
static int known_engine(uint32_t module_nid)
{
    for (size_t i = 0; i < sizeof(vitals_compat_nids) / sizeof(vitals_compat_nids[0]); ++i)
    {
        if (module_nid == vitals_compat_nids[i])
            return 1;
    }
    return 0;
}

static int provider_present(void)
{
    SceIoStat status;
    return ksceIoGetstat(VITALS_BROWSER_PROVIDER_BOOT_PATH, &status) >= 0;
}

int vitals_kernel_loader_init(void)
{
    if (g_injection_mutex >= 0)
        return -1;
    ready = 0;
    memset(in_flight, 0, sizeof(in_flight));
    g_injection_mutex = ksceKernelCreateMutex("vitals inject", 0, 0, NULL);
    if (g_injection_mutex < 0)
        return g_injection_mutex;
    /* The provider is on ux0, which may not be mapped yet when this plugin starts (an SD2Vita's):
     * when it isn't found now, vitals_kernel_browser_loader_ready looks again at each engine load */
    ready = provider_present();
    return ready ? 0 : -1;
}

void vitals_kernel_loader_destroy(void)
{
    ready = 0;
    if (g_injection_mutex >= 0)
    {
        (void)ksceKernelDeleteMutex(g_injection_mutex);
        g_injection_mutex = -1;
    }
}

int vitals_kernel_browser_loader_ready(void)
{
    /* Once ready it stays so; until then, after an init that created the lock, it's checked again */
    if (!ready && g_injection_mutex >= 0 && provider_present())
        ready = 1;
    return ready;
}

static int inject_target(SceUID pid, SceUID module_id, const char *provider_path)
{
    const char *file_path = VITALS_BROWSER_PROVIDER_BOOT_PATH;
    QueryWorkspace *workspace = NULL;
    void *allocation = NULL;
    SceUID query_memory = -1;
    SceUID argument_memory = -1;
    void *user_arguments = NULL;
    VitalsBrowserStartArgs arguments;
    SceKernelModuleInfo *target_info;
    int start_status = SCE_KERNEL_START_FAILED;
    int loaded;
    SceUID provider_modid;
    int result;
    size_t slot = sizeof(in_flight) / sizeof(in_flight[0]);

    /* Only vitals' own provider, from ux0:data/vitals/system */
    if (!ready || g_injection_mutex < 0 || pid <= 0 || module_id < 0 || provider_path == NULL ||
        strcmp(provider_path, file_path) != 0)
    {
        return -1;
    }
    result = ksceKernelLockMutex(g_injection_mutex, 1, NULL);
    if (result < 0)
    {
        return result;
    }

    for (size_t i = 0; i < sizeof(in_flight) / sizeof(in_flight[0]); ++i)
    {
        if (in_flight[i].pid == pid)
        {
            (void)ksceKernelUnlockMutex(g_injection_mutex, 1);
            return 1;
        }
        if (in_flight[i].pid == 0 && slot == sizeof(in_flight) / sizeof(in_flight[0]))
            slot = i;
    }
    if (slot == sizeof(in_flight) / sizeof(in_flight[0]))
    {
        (void)ksceKernelUnlockMutex(g_injection_mutex, 1);
        return -1;
    }
    in_flight[slot].pid = pid;
    (void)ksceKernelUnlockMutex(g_injection_mutex, 1);

    result = -1;
    /* Query buffers must not consume the nested native loader's kernel stack */
    query_memory = ksceKernelAllocMemBlock("vitals query workspace", SCE_KERNEL_MEMBLOCK_TYPE_KERNEL_RW,
                                           VITALS_QUERY_WORKSPACE_SIZE, NULL);
    if (query_memory < 0)
        goto cleanup;
    int base_result = ksceKernelGetMemBlockBase(query_memory, &allocation);
    if (base_result >= 0 && allocation != NULL)
        workspace = allocation;
    if (workspace == NULL)
        goto cleanup;
    loaded = provider_is_loaded_by_name(pid, "ScePsp2Compat", "vitals", workspace);
    if (loaded < 0)
    {
        result = loaded;
        goto cleanup;
    }
    if (loaded != 0)
    {
        /* The provider never unloads, so a browser engine loaded again in the same process keeps
         * the first one's */
        VITALS_VERBOSE("provider already resident pid=0x%X", pid);
        result = 0;
        goto cleanup;
    }
    result = -1;
    if (!known_engine(workspace->name_target_nid))
        goto cleanup;
    target_info = &workspace->info;
    memset(target_info, 0, sizeof(*target_info));
    target_info->size = sizeof(*target_info);
    result = ksceKernelGetModuleInfo(pid, module_id, target_info);
    if (result < 0 || target_info->modid <= 0 ||
        strcmp(target_info->module_name, "ScePsp2Compat") != 0)
    {
        result = -1;
        goto cleanup;
    }
    if (target_info->modid != workspace->name_target_uid)
    {
        result = -1;
        goto cleanup;
    }
    memset(&arguments, 0, sizeof(arguments));
    arguments.magic = VITALS_BROWSER_START_MAGIC;
    arguments.version = VITALS_BROWSER_START_VERSION;
    arguments.compat_modid = target_info->modid;
    arguments.reserved = 0;

    /* The native entry-thread path copies from the current process's user address space */
    if (ksceKernelGetProcessId() != pid)
    {
        result = -1;
        goto cleanup;
    }
    memset(&workspace->argument_options, 0, sizeof(workspace->argument_options));
    workspace->argument_options.size = sizeof(workspace->argument_options);
    workspace->argument_options.attr = SCE_KERNEL_ALLOC_MEMBLOCK_ATTR_HAS_PID;
    workspace->argument_options.pid = pid;
    argument_memory = ksceKernelAllocMemBlock("vitals start arguments", SCE_KERNEL_MEMBLOCK_TYPE_USER_RW,
                                              VITALS_ARGUMENT_WORKSPACE_SIZE, &workspace->argument_options);
    if (argument_memory < 0)
    {
        result = -1;
        goto cleanup;
    }
    result = ksceKernelGetMemBlockBase(argument_memory, &user_arguments);
    if (result < 0 || user_arguments == NULL)
    {
        result = -1;
        goto cleanup;
    }
    result = ksceKernelCopyToUserProc(pid, user_arguments, &arguments, sizeof(arguments));
    if (result != 0)
    {
        result = -1;
        goto cleanup;
    }
    result = ksceKernelCopyFromUserProc(pid, &workspace->argument_echo, user_arguments, sizeof(arguments));
    if (result == 0 && memcmp(&workspace->argument_echo, &arguments, sizeof(arguments)) != 0)
        result = -1;
    if (result != 0)
    {
        result = -1;
        goto cleanup;
    }

    result = ensure_libssl(pid, workspace);
    if (result < 0)
        goto cleanup;
    provider_modid = ksceKernelLoadStartModuleForPid(
        pid,
        file_path,
        sizeof(arguments),
        user_arguments,
        0,
        NULL,
        &start_status);
    memset(&arguments, 0, sizeof(arguments));

    if (provider_modid <= 0)
    {
        result = provider_modid < 0 ? provider_modid : -1;
        goto cleanup;
    }
    if (start_status != SCE_KERNEL_START_SUCCESS)
    {
        (void)ksceKernelUnloadModuleForPid(pid, provider_modid, 0, NULL);
        result = -1;
        goto cleanup;
    }
    result = 0;

cleanup:
    if (argument_memory >= 0)
    {
        int freed = ksceKernelFreeMemBlock(argument_memory);
        if (freed < 0 && result >= 0)
            result = -1;
    }
    if (workspace != NULL)
        memset(workspace, 0, sizeof(*workspace));
    if (query_memory >= 0)
    {
        int freed = ksceKernelFreeMemBlock(query_memory);
        if (freed < 0 && result >= 0)
            result = -1;
    }
    if (ksceKernelLockMutex(g_injection_mutex, 1, NULL) >= 0)
    {
        in_flight[slot].pid = 0;
        (void)ksceKernelUnlockMutex(g_injection_mutex, 1);
    }
    return result;
}

typedef struct PreparationCall
{
    SceUID pid;
    SceUID module_id;
    const char *provider_path;
    int result;
    int called;
} PreparationCall;

static int prepare_on_native_stack(void *opaque)
{
    PreparationCall *call = opaque;
    call->called = 1;
    call->result = inject_target(call->pid, call->module_id, call->provider_path);
    VITALS_LOG("inject browser provider pid=0x%X rc=0x%08X", call->pid, call->result);
    return 0;
}

static int dispatch_preparation(SceUID pid, SceUID module_id, const char *provider_path)
{
    PreparationCall call = {pid, module_id, provider_path, -1, 0};
    int result = ksceKernelRunWithStack(16384, prepare_on_native_stack, &call);
    if (result < 0)
        return result;
    return call.called ? call.result : -1;
}

int vitals_kernel_inject_browser_for_pid(SceUID pid, SceUID compat_modid, const char *provider_path)
{
    return dispatch_preparation(pid, compat_modid, provider_path);
}
