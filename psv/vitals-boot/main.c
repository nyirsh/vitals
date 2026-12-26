/*
    Original module-redirection code by SKGleba (iTLS-Enso)
    All Rights Reserved
*/

#define VITALS_LOG_NAME "vitals-boot"
#define VITALS_LOG_KERNEL
#include "vitals/log.h"
#include "log_file.h"
#include <psp2kern/kernel/debug.h>
#include <psp2kern/kernel/modulemgr.h>
#include <psp2kern/kernel/processmgr.h>
#include <psp2kern/kernel/sysclib.h>
#include <psp2kern/kernel/sysroot.h>
#include <psp2kern/types.h>
#include <taihen.h>
#include <vitasdkkern.h>

#include <stddef.h>
#include <stdint.h>

#include "vitals/path.h"
#include "vitals/switches.h"
#include "tls13_loader.h"
#include "hook_guard.h"
#include "native_module_api.h"
#include "post_start.h"
#include "dns_watch.h"

#define VITALS_MAX_MODULE_PATH ((size_t)0x400)

enum
{
    MODULE_LIBHTTP,
    MODULE_LIBSSL,
    MODULE_COUNT
};

/* libhttp's is vitals-http, which does its own TLS (vitals-ssl's), in every process */
static const char *const g_replacement_modules[MODULE_COUNT] = {
    VITALS_LIBHTTP_PATH,
    VITALS_LIBSSL_PATH,
};


static int g_loader_hook_id = -1;
static tai_hook_ref_t g_loader_hook_ref;
static int g_start_hook_id = -1;
static tai_hook_ref_t g_start_hook_ref;

static int module_present(unsigned module)
{
    SceIoStat stat;
    return ksceIoGetstat(g_replacement_modules[module], &stat) >= 0;
}

/* An Options switch (vitals/switches.h): 1 while its .off is there */
static int switched_off(const char *flag)
{
    SceIoStat stat;
    return ksceIoGetstat(flag, &stat) >= 0;
}

/* vitals' libhttp and libssl, installed together and looked for at each load rather than once at
 * boot: they're on ux0, which a plugin loaded after this one may still be mapping when it starts (an
 * SD2Vita's), and while they aren't there Sony's load. The switches, looked for at the same time,
 * each keep one of Sony's: tls.off libssl (vitals-http then does its TLS on Sony's, as Sony's libhttp
 * does), http.off libhttp (on vitals-ssl, which has all Sony's libhttp uses) */
static int installed(void)
{
    return module_present(MODULE_LIBHTTP) && module_present(MODULE_LIBSSL);
}

static int replace_libssl(void)
{
    return installed() && !switched_off(VITALS_TLS_OFF);
}

static int replace_libhttp(void)
{
    return installed() && !switched_off(VITALS_HTTP_OFF);
}

static int path_is(const char *path, const char *a, const char *b)
{
    return vitals_path_equals(path, a, VITALS_MAX_MODULE_PATH) ||
           (b != NULL && vitals_path_equals(path, b, VITALS_MAX_MODULE_PATH));
}

#if VITALS_DEBUG >= 1
#define VITALS_ENGINE_LOG_WORKSPACE_SIZE UINT32_C(4096)
_Static_assert(sizeof(SceKernelModuleInfo) <= VITALS_ENGINE_LOG_WORKSPACE_SIZE, "module info exceeds its workspace");

/* How a process got its browser engine: the flags it asked with, and where the module was mapped. A
 * shared module has its code at one address in every process, from 0xE0000000 up, and a hook in it would run in all of them; a private one is the process's own */
static void log_engine(SceUID pid, SceUID module, const char *path, uint32_t flags)
{
    /* Not on the stack, which the nested native loader needs */
    void *allocation = NULL;
    SceUID memory = ksceKernelAllocMemBlock("vitals engine log", SCE_KERNEL_MEMBLOCK_TYPE_KERNEL_RW,
                                            VITALS_ENGINE_LOG_WORKSPACE_SIZE, NULL);

    VITALS_LOG("browser engine: pid=0x%X modid=0x%X flags=0x%08X path=%s", pid, module, flags, path);
    if (memory < 0)
        return;
    if (ksceKernelGetMemBlockBase(memory, &allocation) >= 0 && allocation != NULL)
    {
        SceKernelModuleInfo *info = allocation;
        memset(info, 0, sizeof(*info));
        info->size = sizeof(*info);
        int res = ksceKernelGetModuleInfo(pid, module, info);
        if (res < 0)
            VITALS_LOG("browser engine: module info failed: 0x%08X", res);
        else
            VITALS_LOG("browser engine: %s text=0x%08X+0x%X data=0x%08X+0x%X %s", info->module_name,
                       (unsigned int)(uintptr_t)info->segments[0].vaddr, (unsigned int)info->segments[0].memsz,
                       (unsigned int)(uintptr_t)info->segments[1].vaddr, (unsigned int)info->segments[1].memsz,
                       (uintptr_t)info->segments[0].vaddr >= UINT32_C(0xE0000000) ? "shared" : "private");
    }
    ksceKernelFreeMemBlock(memory);
}
#endif

// load module for pid (0 for the caller), running in kernel context, path is in kernel
static SceUID load_for_pid_patched(SceUID pid, const char *path, uint32_t flags, int *ptr_to_four)
{
    const SceUID target_pid = pid == 0 ? ksceKernelGetProcessId() : pid;
    int inject_browser = 0;

    if ((path_is(path, "vs0:sys/external/libhttp.suprx", "vs0:/sys/external/libhttp.suprx") ||
         path_is(path, "ur0:data/reAuth/libhttp.suprx", NULL)) &&
        replace_libhttp())
    {
        VITALS_LOG("libhttp load pid=0x%X flags=0x%08X path=%s", target_pid, flags, path);
        path = g_replacement_modules[MODULE_LIBHTTP];
    }
    else if (path_is(path, "vs0:sys/external/libssl.suprx", "vs0:/sys/external/libssl.suprx") && replace_libssl())
    {
        VITALS_LOG("libssl load pid=0x%X flags=0x%08X", target_pid, flags);
        path = g_replacement_modules[MODULE_LIBSSL];
    }
    /* The browser engine is Sony's own, loaded as the process asked, and gets the provider, whose TLS
     * is vitals' libssl: looked for at each load as libhttp is, and tls.off leaves it alone */
    else if (vitals_browser_engine_request(path))
        inject_browser = replace_libssl();

    /* vitals-http needs nothing injected, so libhttp keeps the mapping the loader asked for:
     * shared, as Sony's is, in the shell and everywhere else */
    SceUID res = TAI_CONTINUE(SceUID, g_loader_hook_ref, pid, path, flags, ptr_to_four);
    if (res < 0)
        return res;
#if VITALS_DEBUG >= 1
    if (vitals_browser_engine_request(path))
        log_engine(target_pid, res, path, flags);
#endif

    /* Injection waits until the native start hook reports that linking finished */
    if (inject_browser && vitals_kernel_browser_loader_ready())
        (void)vitals_post_start_defer(target_pid, res, VITALS_BROWSER_PROVIDER_BOOT_PATH);
    return res;
}

static int start_for_pid_patched(SceUID pid, SceUID module, SceSize size,
                                 const void *data, uint32_t flags, const void *options, int *status)
{
    const SceUID target_pid = pid == 0 ? ksceKernelGetProcessId() : pid;
    int res = TAI_CONTINUE(int, g_start_hook_ref, pid, module, size, data, flags, options, status);
    (void)vitals_post_start_complete(target_pid, module, res);
    return res;
}

/* The flags the system's own loads of libhttp and libssl into an app come with (sceSysmodule's):
 * shared, as Sony's libraries are */
#define VITALS_SYSTEM_MODULE_LOAD_FLAGS UINT32_C(0x08008001)

/* libssl for the browser engine's process, loaded as the system loads it for an app: through the
 * path swap above, and shared, since the shared libhttp there imports from it and a private module
 * can't export to a shared one. Loaded and started through the module manager's own functions,
 * which these hooks already call (ksceKernelStartModuleForPid's import isn't the same on every
 * firmware). Its module ID, or the loader's error; *started and *status are the start's */
SceUID vitals_kernel_load_system_libssl(SceUID pid, int *started, int *status)
{
    int four = 4;
    *started = -1;
    *status = SCE_KERNEL_START_FAILED;
    SceUID modid = load_for_pid_patched(pid, "vs0:sys/external/libssl.suprx", VITALS_SYSTEM_MODULE_LOAD_FLAGS, &four);
    if (modid > 0)
        *started = start_for_pid_patched(pid, modid, 0, NULL, 0, NULL, status);
    return modid;
}

/* The Vita loader enters through _start; macOS, where only the host tests build, has no aliases */
#if !defined(__APPLE__)
int _start(SceSize argc, const void *args) __attribute__((weak, alias("module_start")));
#endif
int module_start(SceSize argc, const void *args)
{
    (void)argc;
    (void)args;

    /* First, as every line from here on goes through it */
    vitals_log_file_start();
    VITALS_LOG("module loaded");
    /* The hooks go in whatever is there now: vitals' modules are looked for at each load */

#if defined(__arm__)
    /* Resolve once here, never from a loader-hook callback */
    if (vitals_native_module_api_init() < 0)
        return SCE_KERNEL_START_FAILED;
#endif
    /* The browser provider, injected after the browser engine starts; ready once it is found, now or
     * at an engine load */
    int init = vitals_kernel_loader_init();
    VITALS_VERBOSE("loader init=%d browser=%d", init, vitals_kernel_browser_loader_ready());

    SceUID modid = ksceKernelSearchModuleByName("SceKernelModulemgr");
    if (modid <= 0 || vitals_validate_loader_hook(modid) < 0 || vitals_post_start_init() < 0)
        goto failed;
    g_start_hook_id = taiHookFunctionOffsetForKernel(KERNEL_PID, &g_start_hook_ref, modid, 0,
                                                     VITALS_MODULEMGR_START_OFFSET, 1, start_for_pid_patched);
    if (g_start_hook_id < 0)
        goto failed;
    g_loader_hook_id = taiHookFunctionOffsetForKernel(KERNEL_PID, &g_loader_hook_ref, modid, 0,
                                                      VITALS_MODULEMGR_LOAD_OFFSET, 1, load_for_pid_patched);
    /* The start hook may already be running on another thread; its code must stay mapped */
    if (g_loader_hook_id < 0)
        VITALS_LOG("loader hook failed: 0x%08X", g_loader_hook_id);
    /* The DNS rules (ux0:data/vitals/dns.txt), for every lookup in every process */
    (void)vitals_dns_watch_start();
    return SCE_KERNEL_START_SUCCESS;

failed:
    VITALS_LOG("startup failed before hooking");
    (void)vitals_post_start_destroy();
    vitals_kernel_loader_destroy();
    return SCE_KERNEL_START_FAILED;
}

int module_stop(SceSize argc, const void *args)
{
    (void)argc;
    (void)args;

    /* Deferred injections and in-flight hook calls can outlive a release */
    if (g_loader_hook_id >= 0 || g_start_hook_id >= 0)
        return SCE_KERNEL_STOP_FAIL;
    vitals_dns_watch_stop();
    (void)vitals_post_start_destroy();
    vitals_kernel_loader_destroy();
    vitals_log_file_stop();
    return SCE_KERNEL_STOP_SUCCESS;
}
