#include "vs.h"

#include "vitals/log.h"
#include "user_runtime.h"
#include "vitals/ca_store.h"
#include "vitals/switches.h"

#include <string.h>

#include <psp2/kernel/clib.h>
#include <psp2/kernel/modulemgr.h>
#include <psp2/kernel/threadmgr.h>
#include <psp2/net/net.h>

/* The console's side of vitals-ssl: module start and stop, the lock, the pool, SceNet and the
 * handshake's thread */

#define VS_LW_MUTEX_RECURSIVE 0x02u
/* A TLS 1.3 handshake with elliptic curves takes more stack than some apps' network threads
 * have, as with vitals-http */
#define VS_HANDSHAKE_STACK 0x10000
#define VS_HANDSHAKE_PRIORITY 0x10000100
/* What the caller's thread must have left of its stack for a handshake to run there, as Sony's
 * libssl ran them; with less, it gets a thread of its own. Measured on the console (debug level 2
 * logs it per handshake): about 3 KiB for TLS 1.2 and 1.3; this leaves a wide margin */
#define VS_HANDSHAKE_STACK_NEEDED 0x4000
/* The measurement's: the word left below the frame, and what it doesn't touch next to the frame
 * (the loop's own) */
#define VS_STACK_PAINT 0x5A5A5A5Au
#define VS_STACK_MARGIN 0x400u


static SceKernelLwMutexWork g_mutex;

/* As Sony's libssl, which says it was built with SDK 3.73; vita-elf-create exports this symbol as
 * the module's SDK version */
const unsigned int module_sdk_version __attribute__((used)) = 0x03730011;

int module_start(SceSize args, void *argp)
{
    (void)args, (void)argp;
    if (sceKernelCreateLwMutex(&g_mutex, "vs_lock", VS_LW_MUTEX_RECURSIVE, 0, NULL) < 0)
        return SCE_KERNEL_START_FAILED;
    return SCE_KERNEL_START_SUCCESS;
}

int module_stop(SceSize args, void *argp)
{
    (void)args, (void)argp;
    if (vs_initialized())
        (void)sceSslTerm();
    sceKernelDeleteLwMutex(&g_mutex);
    return SCE_KERNEL_STOP_SUCCESS;
}

int _start(SceSize args, void *argp) __attribute__((weak, alias("module_start")));

void vs_lock(void)
{
    sceKernelLockLwMutex(&g_mutex, 1, NULL);
}

void vs_unlock(void)
{
    sceKernelUnlockLwMutex(&g_mutex, 1);
}

/* As Sony's, under the name Sony's gives it: the kernel's error when the block can't be had (a
 * size that isn't a multiple of 4 KiB, or more than the process has left) */
int vs_platform_heap_create(unsigned int size)
{
    int result = vitals_user_runtime_init_size("SceLibsslGlobalHeap", size);
    return result == -1 ? (int)VS_ERROR_OUT_OF_MEMORY : result;
}

void vs_platform_heap_destroy(void)
{
    int result = vitals_user_runtime_destroy();
    if (result != 0)
        VITALS_LOG("pool not freed rc=%08X: something still uses it", (unsigned int)result);
}

void vs_platform_heap_stats(unsigned int *capacity, unsigned int *peak, unsigned int *used)
{
    VitalsRuntimeStats stats = {0};
    (void)vitals_user_runtime_stats(&stats);
    *capacity = stats.capacity;
    *peak = stats.peak;
    *used = stats.used;
}

void vs_platform_clear_net_errno(void)
{
    *sceNetErrnoLoc() = 0;
}

int vs_platform_socket_close(int fd)
{
    return sceNetSocketClose(fd);
}

int vs_platform_parse_ipv4(const char *host, unsigned char address[4])
{
    return sceNetInetPton(SCE_NET_AF_INET, host, address) > 0;
}

typedef struct VsThreadStart {
    void (*function)(void *);
    void *argument;
} VsThreadStart;

static unsigned int caller_stack_left(void) __attribute__((noinline));

/* Runs function on this thread; at debug level 2, with the stack below this frame painted first,
 * to log how deep it went */
static __attribute__((noinline)) void run_here(void (*function)(void *), void *argument)
{
#if VITALS_DEBUG >= 2
    unsigned int left = caller_stack_left();
    if (left > 2 * VS_STACK_MARGIN) {
        uintptr_t here = (uintptr_t)__builtin_frame_address(0);
        unsigned int span = left - 2 * VS_STACK_MARGIN;
        if (span > VS_HANDSHAKE_STACK)
            span = VS_HANDSHAKE_STACK;
        volatile uint32_t *high = (volatile uint32_t *)((here - VS_STACK_MARGIN) & ~(uintptr_t)3);
        volatile uint32_t *low = high - span / 4;
        for (volatile uint32_t *word = low; word < high; word++)
            *word = VS_STACK_PAINT;
        function(argument);
        volatile uint32_t *word = low;
        while (word < high && *word == VS_STACK_PAINT)
            word++;
        VITALS_VERBOSE("handshake stack used %s%u of %u left", word == low ? ">=" : "",
                       (unsigned int)(here - (uintptr_t)word), left);
        return;
    }
#endif
    function(argument);
}

/* The start copies its arguments onto the thread's stack */
static int thread_entry(SceSize size, void *data)
{
    (void)size;
    const VsThreadStart *start = data;
    run_here(start->function, start->argument);
    /* Returning ends it: sceKernelExitThread's library isn't in every process (the browser
     * engine's has none) */
    return 0;
}

/* How much of the calling thread's stack is left below this frame; 0 when it can't be told */
static unsigned int caller_stack_left(void)
{
    SceKernelThreadInfo info;
    memset(&info, 0, sizeof(info));
    info.size = sizeof(info);
    int result = sceKernelGetThreadInfo(sceKernelGetThreadId(), &info);
    if (result < 0) {
        VITALS_LOG("caller's thread info rc=%08X", (unsigned int)result);
        return 0;
    }
    uintptr_t here = (uintptr_t)__builtin_frame_address(0), base = (uintptr_t)info.stack;
    if (here <= base || here - base > (uintptr_t)info.stackSize)
        return 0;
    return (unsigned int)(here - base);
}

int vs_platform_run_on_large_stack(void (*function)(void *), void *argument)
{
    /* On the caller's thread when it has room, as Sony's libssl: a thread's stack is memory a game
     * that takes all of its own at start doesn't have to spare (Sound Shapes crashed) */
    unsigned int left = caller_stack_left();
    if (left >= VS_HANDSHAKE_STACK_NEEDED) {
        run_here(function, argument);
        return 0;
    }
    VsThreadStart start = {function, argument};
    SceUID thread = sceKernelCreateThread("vs_handshake", thread_entry, VS_HANDSHAKE_PRIORITY,
                                          VS_HANDSHAKE_STACK, 0, 0, NULL);
    int started = thread >= 0 ? sceKernelStartThread(thread, sizeof(start), &start) : thread;
    if (started >= 0) {
        VITALS_VERBOSE("handshake on a thread: caller's stack has %u left", left);
        sceKernelWaitThreadEnd(thread, NULL, NULL);
        sceKernelDeleteThread(thread);
        return 0;
    }
    if (thread >= 0)
        sceKernelDeleteThread(thread);
    /* Too little stack here and no memory for a thread: failing beats overflowing the app's stack */
    VITALS_LOG("handshake thread not started rc=%08X: caller's stack has %u left, needs %u",
               (unsigned int)(thread < 0 ? thread : started), left, VS_HANDSHAKE_STACK_NEEDED);
    return -1;
}

unsigned int vs_platform_thread_id(void)
{
    return (unsigned int)sceKernelGetThreadId();
}

int vs_platform_ca_read(void *context, uint32_t offset, void *buffer, uint32_t size)
{
    (void)context;
    return vitals_ca_read(offset, buffer, size);
}

int vs_platform_ca_saved_read(void *context, uint32_t offset, void *buffer, uint32_t size)
{
    (void)context;
    return vitals_ca_saved_read(offset, buffer, size);
}

int vs_platform_tls_options(void)
{
    int options = vitals_tls_options();
    /* A kernel plugin without the call: none */
    return options < 0 ? 0 : options;
}

/* The Vita's libhttp gives its check's structure (README): the flags, then the host name */
uintptr_t vs_platform_verify_flags(const void *callback, const void *argument)
{
    (void)callback;
    return argument != NULL ? (uintptr_t)((const void *const *)argument)[0] : 0;
}

const char *vs_platform_verify_host(const void *callback, const void *argument)
{
    (void)callback;
    return argument != NULL ? ((const char *const *)argument)[1] : NULL;
}
