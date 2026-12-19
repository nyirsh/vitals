/* The PSP's side of vitals-ssl (vs.h's platform): the module's start and stop, the lock, the pool
 * sceSslInit makes, sceNetInet, the handshake's stack and the CA store on the Memory Stick */

#include "vs.h"

#include "vitals/log.h"
#include "vitals/path.h"
#include "vitals_psp.h"

#include <pspkernel.h>
#include <pspnet_inet.h>
#include <pspthreadman.h>
#include <string.h>

#include <arpa/inet.h>
#include <sys/socket.h>

/* Sony's libssl's own: the module the utility loads from flash0:/kd/libssl.prx (sceSsl_Module),
 * loaded in its place by vitals-boot */
PSP_MODULE_INFO("sceSsl_Module", 0x0006, 2, 1);

/* What TLS needs beyond the pool the app gives sceSslInit, which Sony sized for its own SSL: a
 * connection's records (16 KiB in, 4 KiB out), its handshake, the server's certificates and the CA
 * store's index. Asked for on top of the app's; without the room, the app's size alone */
#define VS_TLS_ROOM (256u * 1024u)
/* A TLS 1.3 handshake with elliptic curves takes more stack than some games' network threads have,
 * as on the Vita; with less than this left, it runs on a thread of its own */
#define VS_HANDSHAKE_STACK 0x10000
#define VS_HANDSHAKE_STACK_NEEDED 0x6000

#define VS_CA_BUNDLE VITALS_SYSTEM_DIRECTORY "/mozilla-certs.pem"
#define VS_CA_CUSTOM VITALS_DIRECTORY "/custom-certs.pem"

static SceUID g_lock = -1;
static volatile SceUID g_lock_owner = -1;
static int g_lock_depth;

int module_start(SceSize args, void *argp)
{
    (void)args, (void)argp;
    g_lock = sceKernelCreateSema("vitals ssl", 0, 1, 1, NULL);
    VITALS_LOG("started");
    return g_lock < 0 ? 1 : 0;
}

int module_stop(SceSize args, void *argp)
{
    (void)args, (void)argp;
    if (vs_initialized())
        (void)sceSslTerm();
    return 0;
}

/* Recursive, as the Vita's: the shared code may take it again under itself */
void vs_lock(void)
{
    SceUID self = sceKernelGetThreadId();
    if (g_lock_owner == self) {
        ++g_lock_depth;
        return;
    }
    sceKernelWaitSema(g_lock, 1, NULL);
    g_lock_owner = self;
    g_lock_depth = 1;
}

void vs_unlock(void)
{
    if (--g_lock_depth == 0) {
        g_lock_owner = -1;
        sceKernelSignalSema(g_lock, 1);
    }
}

int vs_platform_heap_create(unsigned int size)
{
    int result = vitals_pool_create("SceSslHeap", size + VS_TLS_ROOM);
    if (result < 0)
        result = vitals_pool_create("SceSslHeap", size);
    VITALS_LOG("pool: the app's %u bytes%s: %08X", size, result == 0 ? " and room for TLS" : "",
               (unsigned int)result);
    return result < 0 ? (int)VS_ERROR_OUT_OF_MEMORY : 0;
}

void vs_platform_heap_destroy(void)
{
    vitals_pool_destroy();
}

void vs_platform_heap_stats(unsigned int *capacity, unsigned int *peak, unsigned int *used)
{
    vitals_pool_stats(capacity, peak, used);
}

/* sceNetInet's errno is the socket call's own: nothing to clear */
void vs_platform_clear_net_errno(void)
{
}

int vs_platform_socket_close(int fd)
{
    return sceNetInetClose(fd);
}

int vs_platform_parse_ipv4(const char *host, unsigned char address[4])
{
    return sceNetInetInetPton(AF_INET, host, address) > 0;
}

typedef struct VsThreadStart {
    void (*function)(void *);
    void *argument;
} VsThreadStart;

static int thread_entry(SceSize size, void *data)
{
    (void)size;
    const VsThreadStart *start = data;
    start->function(start->argument);
    return 0;
}

int vs_platform_run_on_large_stack(void (*function)(void *), void *argument)
{
    int left = sceKernelCheckThreadStack();
    if (left >= VS_HANDSHAKE_STACK_NEEDED) {
        function(argument);
        return 0;
    }
    VsThreadStart start = {function, argument};
    int priority = sceKernelGetThreadCurrentPriority();
    SceUID thread = sceKernelCreateThread("vs_handshake", thread_entry, priority > 0 ? priority : 0x20,
                                          VS_HANDSHAKE_STACK, PSP_THREAD_ATTR_USER, NULL);
    int started = thread >= 0 ? sceKernelStartThread(thread, sizeof(start), &start) : thread;
    if (started >= 0) {
        VITALS_VERBOSE("handshake on a thread: caller's stack has %d left", left);
        sceKernelWaitThreadEnd(thread, NULL);
        sceKernelDeleteThread(thread);
        return 0;
    }
    if (thread >= 0)
        sceKernelDeleteThread(thread);
    VITALS_LOG("handshake thread not started rc=%08X: caller's stack has %d left, needs %d",
               (unsigned int)(thread < 0 ? thread : started), left, VS_HANDSHAKE_STACK_NEEDED);
    return -1;
}

unsigned int vs_platform_thread_id(void)
{
    return (unsigned int)sceKernelGetThreadId();
}

/* ---- the CA store: Mozilla's bundle the app installs, a line break, then the user's own ---- */

static uint32_t g_bundle_size;

static uint32_t file_size(const char *path)
{
    SceIoStat status;
    memset(&status, 0, sizeof(status));
    return sceIoGetstat(path, &status) >= 0 && status.st_size > 0 ? (uint32_t)status.st_size : 0;
}

static int read_file(const char *path, uint32_t offset, void *buffer, uint32_t size)
{
    SceUID fd = sceIoOpen(path, PSP_O_RDONLY, 0);
    if (fd < 0)
        return fd;
    int result = sceIoLseek32(fd, (int)offset, PSP_SEEK_SET) < 0 ? -1 : sceIoRead(fd, buffer, size);
    sceIoClose(fd);
    return result;
}

int vs_platform_ca_read(void *context, uint32_t offset, void *buffer, uint32_t size)
{
    (void)context;
    /* An index's build starts at 0: the bundle's size as it is then */
    if (offset == 0) {
        g_bundle_size = file_size(VS_CA_BUNDLE);
        if (g_bundle_size == 0) {
            VITALS_LOG("no CA store: %s is missing", VS_CA_BUNDLE);
            return -1;
        }
    }
    unsigned char *out = buffer;
    uint32_t done = 0;
    if (offset < g_bundle_size) {
        uint32_t part = g_bundle_size - offset < size ? g_bundle_size - offset : size;
        int got = read_file(VS_CA_BUNDLE, offset, out, part);
        if (got < 0)
            return got;
        done = (uint32_t)got;
        if (done < part)
            return (int)done;
    }
    if (done < size && offset + done == g_bundle_size)
        out[done++] = '\n';
    if (done < size && offset + done > g_bundle_size) {
        int got = read_file(VS_CA_CUSTOM, offset + done - g_bundle_size - 1, out + done, size - done);
        if (got > 0)
            done += (uint32_t)got;
    }
    return (int)done;
}

/* No saved index on the PSP yet: the store is scanned on the first connection that needs it */
int vs_platform_ca_saved_read(void *context, uint32_t offset, void *buffer, uint32_t size)
{
    (void)context, (void)offset, (void)buffer, (void)size;
    return -1;
}

int vs_platform_tls_options(void)
{
    return 0;
}

/* Sony's PSP libhttp gives its connection as the argument (6.61's: its callback reads the check's
 * flags at 276 and compares the host name at 56). vitals' own libhttp gives the host with
 * BIO_ctrl, so this is only read for Sony's */
#define SONY_ARGUMENT_HOST 56
#define SONY_ARGUMENT_FLAGS 276

uintptr_t vs_platform_verify_flags(const void *argument)
{
    if (argument == NULL)
        return 0;
    uint32_t flags;
    memcpy(&flags, (const unsigned char *)argument + SONY_ARGUMENT_FLAGS, sizeof(flags));
    return flags;
}

const char *vs_platform_verify_host(const void *argument)
{
    if (argument == NULL)
        return NULL;
    const char *host;
    memcpy(&host, (const unsigned char *)argument + SONY_ARGUMENT_HOST, sizeof(host));
    return host;
}
