/* The PSP's side of vitals-ssl (vs.h's platform): the module's start and stop, the lock, the pool
 * sceSslInit makes, sceNetInet, the handshake's stack and the CA store on the Memory Stick */

#include "vs.h"

#include "vitals/log.h"
#include "vitals/path.h"
#include "vitals/storage.h"
#include "vitals/switches.h" /* VITALS_TLS_OPTION_*: its paths are the Vita's */
#include "vitals_psp.h"

#include <pspiofilemgr.h>
#include <pspkernel.h>
#include <pspmodulemgr.h>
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

/* The partition an address of this module is in, as Sony's sceSslInit asks (sceKernelQueryMemoryInfo,
 * which a second import of SysMemUserForUser beside pspsdk's can't name): the volatile memory's (5),
 * 0x08400000 to 0x08800000, or the user one (2) */
static int own_partition(void)
{
    uintptr_t at = (uintptr_t)&g_lock & 0x1FFFFFFFu;
    return at >= 0x08400000u && at < 0x08800000u ? 5 : 2;
}

/* As Sony's sceSslInit: the pool in the partition this module was loaded into. A game's utility
 * loads it into the user partition, where the room for TLS is asked for on top, as before; the
 * XMB's browser loads it elsewhere, and there it takes the app's size alone, as Sony's does, so
 * the user partition keeps what the browser, its keyboard and the network dialog need */
int vs_platform_heap_create(unsigned int size)
{
    int partition = own_partition();
    int room = partition == 2;
    int result = room ? vitals_pool_create_in(partition, "SceSslHeap", size + VS_TLS_ROOM) : -1;
    if (result < 0) {
        room = 0;
        result = vitals_pool_create_in(partition, "SceSslHeap", size);
    }
    VITALS_LOG("pool: the app's %u bytes%s in partition %d (the module at %p): %08X", size,
               room ? " and room for TLS" : "", partition, (void *)&g_lock, (unsigned int)result);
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

/* ---- the CA store: Sony's list and Mozilla's bundle the app installs, then the user's own ---- */

/* The store's parts in order, each followed by a line break, as on the Vita: Sony's CA list, which
 * the app ships as 6.61's flash0:/data/cert/CA_LIST.cer has it (libssl, a user module, can't open
 * flash0), Mozilla's roots, the user's. A part that isn't there is left out; the store is there
 * while any is */
static const char *const g_store_parts[] = {
    VITALS_SYSTEM_DIRECTORY "/sony-certs.pem",
    VITALS_SYSTEM_DIRECTORY "/mozilla-certs.pem",
    VITALS_DIRECTORY "/custom-certs.pem",
};
#define VS_STORE_PARTS (sizeof(g_store_parts) / sizeof(g_store_parts[0]))
/* Each part's size when an index's build started */
static uint32_t g_part_size[VS_STORE_PARTS];

/* A part's bytes from offset, or with no buffer its size */
static int read_part(unsigned part, uint32_t offset, void *buffer, uint32_t size)
{
    int result;
    char path[VITALS_STORAGE_PATH_MAX];
    SceUID fd = sceIoOpen(vitals_psp_path(g_store_parts[part], path, sizeof(path)), PSP_O_RDONLY, 0);
    if (fd < 0)
        return fd;
    if (buffer == NULL)
        result = sceIoLseek32(fd, 0, PSP_SEEK_END);
    else if ((result = sceIoLseek32(fd, (int)offset, PSP_SEEK_SET)) >= 0)
        result = sceIoRead(fd, buffer, size);
    sceIoClose(fd);
    return result;
}

static uint32_t file_size(unsigned part)
{
    int size = read_part(part, 0, NULL, 0);
    return size > 0 ? (uint32_t)size : 0;
}

int vs_platform_ca_read(void *context, uint32_t offset, void *buffer, uint32_t size)
{
    (void)context;
    /* An index's build starts at 0: the parts' sizes as they are then */
    if (offset == 0) {
        uint32_t total = 0;
        for (unsigned i = 0; i < VS_STORE_PARTS; i++) {
            g_part_size[i] = file_size(i);
            total += g_part_size[i];
            VITALS_LOG("CA store: %s, %u bytes", g_store_parts[i], (unsigned int)g_part_size[i]);
        }
        if (total == 0) {
            VITALS_LOG("no CA store: none of its files is there");
            return -1;
        }
    }
    unsigned char *out = buffer;
    uint32_t done = 0, base = 0;
    for (unsigned i = 0; i < VS_STORE_PARTS && done < size; i++) {
        uint32_t part_size = g_part_size[i];
        if (part_size == 0)
            continue;
        /* The part, then its line break, at [base, base + part_size + 1) */
        uint32_t at = offset + done;
        if (at < base + part_size) {
            uint32_t want = base + part_size - at < size - done ? base + part_size - at : size - done;
            int got = read_part(i, at - base, out + done, want);
            if (got < 0)
                return done > 0 ? (int)done : got;
            done += (uint32_t)got;
            if ((uint32_t)got < want)
                return (int)done;
            at = offset + done;
        }
        if (done < size && at == base + part_size)
            out[done++] = '\n';
        base += part_size + 1;
    }
    return (int)done;
}

/* No saved index on the PSP yet: the store is scanned on the first connection that needs it */
int vs_platform_ca_saved_read(void *context, uint32_t offset, void *buffer, uint32_t size)
{
    (void)context, (void)offset, (void)buffer, (void)size;
    return -1;
}

/* The Options' Resumption switch: flags/resumption.off, else flags/resumption.fast, read at
 * sceSslInit, so from the game's next start of its TLS. A user module, libssl looks for them itself,
 * where the Vita's asks its kernel plugin */
int vs_platform_tls_options(void)
{
    SceIoStat status;
    char path[VITALS_STORAGE_PATH_MAX];
    if (sceIoGetstat(vitals_psp_path(VITALS_DIRECTORY "/flags/resumption.off", path, sizeof(path)), &status) >= 0)
        return VITALS_TLS_OPTION_NO_RESUMPTION;
    return sceIoGetstat(vitals_psp_path(VITALS_DIRECTORY "/flags/resumption.fast", path, sizeof(path)), &status) >= 0
               ? VITALS_TLS_OPTION_FAST_RESUMPTION
               : 0;
}

/* Sony's PSP libhttp gives its connection as the argument (6.61's: its callback reads the check's
 * flags at 276 and compares the host name at 56). vitals' own libhttp gives the host with
 * BIO_ctrl, so this is only read for Sony's, known by where its callback is: DNAS and NP matching
 * give callbacks of their own, with their own structure or none (../../docs/libssl-dnas-np.md) */
#define SONY_ARGUMENT_HOST 56
#define SONY_ARGUMENT_FLAGS 276

static int sony_libhttp(const void *callback)
{
    static const void *known;
    static int answer;
    if (callback == NULL)
        return 0;
    if (callback == known)
        return answer;
    SceKernelModuleInfo info;
    memset(&info, 0, sizeof(info));
    info.size = sizeof(info);
    SceUID module = sceKernelGetModuleIdByAddress(callback);
    int found = module >= 0 && sceKernelQueryModuleInfo(module, &info) >= 0 &&
                strcmp(info.name, "SceHttp_Library") == 0;
    known = callback;
    answer = found;
    VITALS_LOG("verify callback %p: %s", callback, found ? "Sony's libhttp" : "not libhttp's: its argument isn't read");
    return found;
}

uintptr_t vs_platform_verify_flags(const void *callback, const void *argument)
{
    if (argument == NULL || !sony_libhttp(callback))
        return 0;
    uint32_t flags;
    memcpy(&flags, (const unsigned char *)argument + SONY_ARGUMENT_FLAGS, sizeof(flags));
    return flags;
}

const char *vs_platform_verify_host(const void *callback, const void *argument)
{
    if (argument == NULL || !sony_libhttp(callback))
        return NULL;
    const char *host;
    memcpy(&host, (const unsigned char *)argument + SONY_ARGUMENT_HOST, sizeof(host));
    return host;
}
