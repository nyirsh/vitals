#include "vh.h"

#include "vitals/log.h"
#include "user_runtime.h"
#include "vitals/path.h"
#include "vitals/redirects.h"
#include "vitals/useragent.h"

#include <string.h>

#include <psp2/kernel/clib.h>
#include <psp2/kernel/error.h>
#include <psp2/kernel/modulemgr.h>
#include <psp2/kernel/processmgr.h>
#include <psp2/kernel/sysmem.h>
#include <psp2/kernel/threadmgr.h>
#include <psp2/net/net.h>
#include <psp2/net/netctl.h>
#include <psp2/rtc.h>

/* The engine on the Vita: a memory block with an mspace for the app's pool, a lightweight mutex,
 * and SceNet. TLS's memory, and the C library this module is linked without, are ../common's
 * runtime (user_runtime.c) */

#define VH_LW_MUTEX_RECURSIVE 0x02u
/* How often a connect that is waited for checks whether it was aborted, in microseconds */
#define VH_CONNECT_SLICE 100000u
/* A non-blocking request's worker: Mbed TLS's handshake runs on it */
#define VH_WORKER_STACK 0x10000
#define VH_WORKER_PRIORITY 0x10000100
/* A blocking call whose caller has less stack than this left runs on a thread of VH_CALL_STACK.
 * Measured on the console: a request's path to the TLS handshake takes about 1.3 KiB, the
 * handshake about 3 KiB; these leave room for callbacks, reads and the log. On that thread
 * vitals-ssl's handshake has room to run in place (its VS_HANDSHAKE_STACK_NEEDED) */
#define VH_CALL_STACK_NEEDED 0x3000
#define VH_CALL_STACK 0x8000
/* Seconds from 0001-01-01, where the RTC counts from, to 1970-01-01 */
#define VH_RTC_EPOCH 62135596800ll

static SceKernelLwMutexWork g_mutex;
static SceUID g_pool_block = -1;
static SceClibMspace g_pool;
/* vh_platform_wait's: its own mutex, since the condition can't wait on the recursive lock */
static SceKernelLwMutexWork g_wait_mutex;
static SceKernelLwCondWork g_wait_condition;
static volatile unsigned int g_generation;
static int g_heap_ready;

/* As Sony's libhttp, which says it was built with SDK 3.73; vita-elf-create exports this symbol
 * as the module's SDK version */
const unsigned int module_sdk_version __attribute__((used)) = 0x03730011;

int module_start(SceSize args, void *argp)
{
    (void)args, (void)argp;
    if (sceKernelCreateLwMutex(&g_mutex, "vh_lock", VH_LW_MUTEX_RECURSIVE, 0, NULL) < 0)
        return SCE_KERNEL_START_FAILED;
    if (sceKernelCreateLwMutex(&g_wait_mutex, "vh_wait", 0, 0, NULL) < 0 ||
        sceKernelCreateLwCond(&g_wait_condition, "vh_wait", 0, &g_wait_mutex, NULL) < 0) {
        sceKernelDeleteLwMutex(&g_mutex);
        return SCE_KERNEL_START_FAILED;
    }
    return SCE_KERNEL_START_SUCCESS;
}

/* Mbed TLS's global state stays in the heap, so it is freed only when nothing is left in it */
int module_stop(SceSize args, void *argp)
{
    (void)args, (void)argp;
    sceHttpTerm();
    if (g_heap_ready)
        vitals_user_runtime_destroy();
    sceKernelDeleteLwCond(&g_wait_condition);
    sceKernelDeleteLwMutex(&g_wait_mutex);
    sceKernelDeleteLwMutex(&g_mutex);
    return SCE_KERNEL_STOP_SUCCESS;
}

int _start(SceSize args, void *argp) __attribute__((weak, alias("module_start")));

void vh_platform_lock(void)
{
    sceKernelLockLwMutex(&g_mutex, 1, NULL);
}

void vh_platform_unlock(void)
{
    sceKernelUnlockLwMutex(&g_mutex, 1);
}

/* ---- memory ---- */

static SceUID new_mspace(const char *name, size_t size, SceClibMspace *mspace)
{
    size = (size + 0xfffu) & ~(size_t)0xfffu;
    SceUID block = sceKernelAllocMemBlock(name, SCE_KERNEL_MEMBLOCK_TYPE_USER_RW, size, NULL);
    void *base;
    if (block < 0)
        return block;
    if (sceKernelGetMemBlockBase(block, &base) < 0 || (*mspace = sceClibMspaceCreate(base, size)) == NULL) {
        sceKernelFreeMemBlock(block);
        return (int)SCE_HTTP_ERROR_OUT_OF_MEMORY;
    }
    return block;
}

int vh_platform_init(unsigned int pool_size)
{
    /* The size the app asks for, as Sony's: a game that takes all its memory at start (Sound Shapes)
     * leaves room for that and little more, and anything on top starves the game's own later
     * allocations. core.c's accounting keeps use within pool_size */
    SceUID block = new_mspace("vh_pool", pool_size, &g_pool);
    if (block < 0) {
        VITALS_LOG("pool %u not allocated rc=%08X", pool_size, (unsigned int)block);
        return (int)SCE_HTTP_ERROR_OUT_OF_MEMORY;
    }
    g_pool_block = block;
    return 0;
}

void vh_platform_term(void)
{
    if (g_pool_block >= 0) {
        sceClibMspaceDestroy(g_pool);
        sceKernelFreeMemBlock(g_pool_block);
        g_pool_block = -1;
        g_pool = NULL;
    }
}

void *vh_platform_alloc(size_t size)
{
    return g_pool != NULL ? sceClibMspaceMalloc(g_pool, size) : NULL;
}

void vh_platform_free(void *pointer)
{
    if (g_pool != NULL && pointer != NULL)
        sceClibMspaceFree(g_pool, pointer);
}

/* Every process loads this library, most never use https: the heap waits for the first one */
int vh_platform_tls_init(void)
{
    if (!g_heap_ready && vitals_user_runtime_init() == 0)
        g_heap_ready = 1;
    return g_heap_ready ? 0 : -1;
}

/* As Sony's reads it: the proxy is on when its configuration is 1 (manual), then its port and
 * server; without SceNetCtl started by the app, there is none */
int vh_platform_system_proxy(char *host, size_t capacity, unsigned short *port)
{
    SceNetCtlInfo info;
    if (sceNetCtlInetGetInfo(SCE_NETCTL_INFO_GET_HTTP_PROXY_CONFIG, &info) < 0 || info.http_proxy_config != 1)
        return 0;
    if (sceNetCtlInetGetInfo(SCE_NETCTL_INFO_GET_HTTP_PROXY_PORT, &info) < 0 || info.http_proxy_port == 0 ||
        info.http_proxy_port > 0xffffu)
        return 0;
    *port = (unsigned short)info.http_proxy_port;
    memset(&info, 0, sizeof(info));
    if (sceNetCtlInetGetInfo(SCE_NETCTL_INFO_GET_HTTP_PROXY_SERVER, &info) < 0)
        return 0;
    const char *end = memchr(info.http_proxy_server, '\0', sizeof(info.http_proxy_server));
    size_t length = end != NULL ? (size_t)(end - info.http_proxy_server) : 0;
    if (length == 0 || length >= capacity)
        return 0;
    memcpy(host, info.http_proxy_server, length + 1);
    return 1;
}

/* Through the kernel plugin: games may not open ux0:data themselves */
int vh_platform_redirects_read(unsigned int offset, void *buffer, unsigned int size)
{
    return vitals_redirects_read(offset, buffer, size);
}

int vh_platform_useragent_read(void *buffer, unsigned int size)
{
    return vitals_useragent_read(buffer, size);
}

unsigned int vh_platform_stack_left(void)
{
    SceKernelThreadInfo info;
    memset(&info, 0, sizeof(info));
    info.size = sizeof(info);
    if (sceKernelGetThreadInfo(sceKernelGetThreadId(), &info) < 0)
        return 0;
    uintptr_t here = (uintptr_t)__builtin_frame_address(0), base = (uintptr_t)info.stack;
    return here > base && here - base <= (uintptr_t)info.stackSize ? (unsigned int)(here - base) : 0;
}

unsigned long long vh_platform_clock_us(void)
{
    return sceKernelGetProcessTimeWide();
}

typedef struct VhThreadStart
{
    void (*function)(void *);
    void *argument;
} VhThreadStart;

/* The start copies its arguments onto the thread's stack */
static int thread_entry(SceSize size, void *data)
{
    (void)size;
    const VhThreadStart *start = data;
    start->function(start->argument);
    return sceKernelExitDeleteThread(0);
}

/* vh_platform_run_with_stack's thread: waited for and deleted by its caller */
static int call_entry(SceSize size, void *data)
{
    (void)size;
    const VhThreadStart *start = data;
    start->function(start->argument);
    return 0;
}

int vh_platform_run_with_stack(void (*function)(void *), void *argument)
{
    unsigned int left = vh_platform_stack_left();
    if (left >= VH_CALL_STACK_NEEDED) {
        function(argument);
        return 0;
    }
    VhThreadStart start = {function, argument};
    SceUID thread = sceKernelCreateThread("vh_call", call_entry, VH_WORKER_PRIORITY, VH_CALL_STACK, 0, 0, NULL);
    int result = thread < 0 ? thread : sceKernelStartThread(thread, sizeof(start), &start);
    if (result < 0) {
        VITALS_LOG("call thread not started rc=%08X: caller's stack has %u left, needs %u", (unsigned int)result,
                   left, VH_CALL_STACK_NEEDED);
        if (thread >= 0)
            sceKernelDeleteThread(thread);
        return (int)SCE_HTTP_ERROR_OUT_OF_MEMORY;
    }
    VITALS_VERBOSE("call on a thread: caller's stack has %u left", left);
    sceKernelWaitThreadEnd(thread, NULL, NULL);
    sceKernelDeleteThread(thread);
    return 0;
}

int vh_platform_thread(void (*function)(void *), void *argument)
{
    VhThreadStart start = {function, argument};
    SceUID thread = sceKernelCreateThread("vh_worker", thread_entry, VH_WORKER_PRIORITY, VH_WORKER_STACK, 0, 0, NULL);
    if (thread < 0) {
        VITALS_LOG("worker thread not created rc=%08X", (unsigned int)thread);
        return (int)SCE_HTTP_ERROR_OUT_OF_MEMORY;
    }
    int result = sceKernelStartThread(thread, sizeof(start), &start);
    if (result < 0) {
        VITALS_LOG("worker thread not started rc=%08X", (unsigned int)result);
        sceKernelDeleteThread(thread);
        return (int)SCE_HTTP_ERROR_OUT_OF_MEMORY;
    }
    return 0;
}

unsigned int vh_platform_generation(void)
{
    return __atomic_load_n(&g_generation, __ATOMIC_ACQUIRE);
}

void vh_platform_notify(void)
{
    sceKernelLockLwMutex(&g_wait_mutex, 1, NULL);
    __atomic_add_fetch(&g_generation, 1u, __ATOMIC_RELEASE);
    sceKernelSignalLwCondAll(&g_wait_condition);
    sceKernelUnlockLwMutex(&g_wait_mutex, 1);
}

int vh_platform_wait(unsigned int generation, long long timeout_us)
{
    int result = 0;
    unsigned int left = timeout_us < 0 ? 0 : timeout_us > 0x7fffffff ? 0x7fffffffu : (unsigned int)timeout_us;
    sceKernelLockLwMutex(&g_wait_mutex, 1, NULL);
    while (result == 0 && vh_platform_generation() == generation) {
        /* The timeout left is written back on each wake */
        int waited = sceKernelWaitLwCond(&g_wait_condition, timeout_us < 0 ? NULL : &left);
        if (waited == (int)SCE_KERNEL_ERROR_WAIT_TIMEOUT)
            result = (int)SCE_HTTP_ERROR_TIMEOUT;
        else if (waited < 0)
            result = waited;
    }
    sceKernelUnlockLwMutex(&g_wait_mutex, 1);
    return result;
}

long long vh_platform_time(void)
{
    SceRtcTick tick;
    if (sceRtcGetCurrentTick(&tick) < 0)
        return 0;
    return (long long)(tick.tick / 1000000u) - VH_RTC_EPOCH;
}

/* ---- the network ---- */

struct VhTransport
{
    int socket;
    int resolver;
    volatile int aborted;
    int error_number;
    VhTls *tls;
};

VhTransport *vh_transport_create(void)
{
    VhTransport *transport = vh_alloc(sizeof(*transport));
    if (transport != NULL) {
        memset(transport, 0, sizeof(*transport));
        transport->socket = transport->resolver = -1;
    }
    return transport;
}

/* A SceNet error as libhttp has it; its errno is kept for sceHttpGetLastErrno */
static int network_error(VhTransport *transport, int error)
{
    transport->error_number = error & 0xff;
    if (transport->aborted)
        return (int)SCE_HTTP_ERROR_ABORTED;
    if (error == (int)SCE_NET_ERROR_ETIMEDOUT || error == (int)SCE_NET_ERROR_EAGAIN)
        return (int)SCE_HTTP_ERROR_TIMEOUT;
    return (int)SCE_HTTP_ERROR_NETWORK;
}

int vh_transport_network_error(VhTransport *transport, int error)
{
    return network_error(transport, error);
}

static int resolver_error(int error)
{
    switch (error) {
    case (int)SCE_NET_ERROR_RESOLVER_EPACKET:
        return (int)SCE_HTTP_ERROR_RESOLVER_EPACKET;
    case (int)SCE_NET_ERROR_RESOLVER_ENODNS:
        return (int)SCE_HTTP_ERROR_RESOLVER_ENODNS;
    case (int)SCE_NET_ERROR_RESOLVER_ETIMEDOUT:
        return (int)SCE_HTTP_ERROR_RESOLVER_ETIMEDOUT;
    case (int)SCE_NET_ERROR_RESOLVER_ENOSUPPORT:
        return (int)SCE_HTTP_ERROR_RESOLVER_ENOSUPPORT;
    case (int)SCE_NET_ERROR_RESOLVER_EFORMAT:
        return (int)SCE_HTTP_ERROR_RESOLVER_EFORMAT;
    case (int)SCE_NET_ERROR_RESOLVER_ESERVERFAILURE:
        return (int)SCE_HTTP_ERROR_RESOLVER_ESERVERFAILURE;
    case (int)SCE_NET_ERROR_RESOLVER_ENOHOST:
        return (int)SCE_HTTP_ERROR_RESOLVER_ENOHOST;
    case (int)SCE_NET_ERROR_RESOLVER_ENOTIMPLEMENTED:
        return (int)SCE_HTTP_ERROR_RESOLVER_ENOTIMPLEMENTED;
    case (int)SCE_NET_ERROR_RESOLVER_ESERVERREFUSED:
        return (int)SCE_HTTP_ERROR_RESOLVER_ESERVERREFUSED;
    case (int)SCE_NET_ERROR_RESOLVER_ENORECORD:
        return (int)SCE_HTTP_ERROR_RESOLVER_ENORECORD;
    default:
        return (int)SCE_HTTP_ERROR_NETWORK;
    }
}

static int resolve(VhTransport *transport, const VhOpen *open, const char *host, SceNetInAddr *address)
{
    if (host[0] == '[')
        return (int)SCE_HTTP_ERROR_RESOLVER_ENOSUPPORT;
    if (sceNetInetPton(SCE_NET_AF_INET, host, address) == 1)
        return 0;
    int resolver = sceNetResolverCreate("vh_resolver", NULL, 0);
    if (resolver < 0)
        return network_error(transport, resolver);
    transport->resolver = resolver;
    int result = transport->aborted ? (int)SCE_HTTP_ERROR_ABORTED
                                    : sceNetResolverStartNtoa(resolver, host, address,
                                                              (int)open->resolve_timeout_us, open->resolve_retry, 0);
    transport->resolver = -1;
    sceNetResolverDestroy(resolver);
    if (result < 0)
        return transport->aborted ? (int)SCE_HTTP_ERROR_ABORTED : resolver_error(result);
    return 0;
}

#define VH_SO_PRIVATE_40000 0x40000

static void set_option(int socket, int level, int name, int value)
{
    sceNetSetsockopt(socket, level, name, &value, sizeof(value));
}

/* Waits for a non-blocking connect, in slices so an abort is seen; 0 or an error */
static int wait_connected(VhTransport *transport, unsigned int timeout_us)
{
    SceNetEpollEvent event;
    int epoll = sceNetEpollCreate("vh_epoll", 0);
    if (epoll < 0)
        return network_error(transport, epoll);
    memset(&event, 0, sizeof(event));
    event.events = SCE_NET_EPOLLOUT | SCE_NET_EPOLLERR | SCE_NET_EPOLLHUP;
    event.data.fd = transport->socket;
    int result = sceNetEpollControl(epoll, SCE_NET_EPOLL_CTL_ADD, transport->socket, &event);
    for (unsigned int waited = 0; result >= 0;) {
        if (transport->aborted) {
            result = (int)SCE_HTTP_ERROR_ABORTED;
            break;
        }
        if (timeout_us != 0 && waited >= timeout_us) {
            result = (int)SCE_HTTP_ERROR_TIMEOUT;
            break;
        }
        int ready = sceNetEpollWait(epoll, &event, 1, (int)VH_CONNECT_SLICE);
        if (ready > 0) {
            result = 0;
            break;
        }
        if (ready < 0 && ready != (int)SCE_NET_ERROR_EINTR)
            result = ready;
        waited += VH_CONNECT_SLICE;
    }
    sceNetEpollDestroy(epoll);
    if (result < 0 && result != (int)SCE_HTTP_ERROR_ABORTED && result != (int)SCE_HTTP_ERROR_TIMEOUT)
        return network_error(transport, result);
    if (result < 0)
        return result;
    int error = 0;
    unsigned int size = sizeof(error);
    if (sceNetGetsockopt(transport->socket, SCE_NET_SOL_SOCKET, SCE_NET_SO_ERROR, &error, &size) < 0 || error != 0) {
        transport->error_number = error;
        return transport->aborted ? (int)SCE_HTTP_ERROR_ABORTED : (int)SCE_HTTP_ERROR_NETWORK;
    }
    return 0;
}

int vh_transport_connect(VhTransport *transport, const VhOpen *open, int *ssl_error, unsigned int *ssl_detail)
{
    SceNetInAddr address;
    SceNetSockaddrIn server;

    *ssl_error = 0;
    *ssl_detail = 0;
    /* The proxy, when there is one */
    const char *host = open->proxy_host != NULL ? open->proxy_host : open->host;
    unsigned short port = open->proxy_host != NULL ? open->proxy_port : open->port;
    VITALS_VERBOSE("resolve %s", host);
    int result = resolve(transport, open, host, &address);
    VITALS_VERBOSE("resolved %s rc=%08X", host, (unsigned int)result);
    if (result < 0)
        return result;
    int socket = sceNetSocket("vh_socket", SCE_NET_AF_INET, SCE_NET_SOCK_STREAM, 0);
    if (socket < 0)
        return network_error(transport, socket);
    transport->socket = socket;
    if (transport->aborted)
        return (int)SCE_HTTP_ERROR_ABORTED;

    set_option(socket, SCE_NET_SOL_SOCKET, SCE_NET_SO_NBIO, 1);
    /* A socket option the SDK doesn't name, which Sony's sets on every socket it opens: 8, or 0 when
     * bit 0 of its private option 14 is set. It is set here only once something set option 14, so
     * connections otherwise keep the system's value, as vitals-http always had them. Sony's fails
     * the connection when it can't be set; it is only logged here */
    if (open->option14_set) {
        int value = (open->option14 & 1u) != 0 ? 0 : 8;
        int set = sceNetSetsockopt(socket, SCE_NET_SOL_SOCKET, VH_SO_PRIVATE_40000, &value, sizeof(value));
        if (set < 0)
            VITALS_VERBOSE("socket option 0x40000=%d refused rc=%08X", value, (unsigned int)set);
    }
    memset(&server, 0, sizeof(server));
    server.sin_len = sizeof(server);
    server.sin_family = SCE_NET_AF_INET;
    server.sin_port = sceNetHtons(port);
    server.sin_addr = address;
    result = sceNetConnect(socket, (const SceNetSockaddr *)&server, sizeof(server));
    if (result == (int)SCE_NET_ERROR_EINPROGRESS)
        result = wait_connected(transport, open->connect_timeout_us);
    else if (result < 0)
        result = network_error(transport, result);
    VITALS_VERBOSE("connected %s:%u rc=%08X", host, (unsigned int)port, (unsigned int)result);
    if (result < 0)
        return result;
    set_option(socket, SCE_NET_SOL_SOCKET, SCE_NET_SO_NBIO, 0);
    set_option(socket, SCE_NET_SOL_SOCKET, SCE_NET_SO_SNDTIMEO, (int)open->send_timeout_us);
    set_option(socket, SCE_NET_SOL_SOCKET, SCE_NET_SO_RCVTIMEO, (int)open->recv_timeout_us);
    set_option(socket, SCE_NET_IPPROTO_TCP, SCE_NET_TCP_NODELAY, 1);
    if (open->https && open->proxy_host != NULL) {
        result = vh_proxy_tunnel(transport, open, ssl_error, ssl_detail);
        if (result < 0)
            return result;
    }
    if (open->https) {
        VITALS_VERBOSE("tls start %s options=%03X stack left=%u", open->host, (unsigned int)open->https_options,
                       vh_platform_stack_left());
        return vh_tls_start(&transport->tls, transport, open, ssl_error, ssl_detail);
    }
    return 0;
}

int vh_transport_raw_send(VhTransport *transport, const void *data, size_t size)
{
    for (;;) {
        int sent = sceNetSend(transport->socket, data, size > 0x40000000u ? 0x40000000u : (unsigned int)size, 0);
        if (sent >= 0)
            return transport->aborted ? (int)SCE_HTTP_ERROR_ABORTED : sent;
        if (sent != (int)SCE_NET_ERROR_EINTR || transport->aborted)
            return network_error(transport, sent);
    }
}

int vh_transport_raw_recv(VhTransport *transport, void *data, size_t size)
{
    for (;;) {
        int received = sceNetRecv(transport->socket, data, size > 0x40000000u ? 0x40000000u : (unsigned int)size, 0);
        if (received >= 0)
            return transport->aborted ? (int)SCE_HTTP_ERROR_ABORTED : received;
        if (received != (int)SCE_NET_ERROR_EINTR || transport->aborted)
            return network_error(transport, received);
    }
}

int vh_transport_send(VhTransport *transport, const void *data, size_t size)
{
    if (transport->tls != NULL)
        return vh_tls_send(transport->tls, data, size);
    const unsigned char *at = data;
    while (size > 0) {
        int sent = vh_transport_raw_send(transport, at, size);
        if (sent < 0)
            return sent;
        at += sent;
        size -= (size_t)sent;
    }
    return 0;
}

int vh_transport_recv(VhTransport *transport, void *data, size_t size)
{
    if (transport->tls != NULL)
        return vh_tls_recv(transport->tls, data, size);
    return vh_transport_raw_recv(transport, data, size);
}

void vh_transport_abort(VhTransport *transport)
{
    transport->aborted = 1;
    int resolver = transport->resolver, socket = transport->socket;
    if (resolver >= 0)
        sceNetResolverAbort(resolver, 0);
    if (socket >= 0)
        sceNetSocketAbort(socket, 0);
}

int vh_transport_aborted(VhTransport *transport)
{
    return transport->aborted;
}

#ifdef VITALS_VITA3K
#include <psp2/io/fcntl.h>

/* Vita3K loads libssl from vs0, where its installer puts vitals-ssl in place of Sony's: vitals' when
 * the file is a fake-signed SELF (0x00C0 at offset 8), as vitals' builds are and Sony's never are */
static int vita3k_vitals_module(const char *path)
{
    unsigned char header[10];
    SceUID fd = sceIoOpen(path, SCE_O_RDONLY, 0);
    if (fd < 0)
        return 0;
    int got = sceIoRead(fd, header, sizeof(header));
    sceIoClose(fd);
    return got == (int)sizeof(header) && header[0] == 'S' && header[1] == 'C' && header[2] == 'E' && header[8] == 0xC0 &&
           header[9] == 0x00;
}
#endif

/* Whether that libssl finds its roots by name; until it's found, taken for one that can't, as the
 * lookup by number is in all of them */
static int g_roots_by_name;

/* The process's SceLibSsl, by where it was loaded from: vitals-ssl's place, or Sony's (the kernel
 * plugin keeps Sony's while the Options' tls.off is there); in Vita3K, by the file itself. Looked
 * for once, at the first https connection, which needs libssl loaded; until it's found it's taken
 * for Sony's, whose functions vitals-ssl has too, never the other way round */
int vh_platform_vitals_ssl(void)
{
    static int found;
    if (found != 0)
        return found > 0;
    VITALS_VERBOSE("libssl lookup stack left=%u", vh_platform_stack_left());
    SceUID modules[128];
    SceSize count = sizeof(modules) / sizeof(modules[0]);
    if (sceKernelGetModuleList(0xFF, modules, &count) < 0)
        return 0;
    for (SceSize i = 0; i < count; ++i) {
        SceKernelModuleInfo info;
        memset(&info, 0, sizeof(info));
        info.size = sizeof(info);
        if (sceKernelGetModuleInfo(modules[i], &info) < 0 || strcmp(info.module_name, "SceLibSsl") != 0)
            continue;
        /* ux0:data/vitals/system/libssl.suprx, however the device is written */
        info.path[sizeof(info.path) - 1] = '\0';
#ifdef VITALS_VITA3K
        found = vita3k_vitals_module(info.path) ? 1 : -1;
#else
        found = strstr(info.path, "data/vitals/system/libssl.suprx") != NULL ? 1 : -1;
#endif
        /* Sony's got the lookup by name in 3.65, and its code grew: 0x635f4 bytes on 3.60 and 3.61,
         * 0x63634 on 3.63, 0x63ca4 or more since */
        g_roots_by_name = found > 0 || info.segments[0].memsz >= 0x63ca4;
        VITALS_LOG("libssl %s: %s", found > 0 ? "vitals-ssl" : "Sony's", info.path);
        return found > 0;
    }
    return 0;
}

int vh_platform_sony_roots_by_name(void)
{
    (void)vh_platform_vitals_ssl();
    return g_roots_by_name;
}

int vh_transport_errno(VhTransport *transport)
{
    return transport->error_number;
}

const char *vh_transport_cipher(const VhTransport *transport)
{
    return transport->tls != NULL ? vh_tls_cipher(transport->tls) : "";
}

const char *vh_transport_protocol(const VhTransport *transport)
{
    return transport->tls != NULL ? vh_tls_protocol(transport->tls) : "";
}

int vh_transport_socket(const VhTransport *transport)
{
    return transport != NULL ? transport->socket : -1;
}

void vh_transport_close(VhTransport *transport)
{
    vh_tls_close(transport->tls);
    if (transport->socket >= 0)
        sceNetSocketClose(transport->socket);
    vh_free(transport);
}
