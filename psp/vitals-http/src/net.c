/* The PSP's vitals-http over the network (vh.h): names through sceNetResolver (each lookup stopped
 * by a watch thread when its time is up), TCP through sceNetInet, the connect within its timeout
 * (non-blocking, then polled), sends and receives with the socket's own timeouts, and an abort from
 * another thread that shuts the socket down */

#include "vh.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pspkernel.h>
#include <pspnet_inet.h>
#include <pspnet_resolver.h>
#include <string.h>
#include <sys/socket.h>

/* sceNetInet's errno values (BSD's) */
#define NET_EAGAIN 11
#define NET_EINPROGRESS 119
#define NET_ETIMEDOUT 116

uint64_t vh_clock_us(void)
{
	return sceKernelGetSystemTimeWide();
}

/* The resolver doesn't always keep to its own timeout: on 6.61 a lookup asked for 2 s and one try
 * waited 53 s, until an abort stopped it. A thread of the lookup's own stops it the same way
 * (sceNetResolverStop) once the time the caller allowed is up, its timeout for each of its tries */
typedef struct ResolveWatch {
	SceUID done;
	int resolver;
	unsigned int seconds;
	volatile int stopped;
} ResolveWatch;

static int watch_entry(SceSize size, void *data)
{
	(void)size;
	ResolveWatch *watch = *(ResolveWatch **)data;
	SceUInt timeout = watch->seconds * 1000000u;
	if (sceKernelWaitSema(watch->done, 1, &timeout) < 0) {
		watch->stopped = 1;
		sceNetResolverStop(watch->resolver);
	}
	return 0;
}

/* sceNetResolverStartNtoA, stopped after `seconds` in all if it hasn't returned by then */
static int start_watched(int resolver, const char *host, struct in_addr *address, unsigned int timeout, int retry,
                         int *stopped)
{
	/* A second's grace past the resolver's own end, so that the watch only ends a lookup that hangs */
	ResolveWatch watch = {-1, resolver, timeout * (unsigned)retry + 1u, 0};
	ResolveWatch *pointer = &watch;
	*stopped = 0;
	watch.done = sceKernelCreateSema("vh_resolve", 0, 0, 1, NULL);
	int priority = sceKernelGetThreadCurrentPriority();
	SceUID thread = watch.done < 0 ? -1
	                               : sceKernelCreateThread("vh_resolve_watch", watch_entry,
	                                                       priority > 9 ? priority - 1 : 8, 0x2000,
	                                                       PSP_THREAD_ATTR_USER, NULL);
	if (thread >= 0 && sceKernelStartThread(thread, sizeof(pointer), &pointer) < 0) {
		sceKernelDeleteThread(thread);
		thread = -1;
	}
	if (thread < 0)
		VH_LOG("resolver watch not started: the lookup has only its own timeout");
	int rc = sceNetResolverStartNtoA(resolver, host, address, timeout, retry);
	if (thread >= 0) {
		sceKernelSignalSema(watch.done, 1);
		sceKernelWaitThreadEnd(thread, NULL);
		sceKernelDeleteThread(thread);
	}
	if (watch.done >= 0)
		sceKernelDeleteSema(watch.done);
	*stopped = watch.stopped;
	return rc;
}

/* As Sony's libhttp: a resolver of its own for each lookup, with the caller's timeout and tries */
static int resolve(VhSocket *socket, const char *host, struct in_addr *address, unsigned int timeout_us, int retry)
{
	if (sceNetInetInetAton(host, address) != 0)
		return 0;
	unsigned int seconds = timeout_us / 1000000u;
	if (seconds == 0)
		seconds = 1;
	if (retry < 1)
		retry = 1;
	unsigned char work[1024];
	int resolver = -1;
	int rc = sceNetResolverCreate(&resolver, work, sizeof(work));
	if (rc < 0) {
		VH_LOG("sceNetResolverCreate: 0x%08X", (unsigned)rc);
		return VH_ERROR_NETWORK;
	}
	/* Visible to vh_net_abort, which stops it (under the lock, so never after it's deleted) */
	vh_lock();
	socket->resolver = resolver;
	socket->resolving = 1;
	int aborted = socket->aborted;
	vh_unlock();
	uint64_t started = vh_clock_us();
	VH_VERBOSE("resolving %s (resolver %d, %u s, %d tries)", host, resolver, seconds, retry);
	int stopped = 0;
	rc = aborted ? VH_ERROR_ABORTED : start_watched(resolver, host, address, seconds, retry, &stopped);
	vh_lock();
	socket->resolving = 0;
	vh_unlock();
	sceNetResolverDelete(resolver);
	unsigned int ms = (unsigned)((vh_clock_us() - started) / 1000u);
	if (socket->aborted)
		return VH_ERROR_ABORTED;
	if (rc < 0) {
		VH_LOG("resolving %s: 0x%08X, %u ms%s", host, (unsigned)rc, ms,
		       stopped ? ", stopped: the resolver had overrun its time" : "");
		/* The resolver's own errors are libhttp's (0x804360xx); anything else, no such host */
		return ((unsigned)rc & 0xffffff00u) == 0x80436000u ? rc : VH_ERROR_RESOLVER_ENOHOST;
	}
	VH_VERBOSE("resolved %s: %u.%u.%u.%u, %u ms", host, ((unsigned char *)address)[0], ((unsigned char *)address)[1],
	           ((unsigned char *)address)[2], ((unsigned char *)address)[3], ms);
	return 0;
}

int vh_net_connect(VhSocket *socket, const char *host, unsigned short port, unsigned int resolve_timeout_us,
                   int resolve_retry, unsigned int connect_timeout_us)
{
	socket->fd = -1;
	socket->last_errno = 0;
	struct in_addr address;
	int rc = resolve(socket, host, &address, resolve_timeout_us, resolve_retry);
	if (rc < 0)
		return rc;
	if (socket->aborted)
		return VH_ERROR_ABORTED;
	int fd = sceNetInetSocket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		socket->last_errno = sceNetInetGetErrno();
		VH_LOG("socket: errno %d", socket->last_errno);
		return VH_ERROR_NETWORK;
	}
	socket->fd = fd;
	struct sockaddr_in server;
	memset(&server, 0, sizeof(server));
	server.sin_len = sizeof(server);
	server.sin_family = AF_INET;
	server.sin_port = htons(port);
	server.sin_addr = address;
	/* Non-blocking for the connect, so its timeout and an abort hold */
	int on = 1, off = 0;
	if (sceNetInetSetsockopt(fd, SOL_SOCKET, SO_NONBLOCK, &on, sizeof(on)) < 0)
		VH_LOG("socket %d: no non-blocking mode (errno %d): the connect blocks", fd, sceNetInetGetErrno());
	uint64_t connect_started = vh_clock_us();
	VH_VERBOSE("connecting to %s:%u (socket %d)", host, port, fd);
	rc = sceNetInetConnect(fd, (struct sockaddr *)&server, sizeof(server));
	if (rc < 0) {
		int error = sceNetInetGetErrno();
		if (error != NET_EINPROGRESS && error != NET_EAGAIN) {
			socket->last_errno = error;
			VH_LOG("connect to %s:%u: errno %d", host, port, error);
			return VH_ERROR_NETWORK;
		}
		uint64_t deadline = vh_clock_us() + (connect_timeout_us != 0 ? connect_timeout_us : 30000000u);
		for (;;) {
			if (socket->aborted)
				return VH_ERROR_ABORTED;
			SceNetInetPollfd poll = {fd, SCE_NET_INET_POLLOUT, 0};
			int ready = sceNetInetPoll(&poll, 1, 100);
			/* A poll that fails at once would spin: a pause, so other threads run */
			if (ready < 0)
				sceKernelDelayThread(10000);
			if (ready > 0) {
				int status = 0;
				socklen_t length = sizeof(status);
				sceNetInetGetsockopt(fd, SOL_SOCKET, SO_ERROR, &status, &length);
				if (status != 0) {
					socket->last_errno = status;
					VH_LOG("connect to %s:%u: errno %d", host, port, status);
					return VH_ERROR_NETWORK;
				}
				break;
			}
			if (vh_clock_us() > deadline) {
				socket->last_errno = NET_ETIMEDOUT;
				VH_LOG("connect to %s:%u: timed out", host, port);
				return VH_ERROR_TIMEOUT;
			}
		}
	}
	sceNetInetSetsockopt(fd, SOL_SOCKET, SO_NONBLOCK, &off, sizeof(off));
	if (socket->send_timeout_us != 0)
		sceNetInetSetsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &socket->send_timeout_us, sizeof(socket->send_timeout_us));
	if (socket->recv_timeout_us != 0)
		sceNetInetSetsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &socket->recv_timeout_us, sizeof(socket->recv_timeout_us));
	VH_VERBOSE("connected to %s:%u (socket %d), %u ms", host, port, fd,
	           (unsigned)((vh_clock_us() - connect_started) / 1000u));
	return 0;
}

static int failure(VhSocket *socket, const char *what)
{
	if (socket->aborted)
		return VH_ERROR_ABORTED;
	socket->last_errno = sceNetInetGetErrno();
	VH_LOG("%s on socket %d: errno %d", what, socket->fd, socket->last_errno);
	return socket->last_errno == NET_EAGAIN || socket->last_errno == NET_ETIMEDOUT ? VH_ERROR_TIMEOUT
	                                                                                : VH_ERROR_NETWORK;
}

int vh_net_send(VhSocket *socket, const void *data, size_t size)
{
	const unsigned char *at = data;
	while (size != 0) {
		if (socket->aborted)
			return VH_ERROR_ABORTED;
		int sent = (int)sceNetInetSend(socket->fd, at, size, 0);
		if (sent <= 0)
			return failure(socket, "send");
		at += sent;
		size -= (size_t)sent;
	}
	return 0;
}

int vh_net_recv(VhSocket *socket, void *data, size_t size)
{
	if (socket->aborted)
		return VH_ERROR_ABORTED;
	int received = (int)sceNetInetRecv(socket->fd, data, size, 0);
	if (received < 0)
		return failure(socket, "recv");
	return received;
}

/* Called under the lock (vh_sceHttpAbortRequest), as resolve() sets and clears the resolver */
void vh_net_abort(VhSocket *socket)
{
	socket->aborted = 1;
	if (socket->resolving)
		sceNetResolverStop(socket->resolver);
	if (socket->fd >= 0)
		sceNetInetShutdown(socket->fd, 2);
}

void vh_net_close(VhSocket *socket)
{
	if (socket->fd >= 0)
		sceNetInetClose(socket->fd);
	socket->fd = -1;
}
