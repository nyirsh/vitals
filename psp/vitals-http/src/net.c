/* The PSP's vitals-http over the network (vh.h): names through sceNetResolver, TCP through
 * sceNetInet, the connect within its timeout (non-blocking, then polled), sends and receives with the
 * socket's own timeouts, and an abort from another thread that shuts the socket down */

#include "vh.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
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

/* As Sony's libhttp: a resolver of its own for each lookup, with the caller's timeout and tries.
 * sceNetResolverStartNtoA's timeout is in microseconds, as Sony's libhttp passes it (the SDK's
 * header says seconds): a few microseconds' timeout left a lookup whose answer was lost waiting
 * for good */
static int resolve(VhSocket *socket, const char *host, struct in_addr *address, unsigned int timeout_us, int retry)
{
	if (sceNetInetInetAton(host, address) != 0)
		return 0;
	if (timeout_us == 0)
		timeout_us = 1000000u;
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
	VH_VERBOSE("resolving %s (resolver %d, %u ms, %d tries)", host, resolver, timeout_us / 1000u, retry);
	rc = aborted ? VH_ERROR_ABORTED : sceNetResolverStartNtoA(resolver, host, address, timeout_us, retry);
	vh_lock();
	socket->resolving = 0;
	vh_unlock();
	sceNetResolverDelete(resolver);
	unsigned int ms = (unsigned)((vh_clock_us() - started) / 1000u);
	if (socket->aborted)
		return VH_ERROR_ABORTED;
	if (rc < 0) {
		VH_LOG("resolving %s: 0x%08X, %u ms", host, (unsigned)rc, ms);
		/* The resolver's own errors are libhttp's (0x804360xx); anything else, no such host */
		return ((unsigned)rc & 0xffffff00u) == 0x80436000u ? rc : VH_ERROR_RESOLVER_ENOHOST;
	}
	VH_VERBOSE("resolved %s: %u.%u.%u.%u, %u ms", host, ((unsigned char *)address)[0], ((unsigned char *)address)[1],
	           ((unsigned char *)address)[2], ((unsigned char *)address)[3], ms);
	return 0;
}

int vh_net_connect(VhSocket *socket, const char *host, unsigned short port, unsigned int resolve_timeout_us,
                   int resolve_retry, unsigned int connect_timeout_us, int nodelay)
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
	/* sceHttpEnableNagle's, as Sony's libhttp passes it */
	if (nodelay && sceNetInetSetsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay)) < 0)
		VH_LOG("socket %d: no TCP_NODELAY (errno %d)", fd, sceNetInetGetErrno());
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

int vh_net_reusable(VhSocket *socket)
{
	if (socket->fd < 0)
		return 0;
	if (socket->send_timeout_us != 0)
		sceNetInetSetsockopt(socket->fd, SOL_SOCKET, SO_SNDTIMEO, &socket->send_timeout_us,
		                     sizeof(socket->send_timeout_us));
	if (socket->recv_timeout_us != 0)
		sceNetInetSetsockopt(socket->fd, SOL_SOCKET, SO_RCVTIMEO, &socket->recv_timeout_us,
		                     sizeof(socket->recv_timeout_us));
	SceNetInetPollfd poll = {socket->fd, SCE_NET_INET_POLLIN, 0};
	int rc = sceNetInetPoll(&poll, 1, 0);
	return rc == 0 || (rc > 0 && (poll.revents & (SCE_NET_INET_POLLIN | SCE_NET_INET_POLLERR | SCE_NET_INET_POLLHUP |
	                                              SCE_NET_INET_POLLNVAL)) == 0);
}

void vh_net_close(VhSocket *socket)
{
	if (socket->fd >= 0)
		sceNetInetClose(socket->fd);
	socket->fd = -1;
}
