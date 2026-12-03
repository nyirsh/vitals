#ifndef VITALS_IDLE_LIST_H
#define VITALS_IDLE_LIST_H

#include <stddef.h>
#include <stdint.h>

/* The connections both consoles' libhttp keep open for reuse (keep-alive): a list, newest first, of
 * each one's server and the console's handle for it. A kept connection is only given back for the
 * same server, compared whole:
 * - host, without case, and port;
 * - kind: what else the connection was opened with that the next request must have too (https, a
 *   proxy, a socket option), as each console packs it;
 * - tags: values compared as they are, such as the TLS options and SSL callback a connection
 *   checked its server's certificate with, so that one made under looser checks is never reused
 *   by a request asking for stricter ones (0 for those a console doesn't use).
 * owner is what the connection still counts for (the PS3's transaction whose response ended on
 * it), or NULL. Nothing here locks: every call is made under the caller's own lock */

#define VITALS_IDLE_TAGS 3

typedef struct VitalsIdleServer {
	const char *host;
	unsigned port, kind;
	uintptr_t tags[VITALS_IDLE_TAGS];
} VitalsIdleServer;

typedef struct VitalsIdle {
	struct VitalsIdle *next;
	unsigned port, kind;
	uintptr_t tags[VITALS_IDLE_TAGS];
	void *handle;
	int fd;
	const void *owner;
	/* The host's name, NUL-terminated, in the same allocation */
	char host[];
} VitalsIdle;

typedef struct VitalsIdleList {
	VitalsIdle *first;
	/* The console's memory: zeroed, and its free */
	void *(*alloc)(size_t size);
	void (*release)(void *memory);
} VitalsIdleList;

#ifdef __cplusplus
extern "C" {
#endif

/* Host names compared without case, as the list compares them */
int vitals_idle_same_host(const char *a, const char *b);
/* Whether an entry is for that server: host, port, kind and tags */
int vitals_idle_matches(const VitalsIdle *idle, const VitalsIdleServer *server);
/* How many are kept: all of them (host NULL), or those to a host and port, whatever their kind */
unsigned vitals_idle_count(const VitalsIdleList *list, const char *host, unsigned port);
/* Kept as the newest: 0, or -1 without memory, when nothing is kept and the handle stays the caller's */
int vitals_idle_add(VitalsIdleList *list, const VitalsIdleServer *server, void *handle, int fd, const void *owner);
/* The newest kept for that server, taken out of the list: 1 with its handle and fd, 0 with none */
int vitals_idle_take(VitalsIdleList *list, const VitalsIdleServer *server, void **handle, int *fd);
/* Any kept one whose kind has a bit of mask (a console's https bit, to close them all once what
 * their servers' certificates were checked against has changed), taken out of the list: 1 with its
 * handle and fd (either may be NULL), 0 with none left */
int vitals_idle_take_kind(VitalsIdleList *list, unsigned mask, void **handle, int *fd);
/* The entry at *at taken out of the list: its handle and fd (either may be NULL) */
void vitals_idle_remove(VitalsIdleList *list, VitalsIdle **at, void **handle, int *fd);
/* Where the oldest is, of all of them (host NULL) or of those to a host and port: NULL with none */
VitalsIdle **vitals_idle_oldest(VitalsIdleList *list, const char *host, unsigned port);

#ifdef __cplusplus
}
#endif

#endif
