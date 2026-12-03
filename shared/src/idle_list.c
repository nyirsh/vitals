/* The connections kept for reuse (vitals/idle_list.h) */
#include "vitals/idle_list.h"

#include <string.h>

static unsigned char lower(unsigned char c)
{
	return c >= 'A' && c <= 'Z' ? (unsigned char)(c + ('a' - 'A')) : c;
}

int vitals_idle_same_host(const char *a, const char *b)
{
	for (; *a != '\0' && *b != '\0'; ++a, ++b)
		if (lower((unsigned char)*a) != lower((unsigned char)*b))
			return 0;
	return *a == *b;
}

int vitals_idle_matches(const VitalsIdle *idle, const VitalsIdleServer *server)
{
	return idle->port == server->port && idle->kind == server->kind &&
	       memcmp(idle->tags, server->tags, sizeof(idle->tags)) == 0 && vitals_idle_same_host(idle->host, server->host);
}

unsigned vitals_idle_count(const VitalsIdleList *list, const char *host, unsigned port)
{
	unsigned count = 0;
	for (const VitalsIdle *idle = list->first; idle != NULL; idle = idle->next)
		count += host == NULL || (idle->port == port && vitals_idle_same_host(idle->host, host));
	return count;
}

int vitals_idle_add(VitalsIdleList *list, const VitalsIdleServer *server, void *handle, int fd, const void *owner)
{
	size_t length = strlen(server->host);
	VitalsIdle *idle = list->alloc(sizeof(*idle) + length + 1);
	if (idle == NULL)
		return -1;
	memcpy(idle->host, server->host, length + 1);
	idle->port = server->port;
	idle->kind = server->kind;
	memcpy(idle->tags, server->tags, sizeof(idle->tags));
	idle->handle = handle;
	idle->fd = fd;
	idle->owner = owner;
	idle->next = list->first;
	list->first = idle;
	return 0;
}

void vitals_idle_remove(VitalsIdleList *list, VitalsIdle **at, void **handle, int *fd)
{
	VitalsIdle *idle = *at;
	*at = idle->next;
	if (handle != NULL)
		*handle = idle->handle;
	if (fd != NULL)
		*fd = idle->fd;
	list->release(idle);
}

int vitals_idle_take(VitalsIdleList *list, const VitalsIdleServer *server, void **handle, int *fd)
{
	for (VitalsIdle **at = &list->first; *at != NULL; at = &(*at)->next)
		if (vitals_idle_matches(*at, server)) {
			vitals_idle_remove(list, at, handle, fd);
			return 1;
		}
	return 0;
}

int vitals_idle_take_kind(VitalsIdleList *list, unsigned mask, void **handle, int *fd)
{
	for (VitalsIdle **at = &list->first; *at != NULL; at = &(*at)->next)
		if (((*at)->kind & mask) != 0) {
			vitals_idle_remove(list, at, handle, fd);
			return 1;
		}
	return 0;
}

VitalsIdle **vitals_idle_oldest(VitalsIdleList *list, const char *host, unsigned port)
{
	VitalsIdle **oldest = NULL;
	for (VitalsIdle **at = &list->first; *at != NULL; at = &(*at)->next)
		if (host == NULL || ((*at)->port == port && vitals_idle_same_host((*at)->host, host)))
			oldest = at;
	return oldest;
}
