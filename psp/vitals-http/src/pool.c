/* The memory of the PSP's vitals-http (vh.h): one block of the user partition from sceHttpInit to
 * sceHttpEnd, the size the app asked for and room for TLS on top (Sony's TLS had the libssl pool the
 * app gave sceSslInit; this one's is here), handed out first-fit from a list of free pieces in
 * address order, merged with their neighbours as they're freed. Mbed TLS's memory comes from it too
 * (vh_crypto_calloc) */

#include "vh.h"

#include <pspkernel.h>
#include <pspsysmem.h>
#include <string.h>

/* What TLS needs beyond the app's pool: a connection's records (16 KiB in, 4 KiB out), its
 * handshake and the server's certificates, and the CA store's index */
#define TLS_ROOM (256u * 1024u)
#define ALIGN 8u

/* Every piece starts with its size (header included); a free one also links to the next free one */
typedef struct Piece {
	uint32_t size;
	uint32_t free;
	struct Piece *next;
	uint32_t pad;
} Piece;
#define HEADER sizeof(Piece)

static SceUID block = -1;
static unsigned char *base;
static uint32_t total, used, peak;
static Piece *free_list;
static SceUID pool_lock = -1, object_lock = -1;

int vh_lock_init(void)
{
	if (pool_lock < 0)
		pool_lock = sceKernelCreateSema("vitals http pool", 0, 1, 1, NULL);
	if (object_lock < 0)
		object_lock = sceKernelCreateSema("vitals http", 0, 1, 1, NULL);
	return pool_lock < 0 ? pool_lock : object_lock < 0 ? object_lock : 0;
}

void vh_lock_term(void)
{
	/* Kept for the module's life: another thread may still be on its way out of a call */
}

void vh_lock(void)
{
	sceKernelWaitSema(object_lock, 1, NULL);
}

void vh_unlock(void)
{
	sceKernelSignalSema(object_lock, 1);
}

int vh_pool_init(unsigned int app_pool_size)
{
	uint32_t size = ((uint32_t)app_pool_size + TLS_ROOM + 4095u) & ~4095u;
	block = sceKernelAllocPartitionMemory(2, "vitals http", PSP_SMEM_Low, size, NULL);
	if (block < 0) {
		VH_LOG("pool of %u bytes: 0x%08X", (unsigned)size, (unsigned)block);
		block = -1;
		return VH_ERROR_OUT_OF_MEMORY;
	}
	base = sceKernelGetBlockHeadAddr(block);
	total = size;
	used = peak = 0;
	free_list = (Piece *)base;
	free_list->size = size;
	free_list->free = 1;
	free_list->next = NULL;
	VH_LOG("pool: %u bytes (the app's %u and %u for TLS)", (unsigned)size, app_pool_size, TLS_ROOM);
	return 0;
}

void vh_pool_term(void)
{
	if (block >= 0)
		sceKernelFreePartitionMemory(block);
	block = -1;
	base = NULL;
	free_list = NULL;
	total = used = 0;
}

void vh_pool_stats(unsigned int *size, unsigned int *in_use, unsigned int *most)
{
	*size = total;
	*in_use = used;
	*most = peak;
}

void *vh_alloc(size_t size)
{
	if (size == 0)
		size = 1;
	if (size > total)
		return NULL;
	uint32_t need = ((uint32_t)size + HEADER + ALIGN - 1) & ~(ALIGN - 1);
	sceKernelWaitSema(pool_lock, 1, NULL);
	Piece **link = &free_list, *piece;
	for (piece = free_list; piece != NULL && piece->size < need; piece = piece->next)
		link = &piece->next;
	void *result = NULL;
	if (piece != NULL) {
		if (piece->size - need >= HEADER + 16) {
			/* The rest stays free, in the same place in the list */
			Piece *rest = (Piece *)((unsigned char *)piece + need);
			rest->size = piece->size - need;
			rest->free = 1;
			rest->next = piece->next;
			*link = rest;
			piece->size = need;
		} else
			*link = piece->next;
		piece->free = 0;
		piece->next = NULL;
		used += piece->size;
		if (used > peak)
			peak = used;
		result = (unsigned char *)piece + HEADER;
	}
	sceKernelSignalSema(pool_lock, 1);
	if (result == NULL)
		VH_LOG("pool: no %u bytes (%u of %u in use)", (unsigned)size, (unsigned)used, (unsigned)total);
	return result;
}

void *vh_calloc(size_t count, size_t size)
{
	if (size != 0 && count > (size_t)-1 / size)
		return NULL;
	void *pointer = vh_alloc(count * size);
	if (pointer != NULL)
		memset(pointer, 0, count * size);
	return pointer;
}

void vh_free(void *pointer)
{
	if (pointer == NULL)
		return;
	Piece *piece = (Piece *)((unsigned char *)pointer - HEADER);
	sceKernelWaitSema(pool_lock, 1, NULL);
	if (piece->free || (unsigned char *)piece < base || (unsigned char *)piece >= base + total) {
		sceKernelSignalSema(pool_lock, 1);
		VH_LOG("pool: bad free of %p", pointer);
		return;
	}
	used -= piece->size;
	piece->free = 1;
	/* Into the list in address order, merged with the free piece after it and before it */
	Piece *before = NULL, *after = free_list;
	while (after != NULL && after < piece) {
		before = after;
		after = after->next;
	}
	piece->next = after;
	if (after != NULL && (unsigned char *)piece + piece->size == (unsigned char *)after) {
		piece->size += after->size;
		piece->next = after->next;
	}
	if (before != NULL) {
		before->next = piece;
		if ((unsigned char *)before + before->size == (unsigned char *)piece) {
			before->size += piece->size;
			before->next = piece->next;
		}
	} else
		free_list = piece;
	sceKernelSignalSema(pool_lock, 1);
}

char *vh_strndup(const char *text, size_t length)
{
	char *copy = vh_alloc(length + 1);
	if (copy != NULL) {
		memcpy(copy, text, length);
		copy[length] = '\0';
	}
	return copy;
}

char *vh_strdup(const char *text)
{
	return vh_strndup(text, strlen(text));
}

/* Mbed TLS's (crypto/psa_user_config.h) */
void *vh_crypto_calloc(size_t count, size_t size)
{
	return vh_calloc(count, size);
}

void vh_crypto_free(void *pointer)
{
	vh_free(pointer);
}

/* The C library's, for the shared code that allocates with them (the CA index): the pool, as a
 * module has no heap of its own */
void *malloc(size_t size)
{
	return vh_alloc(size);
}

void *calloc(size_t count, size_t size)
{
	return vh_calloc(count, size);
}

void free(void *pointer)
{
	vh_free(pointer);
}

void *realloc(void *pointer, size_t size)
{
	if (pointer == NULL)
		return vh_alloc(size);
	Piece *piece = (Piece *)((unsigned char *)pointer - HEADER);
	size_t have = piece->size - HEADER;
	if (size <= have)
		return pointer;
	void *grown = vh_alloc(size);
	if (grown != NULL) {
		memcpy(grown, pointer, have);
		vh_free(pointer);
	}
	return grown;
}

/* newlib's reentrant ones, which its stdio calls itself: the pool too, so no sbrk heap is made */
struct _reent;
void *_malloc_r(struct _reent *reent, size_t size)
{
	(void)reent;
	return malloc(size);
}

void *_calloc_r(struct _reent *reent, size_t count, size_t size)
{
	(void)reent;
	return calloc(count, size);
}

void _free_r(struct _reent *reent, void *pointer)
{
	(void)reent;
	free(pointer);
}

void *_realloc_r(struct _reent *reent, void *pointer, size_t size)
{
	(void)reent;
	return realloc(pointer, size);
}
