/* The memory of the PSP's vitals-http (vh.h): pieces of the user partition taken as they're needed,
 * from sceHttpInit to sceHttpEnd, up to the size the app asked for and a little room on top; each
 * handed out first-fit from its own list of free pieces in address order, merged with their
 * neighbours as they're freed, and given back once nothing in it is used. Sony's libhttp takes the
 * app's whole pool at once; this library uses a few KB of it, and the XMB's browser has too little
 * memory left to load its keyboard when the rest is held. TLS's memory is libssl's own pool, the one
 * the app gives sceSslInit, as with Sony's libhttp */

#include "vh.h"

#include <pspkernel.h>
#include <pspsysmem.h>
#include <string.h>

/* Room beyond the app's pool, for what this library keeps that Sony's didn't */
#define ROOM (32u * 1024u)
#define ALIGN 8u

/* Every piece starts with its size (header included); a free one also links to the next free one */
typedef struct Piece {
	uint32_t size;
	uint32_t free;
	struct Piece *next;
	uint32_t pad;
} Piece;
#define HEADER sizeof(Piece)

/* What one piece of the partition is at least: a small session fits the first */
#define CHUNK_MIN (16u * 1024u)
#define CHUNK_MAX 16

typedef struct {
	SceUID block;
	unsigned char *base;
	uint32_t size, used;
	Piece *free_list;
} Chunk;

static Chunk chunks[CHUNK_MAX];
static unsigned int chunk_count;
/* The most all pieces may hold, what they hold now, what's in use and the most that was */
static uint32_t limit, total, used, peak;
static int ready;
/* Under the lock: what log_changes reports */
static int grow_error;
static unsigned int grown, shrunk;
static SceUID pool_lock = -1, object_lock = -1;

/* The app's own allocator (sceHttpSetMallocFunction), which serves in the pool's place, as Sony's */
static void *(*app_allocate)(SceSize size);
static void (*app_release)(void *pointer);

void vh_pool_set_functions(void *allocate, void *release)
{
	int both = allocate != NULL && release != NULL;
	app_allocate = both ? (void *(*)(SceSize))allocate : NULL;
	app_release = both ? (void (*)(void *))release : NULL;
}

int vh_pool_is_app(void)
{
	return app_allocate != NULL;
}

static Chunk *chunk_of(const void *pointer)
{
	for (unsigned int i = 0; i < chunk_count; ++i)
		if ((const unsigned char *)pointer >= chunks[i].base && (const unsigned char *)pointer < chunks[i].base + chunks[i].size)
			return &chunks[i];
	return NULL;
}

static int in_pool(const void *pointer)
{
	return chunk_of(pointer) != NULL;
}

/* A new piece of the partition for at least need bytes: NULL past the limit or without memory */
static Chunk *grow(uint32_t need)
{
	uint32_t size = need > CHUNK_MIN ? (need + 4095u) & ~4095u : CHUNK_MIN;
	if (chunk_count == CHUNK_MAX || total + size > limit)
		return NULL;
	SceUID block = sceKernelAllocPartitionMemory(2, "vitals http", PSP_SMEM_Low, size, NULL);
	if (block < 0) {
		grow_error = block;
		return NULL;
	}
	Chunk *chunk = &chunks[chunk_count++];
	chunk->block = block;
	chunk->base = sceKernelGetBlockHeadAddr(block);
	chunk->size = size;
	chunk->used = 0;
	chunk->free_list = (Piece *)chunk->base;
	chunk->free_list->size = size;
	chunk->free_list->free = 1;
	chunk->free_list->next = NULL;
	total += size;
	++grown;
	return chunk;
}

/* A piece with nothing in use goes back to the partition */
static void shrink(Chunk *chunk)
{
	sceKernelFreePartitionMemory(chunk->block);
	total -= chunk->size;
	*chunk = chunks[--chunk_count];
	++shrunk;
}

/* What the pool did under its lock, logged after (a log line may itself take memory) */
static void log_changes(void)
{
	if (grow_error < 0)
		VH_LOG("pool: no more of the partition: 0x%08X (%u held)", (unsigned)grow_error, (unsigned)total);
	if (grown != 0 || shrunk != 0)
		VH_VERBOSE("pool: %u held (%u pieces), %u in use", (unsigned)total, chunk_count, (unsigned)used);
	grow_error = 0;
	grown = shrunk = 0;
}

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
	if (app_allocate != NULL) {
		VH_LOG("pool: the app's allocator");
		return 0;
	}
	limit = ((uint32_t)app_pool_size + ROOM + 4095u) & ~4095u;
	total = used = peak = 0;
	chunk_count = 0;
	ready = 1;
	/* The first piece now, as Sony's takes its pool: a sceHttpInit with no memory fails */
	sceKernelWaitSema(pool_lock, 1, NULL);
	Chunk *first = grow(CHUNK_MIN);
	sceKernelSignalSema(pool_lock, 1);
	log_changes();
	if (first == NULL) {
		ready = 0;
		return VH_ERROR_OUT_OF_MEMORY;
	}
	VH_LOG("pool: up to %u bytes (the app's %u and %u more), taken as used", (unsigned)limit, app_pool_size, ROOM);
	return 0;
}

void vh_pool_term(void)
{
	while (chunk_count > 0)
		shrink(&chunks[chunk_count - 1]);
	ready = 0;
	total = used = limit = 0;
}

void vh_pool_stats(unsigned int *size, unsigned int *in_use, unsigned int *most)
{
	*size = limit;
	*in_use = used;
	*most = peak;
}

void *vh_alloc(size_t size)
{
	if (size == 0)
		size = 1;
	if (app_allocate != NULL) {
		void *pointer = app_allocate((SceSize)size);
		if (pointer == NULL)
			VH_LOG("pool: the app's allocator has no %u bytes", (unsigned)size);
		return pointer;
	}
	if (!ready || size > limit)
		return NULL;
	uint32_t need = ((uint32_t)size + HEADER + ALIGN - 1) & ~(ALIGN - 1);
	sceKernelWaitSema(pool_lock, 1, NULL);
	Chunk *chunk = NULL;
	Piece **link = NULL, *piece = NULL;
	for (unsigned int c = 0; c <= chunk_count && piece == NULL; ++c) {
		/* None has room: a new one */
		if (c == chunk_count && grow(need) == NULL)
			break;
		chunk = &chunks[c];
		link = &chunk->free_list;
		for (piece = chunk->free_list; piece != NULL && piece->size < need; piece = piece->next)
			link = &piece->next;
	}
	void *result = NULL;
	if (piece != NULL) {
		if (piece->size - need >= HEADER + 16) {
			/* The rest stays free, in the same place in the list */
			Piece *rest = (Piece *)((unsigned char *)piece + need);
			rest->size = piece->size - need;
			rest->free = 1;
			rest->next = piece->next;
			piece->size = need;
			*link = rest;
		} else
			*link = piece->next;
		piece->free = 0;
		piece->next = NULL;
		chunk->used += piece->size;
		used += piece->size;
		if (used > peak)
			peak = used;
		result = (unsigned char *)piece + HEADER;
	}
	sceKernelSignalSema(pool_lock, 1);
	log_changes();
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
	/* The app's, from its allocator */
	if (!in_pool(pointer) && app_release != NULL) {
		app_release(pointer);
		return;
	}
	Piece *piece = (Piece *)((unsigned char *)pointer - HEADER);
	sceKernelWaitSema(pool_lock, 1, NULL);
	Chunk *chunk = chunk_of(piece);
	if (chunk == NULL || piece->free) {
		sceKernelSignalSema(pool_lock, 1);
		VH_LOG("pool: bad free of %p", pointer);
		return;
	}
	used -= piece->size;
	chunk->used -= piece->size;
	piece->free = 1;
	/* Into the list in address order, merged with the free piece after it and before it */
	Piece *before = NULL, *after = chunk->free_list;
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
		chunk->free_list = piece;
	/* Empty: back to the partition, all but the first piece, which a session keeps using */
	if (chunk->used == 0 && chunk != &chunks[0])
		shrink(chunk);
	sceKernelSignalSema(pool_lock, 1);
	if (shrunk != 0)
		log_changes();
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

/* The C library's: the pool, as a module has no heap of its own */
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
