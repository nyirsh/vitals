/* A PSP module's memory (vitals_psp.h): one block of a partition (the user one unless asked), handed out first-fit from
 * a list of free pieces in address order, merged with their neighbours as they're freed. The C
 * library's malloc and Mbed TLS's allocations (vitals_crypto_calloc) come from it too */

#include "vitals_psp.h"
#include "vitals/log.h"

#include <pspkernel.h>
#include <pspsysmem.h>
#include <string.h>

#define ALIGN 8u
/* The user partition */
#define PARTITION 2

/* Every piece starts with its size (header included); a free one also links to the next free one */
typedef struct Piece {
    uint32_t size;
    uint32_t free;
    struct Piece *next;
    uint32_t pad;
} Piece;
#define HEADER sizeof(Piece)

static SceUID g_block = -1;
static unsigned char *g_base;
static uint32_t g_total, g_used, g_peak;
static Piece *g_free_list;
static SceUID g_lock = -1;

static void lock(void)
{
    if (g_lock < 0)
        g_lock = sceKernelCreateSema("vitals pool", 0, 1, 1, NULL);
    sceKernelWaitSema(g_lock, 1, NULL);
}

static void unlock(void)
{
    sceKernelSignalSema(g_lock, 1);
}

int vitals_pool_create(const char *name, unsigned int size)
{
    return vitals_pool_create_in(PARTITION, name, size);
}

int vitals_pool_create_in(int partition, const char *name, unsigned int size)
{
    uint32_t rounded = ((uint32_t)size + 4095u) & ~4095u;
    lock();
    if (g_block >= 0) {
        unlock();
        return -1;
    }
    SceUID block = sceKernelAllocPartitionMemory(partition, name, PSP_SMEM_Low, rounded, NULL);
    if (block < 0) {
        unlock();
        return block;
    }
    g_block = block;
    g_base = sceKernelGetBlockHeadAddr(block);
    g_total = rounded;
    g_used = g_peak = 0;
    g_free_list = (Piece *)g_base;
    g_free_list->size = rounded;
    g_free_list->free = 1;
    g_free_list->next = NULL;
    unlock();
    return 0;
}

void vitals_pool_destroy(void)
{
    lock();
    if (g_block >= 0)
        sceKernelFreePartitionMemory(g_block);
    g_block = -1;
    g_base = NULL;
    g_free_list = NULL;
    g_total = g_used = g_peak = 0;
    unlock();
}

int vitals_pool_ready(void)
{
    return g_block >= 0;
}

void vitals_pool_stats(unsigned int *capacity, unsigned int *peak, unsigned int *used)
{
    lock();
    *capacity = g_total;
    *peak = g_peak;
    *used = g_used;
    unlock();
}

void *vitals_pool_alloc(size_t size)
{
    if (size == 0)
        size = 1;
    if (size > g_total)
        return NULL;
    uint32_t need = ((uint32_t)size + HEADER + ALIGN - 1) & ~(ALIGN - 1);
    lock();
    Piece **link = &g_free_list, *piece;
    for (piece = g_free_list; piece != NULL && piece->size < need; piece = piece->next)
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
        } else {
            *link = piece->next;
        }
        piece->free = 0;
        piece->next = NULL;
        g_used += piece->size;
        if (g_used > g_peak)
            g_peak = g_used;
        result = (unsigned char *)piece + HEADER;
    }
    uint32_t used = g_used, total = g_total;
    unlock();
    if (result == NULL)
        VITALS_LOG("pool: no %u bytes (%u of %u in use)", (unsigned int)size, (unsigned int)used, (unsigned int)total);
    (void)used, (void)total;
    return result;
}

void *vitals_pool_calloc(size_t count, size_t size)
{
    if (size != 0 && count > (size_t)-1 / size)
        return NULL;
    void *pointer = vitals_pool_alloc(count * size);
    if (pointer != NULL)
        memset(pointer, 0, count * size);
    return pointer;
}

void vitals_pool_free(void *pointer)
{
    if (pointer == NULL)
        return;
    Piece *piece = (Piece *)((unsigned char *)pointer - HEADER);
    lock();
    if (g_base == NULL || (unsigned char *)piece < g_base || (unsigned char *)piece >= g_base + g_total || piece->free) {
        unlock();
        VITALS_LOG("pool: bad free of %p", pointer);
        return;
    }
    g_used -= piece->size;
    piece->free = 1;
    /* Into the list in address order, merged with the free piece after it and before it */
    Piece *before = NULL, *after = g_free_list;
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
    } else {
        g_free_list = piece;
    }
    unlock();
}

/* Mbed TLS's (vitals-ssl/crypto/psa_user_config.h) */
void *vitals_crypto_calloc(size_t count, size_t size)
{
    return vitals_pool_calloc(count, size);
}

void vitals_crypto_free(void *pointer)
{
    vitals_pool_free(pointer);
}

/* The C library's, for the code that allocates with them */
void *malloc(size_t size)
{
    return vitals_pool_alloc(size);
}

void *calloc(size_t count, size_t size)
{
    return vitals_pool_calloc(count, size);
}

void free(void *pointer)
{
    vitals_pool_free(pointer);
}

void *realloc(void *pointer, size_t size)
{
    if (pointer == NULL)
        return vitals_pool_alloc(size);
    if (size == 0) {
        vitals_pool_free(pointer);
        return NULL;
    }
    Piece *piece = (Piece *)((unsigned char *)pointer - HEADER);
    size_t have = piece->size - HEADER;
    if (size <= have)
        return pointer;
    void *grown = vitals_pool_alloc(size);
    if (grown != NULL) {
        memcpy(grown, pointer, have);
        vitals_pool_free(pointer);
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
