/* A PSP module's memory (vitals_psp.h): one block of a partition (the user one unless asked), handed
 * out from the free list vitals-http's pool also uses (vitals_pieces.h). The C library's malloc and
 * Mbed TLS's allocations (vitals_crypto_calloc) come from it too */

#include "vitals_pieces.h"
#include "vitals_psp.h"
#include "vitals/log.h"

#include <pspkernel.h>
#include <pspsysmem.h>
#include <string.h>

/* The user partition */
#define PARTITION 2

static SceUID g_block = -1;
static unsigned char *g_base;
static uint32_t g_total, g_used, g_peak;
static VitalsPiece *g_free_list;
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
    g_free_list = vitals_pieces_start(g_base, rounded);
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
    uint32_t need = vitals_pieces_need(size);
    lock();
    void *result = NULL;
    VitalsPiece *piece = vitals_pieces_take(&g_free_list, need);
    if (piece != NULL) {
        g_used += piece->size;
        if (g_used > g_peak)
            g_peak = g_used;
        result = vitals_piece_memory(piece);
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
    VitalsPiece *piece = vitals_piece_of(pointer);
    lock();
    if (g_base == NULL || (unsigned char *)piece < g_base || (unsigned char *)piece >= g_base + g_total || piece->free) {
        unlock();
        VITALS_LOG("pool: bad free of %p", pointer);
        return;
    }
    g_used -= piece->size;
    vitals_pieces_give(&g_free_list, piece);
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
#define VITALS_POOL_ALLOC vitals_pool_alloc
#define VITALS_POOL_CALLOC vitals_pool_calloc
#define VITALS_POOL_FREE vitals_pool_free
#include "vitals_pool_libc.h"
