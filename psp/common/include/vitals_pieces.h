#ifndef VITALS_PSP_PIECES_H
#define VITALS_PSP_PIECES_H

/* The free list both of the PSP's memory pools hand their memory out from (common/src/pool.c,
 * libssl's, and vitals-http/src/pool.c): first-fit from a list of free pieces in address order,
 * merged with their neighbours as they're freed. The caller holds its pool's lock. Inline, as each
 * module has one pool */

#include <stddef.h>
#include <stdint.h>

#define VITALS_PIECE_ALIGN 8u

/* Every piece starts with its size (header included); a free one also links to the next free one */
typedef struct VitalsPiece {
    uint32_t size;
    uint32_t free;
    struct VitalsPiece *next;
    uint32_t pad;
} VitalsPiece;
#define VITALS_PIECE_HEADER sizeof(VitalsPiece)

/* A list of one free piece, the size bytes at base */
static inline VitalsPiece *vitals_pieces_start(void *base, uint32_t size)
{
    VitalsPiece *piece = base;
    piece->size = size;
    piece->free = 1;
    piece->next = NULL;
    return piece;
}

/* What an allocation of size bytes takes of a pool */
static inline uint32_t vitals_pieces_need(size_t size)
{
    return ((uint32_t)size + VITALS_PIECE_HEADER + VITALS_PIECE_ALIGN - 1) & ~(VITALS_PIECE_ALIGN - 1);
}

/* The first piece with room for need bytes, out of the list: NULL without one. Its size is what it
 * took, which may be a little over need */
static inline VitalsPiece *vitals_pieces_take(VitalsPiece **list, uint32_t need)
{
    VitalsPiece **link = list, *piece;
    for (piece = *list; piece != NULL && piece->size < need; piece = piece->next)
        link = &piece->next;
    if (piece == NULL)
        return NULL;
    if (piece->size - need >= VITALS_PIECE_HEADER + 16) {
        /* The rest stays free, in the same place in the list */
        VitalsPiece *rest = (VitalsPiece *)((unsigned char *)piece + need);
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
    return piece;
}

/* A piece back into the list, in address order, merged with the free piece after it and before it */
static inline void vitals_pieces_give(VitalsPiece **list, VitalsPiece *piece)
{
    piece->free = 1;
    VitalsPiece *before = NULL, *after = *list;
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
        *list = piece;
    }
}

/* An allocation's piece, and the piece's memory */
static inline VitalsPiece *vitals_piece_of(void *pointer)
{
    return (VitalsPiece *)((unsigned char *)pointer - VITALS_PIECE_HEADER);
}

static inline void *vitals_piece_memory(VitalsPiece *piece)
{
    return (unsigned char *)piece + VITALS_PIECE_HEADER;
}

#endif
