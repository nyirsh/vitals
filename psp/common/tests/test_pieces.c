/* The free list of the PSP modules' memory pools (vitals_pieces.h): random allocations and frees
 * against a plain map of what's in use, the list's order and merging checked after each */

#include "vitals_pieces.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define POOL 65536u
#define SLOTS 200

static _Alignas(16) unsigned char pool[POOL];

/* In address order, free, merged, and with what's in use making up the pool */
static void check_list(const VitalsPiece *list, uint32_t in_use)
{
    uint32_t free_size = 0;
    for (const VitalsPiece *piece = list; piece != NULL; piece = piece->next) {
        assert(piece->free && (const unsigned char *)piece >= pool);
        assert((const unsigned char *)piece + piece->size <= pool + POOL);
        if (piece->next != NULL)
            assert((const unsigned char *)piece + piece->size < (const unsigned char *)piece->next);
        free_size += piece->size;
    }
    assert(free_size + in_use == POOL);
}

int main(void)
{
    VitalsPiece *list = vitals_pieces_start(pool, POOL);
    unsigned char *slots[SLOTS] = {NULL};
    size_t sizes[SLOTS] = {0};
    uint32_t in_use = 0;
    unsigned int refused = 0;
    srand(1);
    for (int i = 0; i < 200000; ++i) {
        int at = rand() % SLOTS;
        if (slots[at] == NULL) {
            sizes[at] = (size_t)(rand() % (rand() % 8 == 0 ? 4000 : 300)) + 1;
            VitalsPiece *piece = vitals_pieces_take(&list, vitals_pieces_need(sizes[at]));
            if (piece == NULL) {
                ++refused;
                continue;
            }
            assert(!piece->free && piece->size >= sizes[at] + VITALS_PIECE_HEADER);
            slots[at] = vitals_piece_memory(piece);
            assert((uintptr_t)slots[at] % VITALS_PIECE_ALIGN == 0 && vitals_piece_of(slots[at]) == piece);
            in_use += piece->size;
            memset(slots[at], at, sizes[at]);
        } else {
            /* Nothing else wrote in it */
            for (size_t c = 0; c < sizes[at]; ++c)
                assert(slots[at][c] == (unsigned char)at);
            VitalsPiece *piece = vitals_piece_of(slots[at]);
            in_use -= piece->size;
            vitals_pieces_give(&list, piece);
            slots[at] = NULL;
        }
        check_list(list, in_use);
    }
    assert(refused > 0);
    for (int at = 0; at < SLOTS; ++at)
        if (slots[at] != NULL)
            vitals_pieces_give(&list, vitals_piece_of(slots[at]));
    /* One piece again, which one allocation can take whole */
    assert((unsigned char *)list == pool && list->size == POOL && list->next == NULL);
    assert(vitals_pieces_take(&list, POOL) != NULL && list == NULL);
    assert(vitals_pieces_take(&list, vitals_pieces_need(1)) == NULL);
    puts("pieces: PASS");
    return 0;
}
