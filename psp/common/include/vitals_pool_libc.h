/* The C library's allocation functions, on a module's pool, as a module has no heap of its own: a
 * pool.c includes this at its end, with VITALS_POOL_ALLOC(size), VITALS_POOL_CALLOC(count, size) and
 * VITALS_POOL_FREE(pointer) as its own functions, over vitals_pieces.h's pieces */

void *malloc(size_t size)
{
    return VITALS_POOL_ALLOC(size);
}

void *calloc(size_t count, size_t size)
{
    return VITALS_POOL_CALLOC(count, size);
}

void free(void *pointer)
{
    VITALS_POOL_FREE(pointer);
}

void *realloc(void *pointer, size_t size)
{
    if (pointer == NULL)
        return VITALS_POOL_ALLOC(size);
    if (size == 0) {
        VITALS_POOL_FREE(pointer);
        return NULL;
    }
    size_t have = vitals_piece_of(pointer)->size - VITALS_PIECE_HEADER;
    if (size <= have)
        return pointer;
    void *grown = VITALS_POOL_ALLOC(size);
    if (grown != NULL) {
        memcpy(grown, pointer, have);
        VITALS_POOL_FREE(pointer);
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
