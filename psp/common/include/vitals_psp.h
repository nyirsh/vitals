#ifndef VITALS_PSP_H
#define VITALS_PSP_H
/* What every PSP module of vitals has (common/src): one memory pool and the log */

#include <stddef.h>
#include <stdint.h>

/* ---- pool.c: one block of the user partition, handed out first-fit; the C library's malloc and
 * Mbed TLS's allocations come from it too, as a module has no heap of its own ---- */
/* 0, or the kernel's error when the block can't be had; one pool at a time */
int vitals_pool_create(const char *name, unsigned int size);
void vitals_pool_destroy(void);
int vitals_pool_ready(void);
void vitals_pool_stats(unsigned int *capacity, unsigned int *peak, unsigned int *used);
void *vitals_pool_alloc(size_t size);
void *vitals_pool_calloc(size_t count, size_t size);
void vitals_pool_free(void *pointer);

/* ---- log.c: <name>.log in vitals' logs folder (VITALS_LOG_NAME), while flags/debug.1 or
 * flags/debug.2 is there, as the app's Options set them ---- */
void vitals_psp_log(int level, const char *format, ...) __attribute__((format(printf, 2, 3)));
/* The debug level the flags set: 0, 1 or 2 */
int vitals_psp_log_level(void);

#endif
