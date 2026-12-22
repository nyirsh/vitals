#ifndef VITALS_PSP_H
#define VITALS_PSP_H
/* What every PSP module of vitals has (common/src): one memory pool and the log */

#include <stddef.h>
#include <stdint.h>

/* ---- pool.c: one block of the user partition, handed out first-fit; the C library's malloc and
 * Mbed TLS's allocations come from it too, as a module has no heap of its own ---- */
/* 0, or the kernel's error when the block can't be had; one pool at a time */
int vitals_pool_create(const char *name, unsigned int size);
/* The same in a given partition (2: the user one) */
int vitals_pool_create_in(int partition, const char *name, unsigned int size);
void vitals_pool_destroy(void);
int vitals_pool_ready(void);
void vitals_pool_stats(unsigned int *capacity, unsigned int *peak, unsigned int *used);
void *vitals_pool_alloc(size_t size);
void *vitals_pool_calloc(size_t count, size_t size);
void vitals_pool_free(void *pointer);

/* ---- storage.c: where vitals' files are ---- */
/* One of vitals' paths (vitals/path.h) on the storage vitals is on: path itself, or in buffer
 * (VITALS_STORAGE_PATH_MAX, vitals/storage.h) the PSP Go's built-in storage's */
const char *vitals_psp_path(const char *path, char *buffer, size_t size);

/* ---- log.c: <name>.log in vitals' logs folder (VITALS_LOG_NAME), a line each; vitals/log.h's
 * VITALS_LOG and VITALS_VERBOSE come here at the build's level (make DEBUG=<level>) ---- */
void vitals_psp_log(const char *format, ...) __attribute__((format(printf, 1, 2)));

#endif
