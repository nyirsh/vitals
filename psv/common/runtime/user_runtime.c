#include "user_runtime.h"

#ifdef VITALS_RUNTIME_HOST_TEST
#include "user_runtime_mock.h"
#else
#include <psp2/kernel/clib.h>
#include <psp2/kernel/sysmem.h>
#include <psp2/kernel/threadmgr.h>
#endif

#include <limits.h>
#include <stdint.h>

#ifndef VITALS_DEBUG
#define VITALS_DEBUG 0
#endif

/* The heap's lock: a word taken with an atomic swap, tried a while before the thread naps. Mbed TLS
 * allocates and frees thousands of times a handshake, each for a moment; a kernel mutex there made
 * the threads of handshakes run together queue on it, each call a system call and each wait a sleep,
 * so that 8 handshakes at once took as long as 8 one after the other: on the console 3.1 s, Sony's
 * 0.7, and 0.3 to 0.6 with this lock, which also took one handshake from about 380 ms to 130. The
 * nap lets a holder on the same core, of a lower priority, run */
#define VITALS_HEAP_SPINS 4000
#define VITALS_HEAP_NAP 20
static SceUID g_heap_block = -1;
static volatile uint32_t g_heap_busy;
static SceClibMspace g_heap;
static uint32_t g_outstanding;

static void heap_take(void) {
    for (;;) {
        for (int i = 0; i < VITALS_HEAP_SPINS; ++i) {
            if (__atomic_load_n(&g_heap_busy, __ATOMIC_RELAXED) == 0 &&
                __atomic_exchange_n(&g_heap_busy, 1u, __ATOMIC_ACQUIRE) == 0)
                return;
#if defined(__arm__)
            __asm__ volatile("yield");
#endif
        }
        (void)sceKernelDelayThread(VITALS_HEAP_NAP);
    }
}

static void heap_unlock(void) { __atomic_store_n(&g_heap_busy, 0u, __ATOMIC_RELEASE); }

/* Initialize before publishing hooks; release only after all users have gone */
int vitals_user_runtime_init(void) {
    return vitals_user_runtime_init_size("vitals HTTP heap", VITALS_HTTP_HEAP_BYTES);
}

int vitals_user_runtime_init_size(const char *name, unsigned int size) {
    void *base = NULL;
    if (g_heap != NULL || g_heap_block >= 0) return -1;
    g_heap_block = sceKernelAllocMemBlock(name, SCE_KERNEL_MEMBLOCK_TYPE_USER_RW, size, NULL);
    if (g_heap_block < 0) return g_heap_block;
    int result = sceKernelGetMemBlockBase(g_heap_block, &base);
    if (result < 0 || base == NULL) goto failed;
    g_heap = sceClibMspaceCreate(base, size);
    if (g_heap == NULL) { result = -1; goto failed; }
    g_outstanding = 0;
    return 0;
failed:
    (void)sceKernelFreeMemBlock(g_heap_block);
    g_heap_block = -1;
    return result < 0 ? result : -1;
}

static int heap_lock(void) {
    if (g_heap_block < 0) return 0;
    heap_take();
    if (g_heap != NULL) return 1;
    heap_unlock();
    return 0;
}

int vitals_user_runtime_stats(VitalsRuntimeStats *stats) {
    if (stats == NULL || !heap_lock()) return -1;
    SceClibMspaceStats native = {0};
    sceClibMspaceMallocStats(g_heap, &native);
    stats->capacity = native.capacity;
    stats->peak = native.peak_in_use;
    stats->used = native.current_in_use;
    stats->outstanding = g_outstanding;
    heap_unlock();
    return 0;
}

#if VITALS_DEBUG >= 1 && !defined(VITALS_RUNTIME_HOST_TEST)
#include "vitals/log.h"

void vitals_user_runtime_report(const char *tag, int force) {
    static uint32_t reported_peak;
    VitalsRuntimeStats stats = {0};
    if (vitals_user_runtime_stats(&stats) != 0) return;
    if (!force && stats.peak <= reported_peak) return;
    reported_peak = stats.peak;
    VITALS_LOG("mem %s capacity=%u used=%u peak=%u allocs=%u",
        tag != NULL ? tag : "?", stats.capacity, stats.used, stats.peak, stats.outstanding);
}
#endif

int vitals_user_runtime_destroy(void) {
    if (g_heap != NULL) {
        if (!heap_lock()) return -1;
#ifdef VITALS_VITA3K
        /* Vita3K leaves sceClibMspaceIsHeapEmpty unimplemented, answering "not empty": the heap
         * would never be freed, and the next sceSslInit would find it still there */
        if (g_outstanding != 0) {
#else
        if (g_outstanding != 0 || !sceClibMspaceIsHeapEmpty(g_heap)) {
#endif
            heap_unlock();
            return -1;
        }
        sceClibMspaceDestroy(g_heap);
        g_heap = NULL;
        heap_unlock();
    }
    if (g_heap_block >= 0) {
        int result = sceKernelFreeMemBlock(g_heap_block);
        if (result < 0) return result;
        g_heap_block = -1;
    }
    return 0;
}

void *__wrap_malloc(size_t size) {
    if (size > UINT_MAX || !heap_lock()) return NULL;
    void *result = sceClibMspaceMalloc(g_heap, size ? (SceSize)size : 1u);
    if (result != NULL) ++g_outstanding;
    heap_unlock();
    return result;
}

void *__wrap_calloc(size_t count, size_t size) {
    if (size != 0 && count > SIZE_MAX / size) return NULL;
    size_t bytes = count * size;
    void *result = __wrap_malloc(bytes);
    if (result != NULL && bytes != 0) (void)sceClibMemset(result, 0, (SceSize)bytes);
    return result;
}

void __wrap_free(void *pointer) {
    if (pointer == NULL || !heap_lock()) return;
    sceClibMspaceFree(g_heap, pointer);
    if (g_outstanding > 0) --g_outstanding;
    heap_unlock();
}

void *__wrap_realloc(void *pointer, size_t size) {
    if (pointer == NULL) return __wrap_malloc(size);
    if (size == 0) { __wrap_free(pointer); return NULL; }
    if (size > UINT_MAX || !heap_lock()) return NULL;
    void *result = sceClibMspaceRealloc(g_heap, pointer, (SceSize)size);
    heap_unlock();
    return result;
}

void *__wrap_memchr(const void *source, int value, size_t size) {
    return sceClibMemchr(source, value, (SceSize)size);
}
int __wrap_memcmp(const void *left, const void *right, size_t size) {
    return sceClibMemcmp(left, right, (SceSize)size);
}
void *__wrap_memcpy(void *destination, const void *source, size_t size) {
    return sceClibMemcpy(destination, source, (SceSize)size);
}
void *__wrap_memmove(void *destination, const void *source, size_t size) {
    return sceClibMemmove(destination, source, (SceSize)size);
}
void *__wrap_memset(void *destination, int value, size_t size) {
    return sceClibMemset(destination, value, (SceSize)size);
}
char *__wrap_strchr(const char *source, int value) { return sceClibStrchr(source, value); }
int __wrap_strcmp(const char *left, const char *right) { return sceClibStrcmp(left, right); }
size_t __wrap_strlen(const char *source) { return sceClibStrnlen(source, UINT_MAX); }
char *__wrap_strstr(const char *source, const char *needle) { return sceClibStrstr(source, needle); }
#ifdef VITALS_VITA3K
/* Vita3K's sceClibVsnprintf writes the text but returns 0, so the length is what it wrote: through a
 * buffer of its own when the caller's is small (or none, a length query), so that a longer text still
 * counts as too long; a full buffer of the caller's counts as too small, as it may have been cut */
#define VSNPRINTF_SCRATCH 1024u
int __wrap_vsnprintf(char *output, size_t capacity, const char *format, va_list args) {
    if (capacity > UINT_MAX) return -1;
    if (output != NULL && capacity > VSNPRINTF_SCRATCH) {
        (void)sceClibVsnprintf(output, (SceSize)capacity, format, args);
        output[capacity - 1] = '\0';
        size_t length = sceClibStrnlen(output, (SceSize)capacity);
        return length >= capacity - 1 ? (int)capacity : (int)length;
    }
    char scratch[VSNPRINTF_SCRATCH];
    (void)sceClibVsnprintf(scratch, sizeof(scratch), format, args);
    scratch[sizeof(scratch) - 1] = '\0';
    size_t length = sceClibStrnlen(scratch, sizeof(scratch));
    if (output != NULL && capacity != 0) {
        size_t copy = length < capacity - 1 ? length : capacity - 1;
        sceClibMemcpy(output, scratch, (SceSize)copy);
        output[copy] = '\0';
    }
    return length >= sizeof(scratch) - 1 ? (int)sizeof(scratch) : (int)length;
}
#else
int __wrap_vsnprintf(char *output, size_t capacity, const char *format, va_list args) {
    if (capacity > UINT_MAX) return -1;
    int result = sceClibVsnprintf(output, (SceSize)capacity, format, args);
    /* Sony counts correctly but need not terminate a full buffer; C99 requires it */
    if (output != NULL && capacity != 0) output[capacity - 1] = '\0';
    return result;
}
#endif
int __wrap_snprintf(char *output, size_t capacity, const char *format, ...) {
    va_list args;
    va_start(args, format);
    int result = __wrap_vsnprintf(output, capacity, format, args);
    va_end(args);
    return result;
}
/* Messages from Mbed TLS and the other linked code are shown at debug level 2 */
int __wrap_printf(const char *format, ...) {
    va_list args;
    va_start(args, format);
#if VITALS_DEBUG >= 2
    char line[256];
    int result = __wrap_vsnprintf(line, sizeof(line), format, args);
    if (result >= 0)
        (void)sceClibPrintf("%s", line);
#else
    /* Preserve printf's count result without emitting library diagnostics */
    int result = __wrap_vsnprintf(NULL, 0, format, args);
#endif
    va_end(args);
    return result;
}
int __wrap_puts(const char *source) {
#if VITALS_DEBUG >= 2
    return sceClibPrintf("%s\n", source);
#else
    (void)source;
    return 0;
#endif
}
