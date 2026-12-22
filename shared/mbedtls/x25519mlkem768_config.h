#ifndef VITALS_X25519MLKEM768_CONFIG_H
#define VITALS_X25519MLKEM768_CONFIG_H

/* mlkem-native's options (mlkem-native/mlkem/mlkem_native_config.h lists them all), for
 * x25519mlkem768.c: ML-KEM-768 key generation and decapsulation, all a TLS client does with it,
 * from seeds Mbed TLS's random generator gives, in portable C, with its large buffers from Mbed
 * TLS's heap (the console libssl's pool) rather than the stack: 4.7 to 5.6 KiB of stack and 14 KiB
 * of heap at most, where the stack alone would take 23 KiB */
#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX vitals_mlkem
#define MLK_CONFIG_NO_ENCAPS_API
#define MLK_CONFIG_NO_RANDOMIZED_API
#define MLK_CONFIG_NO_ASM
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
#define MLK_CONFIG_EXTERNAL_API_QUALIFIER static

#define MLK_CONFIG_CUSTOM_ZEROIZE
#define MLK_CONFIG_CUSTOM_ALLOC_FREE
#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <mbedtls/platform.h>
#include <mbedtls/platform_util.h>
static inline void mlk_zeroize(void *ptr, size_t len)
{
    mbedtls_platform_zeroize(ptr, len);
}
#define MLK_CUSTOM_ALLOC(v, T, N) T *(v) = (T *) mbedtls_calloc((N), sizeof(T))
#define MLK_CUSTOM_FREE(v, T, N)                                    \
    do {                                                            \
        if ((v) != NULL) {                                          \
            mbedtls_platform_zeroize((v), sizeof(T) * (N));         \
            mbedtls_free(v);                                        \
        }                                                           \
    } while (0)
#endif

#endif
