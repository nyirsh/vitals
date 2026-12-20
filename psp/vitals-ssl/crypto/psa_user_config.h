#ifndef VITALS_PSA_USER_CONFIG_H
#define VITALS_PSA_USER_CONFIG_H
/* TF-PSA-Crypto's options, for Mbed TLS 4.2 on the PSP (vitals-ssl, and vitals-http until it is
 * HTTP only): the PSP's own mutexes, entropy (ARK's KIRK random numbers) and time, its memory from
 * the module's pool (vitals_crypto_calloc), and no files */
#include <stddef.h>
#include <stdint.h>
#undef MBEDTLS_THREADING_PTHREAD
#define MBEDTLS_THREADING_C
#define MBEDTLS_THREADING_ALT
#undef MBEDTLS_PSA_BUILTIN_GET_ENTROPY
#define MBEDTLS_PSA_DRIVER_GET_ENTROPY
#define MBEDTLS_PLATFORM_MS_TIME_ALT
#define MBEDTLS_PLATFORM_GMTIME_R_ALT
#define MBEDTLS_PLATFORM_TIME_TYPE_MACRO int64_t
#define MBEDTLS_PLATFORM_TIME_MACRO vitals_crypto_time
/* Every allocation from the module's pool: a module has no heap of its own */
#define MBEDTLS_PLATFORM_MEMORY
#define MBEDTLS_PLATFORM_CALLOC_MACRO vitals_crypto_calloc
#define MBEDTLS_PLATFORM_FREE_MACRO vitals_crypto_free
#undef MBEDTLS_FS_IO
#undef MBEDTLS_PSA_ITS_FILE_C
#undef MBEDTLS_PSA_CRYPTO_STORAGE_C
#undef MBEDTLS_SELF_TEST
/* AES's tables at a quarter of their size (2 KiB of the module's memory, not 8), each lookup
 * rotating the one table left: memory a game gives up, for a little more time per block */
#define MBEDTLS_AES_FEWER_TABLES
int64_t vitals_crypto_time(int64_t *output);
void *vitals_crypto_calloc(size_t count, size_t size);
void vitals_crypto_free(void *pointer);
#endif
