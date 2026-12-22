/* vitals: ML-KEM-768 for TLS 1.3's X25519MLKEM768 group (x25519mlkem768.patch), on mlkem-native
 * (mlkem-native/, built here as one file with x25519mlkem768_config.h's options). Part of the
 * mbedtls library when the post-quantum key exchange is built in (crypto.cmake's VITALS_PQ) */

#include <mbedtls/build_info.h>

#if defined(MBEDTLS_SSL_X25519MLKEM768)

#define MLK_CONFIG_FILE "x25519mlkem768_config.h"
#include "mlkem/mlkem_native.c"
#include "mlkem/mlkem_native.h"

#include <mbedtls/ssl.h>
#include <psa/crypto.h>

/* ssl_misc.h's sizes and declarations (that header is the library's own, not reachable from here) */
#define MLKEM768_PUBLIC_KEY_BYTES 1184
#define MLKEM768_SECRET_KEY_BYTES 2400
#define MLKEM768_CIPHERTEXT_BYTES 1088
#define MLKEM768_SHARED_SECRET_BYTES 32
int mbedtls_ssl_mlkem768_keypair(unsigned char public_key[MLKEM768_PUBLIC_KEY_BYTES],
                                 unsigned char **secret_key);
int mbedtls_ssl_mlkem768_decapsulate(unsigned char shared_secret[MLKEM768_SHARED_SECRET_BYTES],
                                     const unsigned char ciphertext[MLKEM768_CIPHERTEXT_BYTES],
                                     const unsigned char *secret_key);
void mbedtls_ssl_mlkem768_free_secret_key(unsigned char *secret_key);

int mbedtls_ssl_mlkem768_keypair(unsigned char public_key[MLKEM768_PUBLIC_KEY_BYTES],
                                 unsigned char **secret_key)
{
    unsigned char seeds[2 * MLKEM_SYMBYTES];
    unsigned char *key = mbedtls_calloc(1, MLKEM768_SECRET_KEY_BYTES);
    int ret;

    *secret_key = NULL;
    if (key == NULL) {
        return MBEDTLS_ERR_SSL_ALLOC_FAILED;
    }
    if (psa_generate_random(seeds, sizeof(seeds)) != PSA_SUCCESS) {
        mbedtls_free(key);
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    ret = vitals_mlkem_keypair_derand(public_key, key, seeds);
    mbedtls_platform_zeroize(seeds, sizeof(seeds));
    if (ret != 0) {
        mbedtls_ssl_mlkem768_free_secret_key(key);
        /* A failed allocation of its own buffers, as nothing else can fail */
        return MBEDTLS_ERR_SSL_ALLOC_FAILED;
    }
    *secret_key = key;
    return 0;
}

int mbedtls_ssl_mlkem768_decapsulate(unsigned char shared_secret[MLKEM768_SHARED_SECRET_BYTES],
                                     const unsigned char ciphertext[MLKEM768_CIPHERTEXT_BYTES],
                                     const unsigned char *secret_key)
{
    /* A ciphertext that isn't the server's gives a shared secret the server can't have (implicit
     * rejection), and the handshake then fails at the server's Finished */
    return vitals_mlkem_dec(shared_secret, ciphertext, secret_key) == 0 ? 0
                                                                         : MBEDTLS_ERR_SSL_ALLOC_FAILED;
}

void mbedtls_ssl_mlkem768_free_secret_key(unsigned char *secret_key)
{
    if (secret_key != NULL) {
        mbedtls_platform_zeroize(secret_key, MLKEM768_SECRET_KEY_BYTES);
        mbedtls_free(secret_key);
    }
}

#endif /* MBEDTLS_SSL_X25519MLKEM768 */
