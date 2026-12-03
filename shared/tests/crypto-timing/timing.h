#ifndef VITALS_CRYPTO_TIMING_H
#define VITALS_CRYPTO_TIMING_H

#include <stdint.h>

/* What a TLS handshake's public-key steps cost on this console, with its libssl's own Mbed TLS
 * build: the key exchange a resumed TLS 1.3 session still does, and the certificate and signature
 * checks it skips. One line per step through line(); now() in microseconds. psa_crypto_init must
 * have been called. Returns how many steps failed */
int vitals_crypto_timing(uint64_t (*now)(void), void (*line)(const char *text));

#endif
