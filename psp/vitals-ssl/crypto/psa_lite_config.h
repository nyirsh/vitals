#ifndef VITALS_PSP_PSA_LITE_CONFIG_H
#define VITALS_PSP_PSA_LITE_CONFIG_H
/* What the lite ciphers (CIPHERS=LITE) also leave out on the PSP, after every console's
 * (../../../shared/mbedtls/psa_lite_config.h): libssl loads into the block the system sets aside for
 * Sony's, 0x44000 bytes, which a game's memory already allows for, and anything larger is taken
 * from the game.
 *
 * P-521 (some 7 KB): a server can't ask for it in a handshake, as the client lists its curves. One of
 * Mozilla's roots (Microsec's e-Szigno TLS Root CA 2023) has a P-521 key, so a chain to it doesn't
 * verify, as a server certificate with one of its own wouldn't */
#undef PSA_WANT_ECC_SECP_R1_521

/* Deterministic ECDSA (some 2.3 KB): signing with a client certificate's elliptic curve key takes
 * its nonce from the random generator, as most libraries do. A server can't tell which it was */
#undef PSA_WANT_ALG_DETERMINISTIC_ECDSA
#undef MBEDTLS_HMAC_DRBG_C

/* Elliptic curve keys that spell their curve out in place of naming it (some 1.6 KB), which RFC 5480
 * doesn't allow in a certificate */
#undef MBEDTLS_PK_PARSE_EC_EXTENDED

/* Some 1.4 KB together: SHA-224, which no public CA signs with; CBC with PKCS#7 padding, as TLS pads
 * its records itself; keys derived onto a curve, which TLS doesn't do */
#undef PSA_WANT_ALG_SHA_224
#undef PSA_WANT_ALG_CBC_PKCS7
#undef PSA_WANT_KEY_TYPE_ECC_KEY_PAIR_DERIVE

/* AES's ECB and CTR modes through PSA (some 0.9 KB): the random generator, which uses them, has its own way
 * to AES */
#undef PSA_WANT_ALG_ECB_NO_PADDING
#undef PSA_WANT_ALG_CTR

/* The hashes' rounds in a loop, not written out one by one (some 10 KB; SHA-1's and MD5's by
 * smaller-code.patch). SHA-1, SHA-256 and MD5 take longer, 1.5 to 3.3 times in the emulator, but a
 * connection hashes little: AES-GCM, which nearly every server picks, takes seven times SHA-256's
 * time and doesn't use them for its data */
#define MBEDTLS_SHA1_SMALLER
#define MBEDTLS_MD5_SMALLER
#define MBEDTLS_SHA256_SMALLER
#define MBEDTLS_SHA512_SMALLER

/* PEM keys encrypted with a password (smaller-code.patch), as libssl never has one to give */
#define VITALS_NO_ENCRYPTED_PEM

/* The TLS options nothing in vitals uses (some 2.4 KB), left out by ../../../shared/mbedtls/mbedtls_user_config.h.
 * Said here as this is what the library, libssl and the app's curl all see */
#define VITALS_TLS_LITE
#endif
