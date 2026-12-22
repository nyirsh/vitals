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

/* The TLS options nothing in vitals uses (some 2.4 KB), left out by ../../../shared/mbedtls/mbedtls_user_config.h.
 * Said here as this is what the library, libssl and the app's curl all see */
#define VITALS_TLS_LITE
#endif
