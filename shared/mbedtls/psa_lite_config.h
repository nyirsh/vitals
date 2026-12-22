/* The lite ciphers' crypto options (CIPHERS=LITE, the default, as with CRYPTO=LITE; crypto.cmake),
 * both consoles':
 * after the console's own psa_user_config.h, what no client of theirs needs is left out, so libssl
 * takes less memory (the PS3's XMB has little to give a module). CIPHERS=FULL keeps Mbed TLS's set.
 *
 * In TLS the client lists what it supports and the server picks from it, so a server can't ask for
 * what's left out: a server offering only that fails its handshake, as one asking for anything
 * Mbed TLS lacks already does. Certificates aren't negotiated, so their algorithms are checked
 * against both stores: Mozilla's roots are RSA with SHA-1 or SHA-2 and ECDSA on P-256, P-384 and
 * P-521, Sony's (the consoles' flash) RSA with MD5, SHA-1 or SHA-256 (and MD2, which Mbed TLS never
 * had). Public CAs may not issue Brainpool, secp256k1, RIPEMD-160 or SHA-3 certificates: only a
 * private CA in custom-certs.pem could use them.
 *
 * Kept: AES (CBC and GCM, and ECB and CTR for the random generator), ChaCha20-Poly1305, MD5, SHA-1
 * and SHA-2, RSA (PKCS#1 v1.5, PSS, and OAEP, which X.509's PSS support asks for), ECDSA and ECDH
 * on P-256, P-384, P-521 and X25519. The console-host suite lists (AES-CBC) are unaffected.
 *
 * A console's own lite options come after these (crypto.cmake's vitals_psa_config): the PSP's
 * (psp/vitals-ssl/crypto/psa_lite_config.h) leave out P-521 as well, and more */

#ifndef VITALS_PSA_LITE_CONFIG_H
#define VITALS_PSA_LITE_CONFIG_H

/* Ciphers and modes no suite here uses (no server offers only these) */
#undef PSA_WANT_KEY_TYPE_ARIA
#undef PSA_WANT_KEY_TYPE_CAMELLIA
#undef PSA_WANT_ALG_CCM
#undef PSA_WANT_ALG_CCM_STAR_NO_TAG
#undef PSA_WANT_ALG_CMAC
#undef PSA_WANT_ALG_CFB
#undef PSA_WANT_ALG_OFB
#undef PSA_WANT_ALG_STREAM_CIPHER

/* Hashes no handshake or certificate here uses */
#undef PSA_WANT_ALG_RIPEMD160
#undef PSA_WANT_ALG_SHA3_224
#undef PSA_WANT_ALG_SHA3_256
#undef PSA_WANT_ALG_SHA3_384
#undef PSA_WANT_ALG_SHA3_512
#undef PSA_WANT_ALG_SHAKE128
#undef PSA_WANT_ALG_SHAKE256

/* Finite-field Diffie-Hellman: Mbed TLS 4 has no DHE suites for TLS 1.2, so only TLS 1.3's rarely
 * used finite-field groups go; every server has X25519 or P-256 */
#undef PSA_WANT_ALG_FFDH
#undef PSA_WANT_DH_RFC7919_2048
#undef PSA_WANT_DH_RFC7919_3072
#undef PSA_WANT_DH_RFC7919_4096
#undef PSA_WANT_DH_RFC7919_6144
#undef PSA_WANT_DH_RFC7919_8192
#undef PSA_WANT_KEY_TYPE_DH_PUBLIC_KEY
#undef PSA_WANT_KEY_TYPE_DH_KEY_PAIR_BASIC
#undef PSA_WANT_KEY_TYPE_DH_KEY_PAIR_IMPORT
#undef PSA_WANT_KEY_TYPE_DH_KEY_PAIR_EXPORT
#undef PSA_WANT_KEY_TYPE_DH_KEY_PAIR_GENERATE

/* Password-based key exchange and derivation: no client here uses a PAKE, and libssl's key parsing
 * never passes a password (so no encrypted keys, as before) */
#undef PSA_WANT_ALG_JPAKE
#undef PSA_WANT_ALG_TLS12_ECJPAKE_TO_PMS
#undef PSA_WANT_ALG_TLS12_PSK_TO_MS
#undef PSA_WANT_ALG_PBKDF2_HMAC
#undef PSA_WANT_ALG_PBKDF2_AES_CMAC_PRF_128
#undef PSA_WANT_KEY_TYPE_PASSWORD
#undef PSA_WANT_KEY_TYPE_PASSWORD_HASH
#undef MBEDTLS_PKCS5_C

/* Curves no public CA or server needs */
#undef PSA_WANT_ECC_BRAINPOOL_P_R1_256
#undef PSA_WANT_ECC_BRAINPOOL_P_R1_384
#undef PSA_WANT_ECC_BRAINPOOL_P_R1_512
#undef PSA_WANT_ECC_SECP_K1_256
#undef PSA_WANT_ECC_MONTGOMERY_448

/* What only a server or a key writer does: RSA key generation, hash-based signatures, key
 * wrapping, writing PEM */
#undef PSA_WANT_KEY_TYPE_RSA_KEY_PAIR_GENERATE
#undef MBEDTLS_LMS_C
#undef MBEDTLS_NIST_KW_C
#undef MBEDTLS_PEM_WRITE_C

#endif
