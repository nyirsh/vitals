#ifndef VITALS_SIGNATURE_MEMO_H
#define VITALS_SIGNATURE_MEMO_H

#include <stddef.h>

/* The certificate signatures both consoles' libssl have already found good: a certificate's
 * signature by its issuer's key, remembered as a SHA-256 of the certificate's whole DER and the
 * key's SubjectPublicKeyInfo, so that a chain checked again (the same server's, on its next
 * connection, or a resumed session's replayed check) costs no public-key maths. The same bytes
 * always verify the same way, so only good results are kept, and they never go stale; trust (which
 * CAs, which dates, which host) is still decided each time by whoever checks the chain. The
 * server's own handshake signature is never remembered: it signs that handshake only.
 * The table is VITALS_SIGNATURE_MEMO_SIZE digests in the module's own memory, the oldest replaced
 * first, under the console's lock (recursive: Mbed TLS asks from inside libssl's calls) */

#define VITALS_SIGNATURE_MEMO_SIZE 64

/* From init (after psa_crypto_init) to end: Mbed TLS's chain checks use it too
 * (mbedtls_x509_crt_signature_memo, signature-memo.patch) */
void vitals_signature_memo_start(void (*lock)(void), void (*unlock)(void));
void vitals_signature_memo_stop(void);

/* 1 when key (a SubjectPublicKeyInfo) is known to have made the signature of the certificate
 * whose whole DER is certificate */
int vitals_signature_memo_known(const unsigned char *certificate, size_t certificate_size, const unsigned char *key,
                                size_t key_size);
/* After a check found it good */
void vitals_signature_memo_add(const unsigned char *certificate, size_t certificate_size, const unsigned char *key,
                               size_t key_size);

/* The same with a parsed key (libssl's own signature checks: the PS3's SSLCERT_verify, the Vita's
 * sceSslInternalCertVerifySignature), its SubjectPublicKeyInfo written for the digest */
struct mbedtls_pk_context;
int vitals_signature_memo_known_key(const unsigned char *certificate, size_t certificate_size,
                                    const struct mbedtls_pk_context *key);
void vitals_signature_memo_add_key(const unsigned char *certificate, size_t certificate_size,
                                   const struct mbedtls_pk_context *key);

#endif
