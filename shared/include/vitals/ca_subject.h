#ifndef VITALS_CA_SUBJECT_H
#define VITALS_CA_SUBJECT_H

#include "vitals/ca_prefix.h"

#include <mbedtls/pem.h>

/* A PEM block's subject, for both consoles' store index: only the DER's first VITALS_CA_PREFIX bytes
 * are decoded, into prefix, and the subject found there (vitals/ca_prefix.h); a subject past them,
 * or text the plain decoder doesn't take, comes from Mbed TLS's PEM reader for the whole DER, kept in
 * pem. Each console hashes the subject its own way, so it's left to the caller.
 *
 * block: a block of the store (vitals/ca_scan.h's, NUL-terminated after it); prefix: VITALS_CA_PREFIX
 * bytes; pem: initialized by the caller, who frees it once done with the subject, which may point
 * into it. 0 with *subject, or -1 when the block isn't a certificate */
static inline int vitals_ca_block_subject(const unsigned char *block, unsigned char *prefix, mbedtls_pem_context *pem,
                                          VitalsCaSubject *subject)
{
	int decoded = vitals_ca_base64_prefix(block, prefix, VITALS_CA_PREFIX);
	if (decoded > 0 && vitals_ca_der_subject(prefix, prefix + decoded, subject) == 0)
		return 0;
	size_t used = 0, length = 0;
	if (mbedtls_pem_read_buffer(pem, "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----", block, NULL, 0,
	                            &used) != 0)
		return -1;
	const unsigned char *der = mbedtls_pem_get_buffer(pem, &length);
	return der != NULL && vitals_ca_der_subject(der, der + length, subject) == 0 ? 0 : -1;
}

#endif
