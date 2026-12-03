#include "vitals/signature_memo.h"

#include <stdint.h>
#include <string.h>

#include <mbedtls/pk.h>
#include <mbedtls/platform.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#define DIGEST_SIZE 32

static unsigned char g_digests[VITALS_SIGNATURE_MEMO_SIZE][DIGEST_SIZE];
static unsigned g_count, g_next;
static void (*g_lock)(void);
static void (*g_unlock)(void);
static int g_started;

/* The certificate, its length, then the key: the length keeps where one ends and the other starts */
static int digest(const unsigned char *certificate, size_t certificate_size, const unsigned char *key, size_t key_size,
                  unsigned char out[DIGEST_SIZE])
{
	if (certificate == NULL || key == NULL || certificate_size == 0 || key_size == 0)
		return -1;
	unsigned char length[8];
	for (int i = 0; i < 8; ++i)
		length[i] = (unsigned char)((uint64_t)certificate_size >> (56 - 8 * i));
	psa_hash_operation_t hash = PSA_HASH_OPERATION_INIT;
	size_t made = 0;
	int ok = psa_hash_setup(&hash, PSA_ALG_SHA_256) == PSA_SUCCESS &&
	         psa_hash_update(&hash, length, sizeof(length)) == PSA_SUCCESS &&
	         psa_hash_update(&hash, certificate, certificate_size) == PSA_SUCCESS &&
	         psa_hash_update(&hash, key, key_size) == PSA_SUCCESS &&
	         psa_hash_finish(&hash, out, DIGEST_SIZE, &made) == PSA_SUCCESS && made == DIGEST_SIZE;
	if (!ok)
		psa_hash_abort(&hash);
	return ok ? 0 : -1;
}

int vitals_signature_memo_known(const unsigned char *certificate, size_t certificate_size, const unsigned char *key,
                                size_t key_size)
{
	unsigned char wanted[DIGEST_SIZE];
	if (!g_started || digest(certificate, certificate_size, key, key_size, wanted) != 0)
		return 0;
	int found = 0;
	g_lock();
	for (unsigned i = 0; i < g_count && !found; ++i)
		found = memcmp(g_digests[i], wanted, DIGEST_SIZE) == 0;
	g_unlock();
	return found;
}

void vitals_signature_memo_add(const unsigned char *certificate, size_t certificate_size, const unsigned char *key,
                               size_t key_size)
{
	unsigned char added[DIGEST_SIZE];
	if (!g_started || digest(certificate, certificate_size, key, key_size, added) != 0)
		return;
	g_lock();
	int found = 0;
	for (unsigned i = 0; i < g_count && !found; ++i)
		found = memcmp(g_digests[i], added, DIGEST_SIZE) == 0;
	if (!found) {
		memcpy(g_digests[g_next], added, DIGEST_SIZE);
		g_next = (g_next + 1) % VITALS_SIGNATURE_MEMO_SIZE;
		if (g_count < VITALS_SIGNATURE_MEMO_SIZE)
			++g_count;
	}
	g_unlock();
}

/* The key's SubjectPublicKeyInfo, as Mbed TLS writes it at the end of a buffer of KEY_DER_MOST
 * (an RSA key of 8192 bits fits), in Mbed TLS's memory: libssl's callers may have little stack */
#define KEY_DER_MOST 1200

static unsigned char *key_der(const mbedtls_pk_context *key, unsigned char **der, size_t *size)
{
	unsigned char *buffer = mbedtls_calloc(1, KEY_DER_MOST);
	if (buffer == NULL)
		return NULL;
	int written = mbedtls_pk_write_pubkey_der(key, buffer, KEY_DER_MOST);
	if (written <= 0) {
		mbedtls_free(buffer);
		return NULL;
	}
	*der = buffer + KEY_DER_MOST - (size_t)written;
	*size = (size_t)written;
	return buffer;
}

int vitals_signature_memo_known_key(const unsigned char *certificate, size_t certificate_size,
                                    const mbedtls_pk_context *key)
{
	unsigned char *der = NULL;
	size_t size = 0;
	unsigned char *buffer = g_started ? key_der(key, &der, &size) : NULL;
	if (buffer == NULL)
		return 0;
	int known = vitals_signature_memo_known(certificate, certificate_size, der, size);
	mbedtls_free(buffer);
	return known;
}

void vitals_signature_memo_add_key(const unsigned char *certificate, size_t certificate_size,
                                   const mbedtls_pk_context *key)
{
	unsigned char *der = NULL;
	size_t size = 0;
	unsigned char *buffer = g_started ? key_der(key, &der, &size) : NULL;
	if (buffer == NULL)
		return;
	vitals_signature_memo_add(certificate, certificate_size, der, size);
	mbedtls_free(buffer);
}

/* Mbed TLS's side (signature-memo.patch) */
static int memo(const mbedtls_x509_buf *signed_der, const mbedtls_x509_buf *key, int verified)
{
	if (verified < 0)
		return vitals_signature_memo_known(signed_der->p, signed_der->len, key->p, key->len);
	if (verified == 1)
		vitals_signature_memo_add(signed_der->p, signed_der->len, key->p, key->len);
	return 0;
}

void vitals_signature_memo_start(void (*lock)(void), void (*unlock)(void))
{
	g_lock = lock;
	g_unlock = unlock;
	g_count = g_next = 0;
	g_started = 1;
	mbedtls_x509_crt_signature_memo = memo;
}

void vitals_signature_memo_stop(void)
{
	mbedtls_x509_crt_signature_memo = NULL;
	g_started = 0;
	g_count = g_next = 0;
	memset(g_digests, 0, sizeof(g_digests));
}
