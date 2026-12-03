/* The steps of a TLS handshake that cost the client most, timed one by one (timing.h): to weigh
 * what session resumption would save. A TLS 1.3 resumption with a fresh key exchange (psk_dhe_ke)
 * still generates a key share and agrees on a secret with the server's; it skips checking the
 * server's chain (one signature per certificate under the root) and the server's own signature
 * (CertificateVerify). Each step runs ROUNDS times; its line gives the least and the median */

#include "timing.h"

#include <stdio.h>
#include <string.h>

#include <psa/crypto.h>

#include "keys.h"

#define ROUNDS 7

typedef struct Timer {
	uint64_t (*now)(void);
	void (*line)(const char *text);
	int failed;
} Timer;

static void report(Timer *timer, const char *step, uint64_t *took, int rounds, psa_status_t status)
{
	char text[160];
	if (status != PSA_SUCCESS) {
		snprintf(text, sizeof(text), "%s: failed, %d", step, (int)status);
		timer->line(text);
		++timer->failed;
		return;
	}
	/* Sorted, for the median: a handful of values */
	for (int i = 1; i < rounds; ++i)
		for (int j = i; j > 0 && took[j - 1] > took[j]; --j) {
			uint64_t swap = took[j];
			took[j] = took[j - 1];
			took[j - 1] = swap;
		}
	uint64_t least = took[0], median = took[rounds / 2];
	snprintf(text, sizeof(text), "%s: %u.%u ms least, %u.%u median", step, (unsigned)(least / 1000),
	         (unsigned)(least % 1000 / 100), (unsigned)(median / 1000), (unsigned)(median % 1000 / 100));
	timer->line(text);
}

/* The client's part of an (EC)DHE exchange: its key share made, then the secret agreed with the
 * server's share (here another key of the same kind) */
static void key_exchange(Timer *timer, const char *name, psa_key_type_t type, size_t bits)
{
	uint64_t made[ROUNDS], agreed[ROUNDS];
	psa_status_t status = PSA_SUCCESS;
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_set_key_type(&attributes, type);
	psa_set_key_bits(&attributes, bits);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);

	mbedtls_svc_key_id_t server = MBEDTLS_SVC_KEY_ID_INIT;
	unsigned char share[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
	size_t share_length = 0;
	status = psa_generate_key(&attributes, &server);
	if (status == PSA_SUCCESS)
		status = psa_export_public_key(server, share, sizeof(share), &share_length);
	for (int round = 0; round < ROUNDS && status == PSA_SUCCESS; ++round) {
		mbedtls_svc_key_id_t client = MBEDTLS_SVC_KEY_ID_INIT;
		uint64_t started = timer->now();
		status = psa_generate_key(&attributes, &client);
		/* The share as sent in the ClientHello: Mbed TLS works out the public half only here */
		unsigned char mine[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
		size_t mine_length = 0;
		if (status == PSA_SUCCESS)
			status = psa_export_public_key(client, mine, sizeof(mine), &mine_length);
		uint64_t generated = timer->now();
		unsigned char secret[PSA_RAW_KEY_AGREEMENT_OUTPUT_MAX_SIZE];
		size_t secret_length = 0;
		if (status == PSA_SUCCESS)
			status = psa_raw_key_agreement(PSA_ALG_ECDH, client, share, share_length, secret, sizeof(secret),
			                               &secret_length);
		uint64_t done = timer->now();
		made[round] = generated - started;
		agreed[round] = done - generated;
		psa_destroy_key(client);
	}
	psa_destroy_key(server);
	char step[64];
	snprintf(step, sizeof(step), "%s key share", name);
	report(timer, step, made, ROUNDS, status);
	snprintf(step, sizeof(step), "%s agreement", name);
	report(timer, step, agreed, ROUNDS, status);
}

/* One signature checked: as each certificate of the server's chain, and its CertificateVerify */
static void verify(Timer *timer, const char *step, psa_key_type_t type, size_t bits, psa_algorithm_t algorithm,
                   const unsigned char *key, size_t key_length, const unsigned char *hash, size_t hash_length,
                   const unsigned char *signature, size_t signature_length)
{
	uint64_t took[ROUNDS];
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_set_key_type(&attributes, type);
	psa_set_key_bits(&attributes, bits);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_HASH);
	psa_set_key_algorithm(&attributes, algorithm);
	mbedtls_svc_key_id_t id = MBEDTLS_SVC_KEY_ID_INIT;
	psa_status_t status = psa_import_key(&attributes, key, key_length, &id);
	for (int round = 0; round < ROUNDS && status == PSA_SUCCESS; ++round) {
		uint64_t started = timer->now();
		status = psa_verify_hash(id, algorithm, hash, hash_length, signature, signature_length);
		took[round] = timer->now() - started;
	}
	psa_destroy_key(id);
	report(timer, step, took, ROUNDS, status);
}

int vitals_crypto_timing(uint64_t (*now)(void), void (*line)(const char *text))
{
	Timer timer = {now, line, 0};
	line("key exchange, which a resumed TLS 1.3 session still does:");
	key_exchange(&timer, "X25519", PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY), 255);
	key_exchange(&timer, "P-256", PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 256);
	line("signature checks, one per certificate and one for the server's own, which it skips:");
	verify(&timer, "RSA-2048 PKCS#1", PSA_KEY_TYPE_RSA_PUBLIC_KEY, 2048, PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256),
	       k_rsa2048, sizeof(k_rsa2048), k_sha256, sizeof(k_sha256), k_rsa2048_sig, sizeof(k_rsa2048_sig));
	verify(&timer, "RSA-2048 PSS", PSA_KEY_TYPE_RSA_PUBLIC_KEY, 2048, PSA_ALG_RSA_PSS(PSA_ALG_SHA_256), k_rsa2048,
	       sizeof(k_rsa2048), k_sha256, sizeof(k_sha256), k_rsa2048_pss, sizeof(k_rsa2048_pss));
	verify(&timer, "RSA-4096 PKCS#1", PSA_KEY_TYPE_RSA_PUBLIC_KEY, 4096, PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256),
	       k_rsa4096, sizeof(k_rsa4096), k_sha256, sizeof(k_sha256), k_rsa4096_sig, sizeof(k_rsa4096_sig));
	verify(&timer, "ECDSA P-256", PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1), 256,
	       PSA_ALG_ECDSA(PSA_ALG_SHA_256), k_p256, sizeof(k_p256), k_sha256, sizeof(k_sha256), k_p256_sig,
	       sizeof(k_p256_sig));
	verify(&timer, "ECDSA P-384", PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1), 384,
	       PSA_ALG_ECDSA(PSA_ALG_SHA_384), k_p384, sizeof(k_p384), k_sha384, sizeof(k_sha384), k_p384_sig,
	       sizeof(k_p384_sig));
	return timer.failed;
}
