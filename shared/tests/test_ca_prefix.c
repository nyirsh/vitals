/* vitals/ca_prefix.h against Mbed TLS's full parse, over real CA files (the arguments: PEM files):
 * for every certificate block, the subject found in the DER's first VITALS_CA_PREFIX bytes is
 * byte for byte the subject_raw Mbed TLS finds, and with fewer bytes it's either the same or "more
 * needed", never another. A few malformed inputs too */
#include "vitals/ca_prefix.h"
#include "vitals/ca_scan.h"

#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

/* The PS3 host tests' platform (ps3/tests/host's pool_posix.c and crypto_platform_posix.c) */
int vitals_pool_create(void *block, uint32_t size);
int vitals_crypto_platform_init(void);

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned g_blocks, g_found, g_more;

static int read_file(void *context, uint32_t offset, void *buffer, uint32_t size)
{
	FILE *file = context;
	(void)offset;
	size_t count = fread(buffer, 1, size, file);
	return ferror(file) ? -1 : (int)count;
}

static int check_block(void *context, const unsigned char *block, size_t length, uint32_t start, uint32_t end)
{
	(void)context;
	(void)start;
	(void)end;
	mbedtls_x509_crt crt;
	mbedtls_x509_crt_init(&crt);
	if (mbedtls_x509_crt_parse(&crt, block, length + 1) != 0 || crt.raw.p == NULL) {
		mbedtls_x509_crt_free(&crt);
		return 0;
	}
	++g_blocks;
	unsigned char prefix[VITALS_CA_PREFIX];
	int decoded = vitals_ca_base64_prefix(block, prefix, sizeof(prefix));
	assert(decoded > 0);
	/* The decoder's bytes are the DER's */
	assert((size_t)decoded == (crt.raw.len < sizeof(prefix) ? crt.raw.len : sizeof(prefix) / 3 * 3) ||
	       (size_t)decoded == crt.raw.len);
	assert(memcmp(prefix, crt.raw.p, (size_t)decoded) == 0);
	VitalsCaSubject subject;
	int result = vitals_ca_der_subject(prefix, prefix + decoded, &subject);
	assert(result == 0 || result == 1);
	if (result == 0) {
		++g_found;
		assert(subject.raw_length == crt.subject_raw.len);
		assert(memcmp(subject.raw, crt.subject_raw.p, subject.raw_length) == 0);
		assert(subject.contents + subject.length == subject.raw + subject.raw_length);
	} else {
		++g_more;
	}
	/* Every shorter piece of the whole DER: the same subject, or more needed */
	for (size_t cut = 0; cut <= crt.raw.len; ++cut) {
		VitalsCaSubject piece;
		int found = vitals_ca_der_subject(crt.raw.p, crt.raw.p + cut, &piece);
		assert(found == 0 || found == 1);
		if (found == 0)
			assert(piece.raw_length == crt.subject_raw.len &&
			       memcmp(piece.raw, crt.subject_raw.p, piece.raw_length) == 0);
		else
			assert(cut < (size_t)(crt.subject_raw.p - crt.raw.p) + crt.subject_raw.len);
	}
	mbedtls_x509_crt_free(&crt);
	return 0;
}

static void malformed(void)
{
	unsigned char out[16];
	VitalsCaSubject subject;
	/* No line after BEGIN, a character outside base64, a lone last character */
	assert(vitals_ca_base64_prefix((const unsigned char *)"-----BEGIN CERTIFICATE-----", out, sizeof(out)) == -1);
	assert(vitals_ca_base64_prefix((const unsigned char *)"-----BEGIN-----\nMI*A\n-----END-----\n", out, sizeof(out)) == -1);
	assert(vitals_ca_base64_prefix((const unsigned char *)"-----BEGIN-----\nMIIBA\n-----END-----\n", out, sizeof(out)) == -1);
	/* Padding: "TWE=" is "Ma", "TQ==" is "M" */
	assert(vitals_ca_base64_prefix((const unsigned char *)"-----BEGIN-----\nTWE=\n-----END-----\n", out, sizeof(out)) == 2 &&
	       memcmp(out, "Ma", 2) == 0);
	assert(vitals_ca_base64_prefix((const unsigned char *)"-----BEGIN-----\nTQ==\n-----END-----\n", out, sizeof(out)) == 1 &&
	       out[0] == 'M');
	/* Not a SEQUENCE, a length of 5 bytes, an empty input */
	const unsigned char integer[] = {0x02, 0x01, 0x00};
	const unsigned char long_length[] = {0x30, 0x85, 1, 0, 0, 0, 0};
	assert(vitals_ca_der_subject(integer, integer + sizeof(integer), &subject) == -1);
	assert(vitals_ca_der_subject(long_length, long_length + sizeof(long_length), &subject) == -1);
	assert(vitals_ca_der_subject(integer, integer, &subject) == 1);
}

int main(int argc, char **argv)
{
	malformed();
	/* For the certificates' keys: the PS3 host tests' platform (its pool, its threads) under PSA */
	static unsigned char pool[512 * 1024];
	assert(vitals_pool_create(pool, sizeof(pool)) == 0);
	assert(vitals_crypto_platform_init() == 0);
	assert(psa_crypto_init() == PSA_SUCCESS);
	VitalsCaScanner *scanner = calloc(1, VITALS_CA_SCANNER_SIZE(4096));
	assert(scanner != NULL);
	for (int i = 1; i < argc; ++i) {
		FILE *file = fopen(argv[i], "rb");
		if (file == NULL) {
			perror(argv[i]);
			return 1;
		}
		scanner->chunk_size = 4096;
		assert(vitals_ca_scan(scanner, UINT32_MAX, read_file, file, check_block, NULL) == 0);
		fclose(file);
	}
	free(scanner);
	printf("%u certificates: %u subjects in the prefix, %u past it\n", g_blocks, g_found, g_more);
	/* Mozilla's roots all have their subject well inside the prefix */
	assert(argc < 2 || (g_blocks > 100 && g_more == 0));
	return 0;
}
