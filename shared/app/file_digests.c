#include "file_digests.h"

#include "console.h"

#include <psa/crypto.h>

#include <string.h>

int vitals_file_digest_check(const VitalsFileDigest *list, size_t count, const char *name, const void *data,
                             size_t length)
{
	const VitalsFileDigest *entry = NULL;
	for (size_t i = 0; entry == NULL && i < count; ++i)
		if (strcmp(list[i].name, name) == 0)
			entry = &list[i];
	if (entry == NULL)
		return VITALS_DIGEST_UNLISTED;
	unsigned char digest[32];
	size_t digest_length = 0;
	if (console_crypto_start() < 0 || psa_crypto_init() != PSA_SUCCESS ||
	    psa_hash_compute(PSA_ALG_SHA_256, data, length, digest, sizeof(digest), &digest_length) != PSA_SUCCESS ||
	    digest_length != sizeof(digest))
		return VITALS_DIGEST_ERROR;
	return memcmp(digest, entry->sha256, sizeof(digest)) == 0 ? VITALS_DIGEST_MATCH : VITALS_DIGEST_DIFFERENT;
}
