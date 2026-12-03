/* The store's saved index (ca_saved.h): what libssl and the app share of it */
#include "ca_saved.h"
#include "vitals/ca_subject.h"
#include "vitals/ca_scan.h"

#include <mbedtls/platform.h>
#include <psa/crypto.h>

#include <string.h>

_Static_assert(sizeof(VsCaSavedHeader) == 48 && sizeof(VsCaSavedRoot) == 16, "the saved index's layout");

uint32_t vs_name_hash_raw(const unsigned char *der, size_t length)
{
	unsigned char digest[16];
	size_t digest_length = 0;
	if (psa_hash_compute(PSA_ALG_MD5, der, length, digest, sizeof(digest), &digest_length) != PSA_SUCCESS)
		return 0;
	return (uint32_t)digest[0] | (uint32_t)digest[1] << 8 | (uint32_t)digest[2] << 16 | (uint32_t)digest[3] << 24;
}

int vs_ca_block_hash(const unsigned char *block, size_t length, unsigned char *prefix, uint32_t *hash)
{
	/* Through the code both consoles' index shares (vitals/ca_subject.h) */
	VitalsCaSubject subject;
	mbedtls_pem_context pem;
	(void)length;
	mbedtls_pem_init(&pem);
	int result = vitals_ca_block_subject(block, prefix, &pem, &subject);
	if (result == 0)
		*hash = vs_name_hash_raw(subject.raw, subject.raw_length);
	mbedtls_pem_free(&pem);
	return result;
}

/* ---- The app's index of a part in memory ---- */

typedef struct MemoryPart {
	const unsigned char *text;
	size_t length;
	uint32_t part;
	unsigned char *prefix;
	VsCaSavedRoot *roots;
	size_t capacity, *count;
} MemoryPart;

static int read_memory(void *context, uint32_t offset, void *buffer, uint32_t size)
{
	const MemoryPart *memory = context;
	if (offset >= memory->length)
		return 0;
	if (size > memory->length - offset)
		size = (uint32_t)(memory->length - offset);
	memcpy(buffer, memory->text + offset, size);
	return (int)size;
}

static int add_memory_root(void *context, const unsigned char *block, size_t length, uint32_t offset, uint32_t end)
{
	MemoryPart *memory = context;
	uint32_t hash = 0;
	if (vs_ca_block_hash(block, length, memory->prefix, &hash) != 0)
		return 0;
	if (*memory->count >= memory->capacity)
		return -1;
	memory->roots[(*memory->count)++] = (VsCaSavedRoot){hash, offset, end - offset, memory->part};
	return 0;
}

int vs_ca_saved_index_part(const unsigned char *text, size_t length, uint32_t part, VsCaSavedRoot *roots,
                           size_t capacity, size_t *count)
{
	/* As libssl reads a part (ca_store.c), with the same scanner */
	VitalsCaScanner *scanner = mbedtls_calloc(1, VITALS_CA_SCANNER_SIZE(512u));
	unsigned char *prefix = mbedtls_calloc(1, VITALS_CA_PREFIX);
	int result = -1;
	if (scanner != NULL && prefix != NULL) {
		MemoryPart memory = {text, length, part, prefix, roots, capacity, count};
		scanner->chunk_size = 512u;
		result = vitals_ca_scan(scanner, UINT32_MAX, read_memory, &memory, add_memory_root, &memory) == 0 ? 0 : -1;
	}
	mbedtls_free(prefix);
	mbedtls_free(scanner);
	return result;
}
