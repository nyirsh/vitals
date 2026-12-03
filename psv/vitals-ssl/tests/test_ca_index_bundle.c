/* Host test of the store index against the bundles vitals ships (Mozilla's and Sony's): every
 * certificate in them is offered for a child whose issuer is its subject, as the index finds a
 * chain's roots, though the index reads only each one's subject and a handshake the whole of it
 * Arguments: the bundle files, read as one store */
#include "ca_index.h"
#include "crypto_platform.h"

#include <mbedtls/platform.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned char g_store[1 << 20];
static size_t g_length;

static int store_read(void *context, uint32_t offset, void *buffer, uint32_t size) {
    (void)context;
    if (offset >= g_length) return 0;
    if (size > g_length - offset) size = (uint32_t)(g_length - offset);
    memcpy(buffer, g_store + offset, size);
    return (int)size;
}

int main(int argc, char **argv) {
    assert(argc >= 2);
    for (int i = 1; i < argc; ++i) {
        FILE *file = fopen(argv[i], "rb");
        assert(file != NULL);
        g_length += fread(g_store + g_length, 1, sizeof(g_store) - 2 - g_length, file);
        fclose(file);
        g_store[g_length++] = '\n';
    }
    g_store[g_length] = '\0';
    assert(vitals_crypto_platform_init() == 0 && psa_crypto_init() == PSA_SUCCESS);

    VitalsCaIndex index;
    assert(vitals_ca_index_build(&index, store_read, NULL) == 0);
    mbedtls_x509_crt all;
    mbedtls_x509_crt_init(&all);
    int unparsed = mbedtls_x509_crt_parse(&all, g_store, g_length + 1);
    assert(unparsed >= 0);
    size_t total = 0, found = 0;
    for (const mbedtls_x509_crt *root = &all; root != NULL && root->raw.p != NULL; root = root->next) {
        mbedtls_x509_crt child, *candidates = NULL;
        memset(&child, 0, sizeof(child));
        child.issuer = root->subject;
        assert(vitals_ca_index_find(&index, &child, &candidates) == 0);
        int hit = 0;
        for (const mbedtls_x509_crt *candidate = candidates; candidate != NULL && candidate->raw.p != NULL;
             candidate = candidate->next)
            hit |= candidate->raw.len == root->raw.len && memcmp(candidate->raw.p, root->raw.p, root->raw.len) == 0;
        if (candidates != NULL) {
            mbedtls_x509_crt_free(candidates);
            mbedtls_free(candidates);
        }
        if (!hit) {
            char name[256];
            (void)mbedtls_x509_dn_gets(name, sizeof(name), &root->subject);
            printf("not found by its subject: %s\n", name);
        }
        ++total;
        found += (size_t)hit;
    }
    printf("%zu indexed, %zu certificates, %zu found by their subject\n", index.count, total, found);
    assert(total > 100 && found == total && index.count == total);

    /* Read in the large size, the store indexes the same; a size that isn't one of the two reads
     * in the small one */
    const uint32_t sizes[] = {VITALS_CA_INDEX_READ_LARGE, VITALS_CA_INDEX_READ_SMALL, 12345u};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        VitalsCaIndex other;
        assert(vitals_ca_index_build_sized(&other, store_read, NULL, sizes[i]) == 0);
        assert(other.count == index.count &&
               memcmp(other.entries, index.entries, index.count * sizeof(*index.entries)) == 0);
        vitals_ca_index_free(&other);
    }
    /* The large reads only with VITALS_CA_INDEX_LARGE_FREE free in the pool, and none without a pool */
    assert(vitals_ca_index_read_size(512 * 1024, 2048) == VITALS_CA_INDEX_READ_LARGE);
    assert(vitals_ca_index_read_size(VITALS_CA_INDEX_LARGE_FREE, 0) == VITALS_CA_INDEX_READ_LARGE);
    assert(vitals_ca_index_read_size(VITALS_CA_INDEX_LARGE_FREE + 100, 101) == VITALS_CA_INDEX_READ_SMALL);
    assert(vitals_ca_index_read_size(32 * 1024, 0) == VITALS_CA_INDEX_READ_SMALL);
    assert(vitals_ca_index_read_size(0, 0) == VITALS_CA_INDEX_READ_SMALL);
    assert(vitals_ca_index_read_size(4096, 8192) == VITALS_CA_INDEX_READ_SMALL);
    vitals_ca_index_free(&index);
    mbedtls_x509_crt_free(&all);
    mbedtls_psa_crypto_free();
    puts("store index of the shipped bundles, in both read sizes: PASS");
    return 0;
}
