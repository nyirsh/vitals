/* Host test of the store index against the bundles vitals ships (Mozilla's and Sony's): every
 * certificate in them is offered for a child whose issuer is its subject, as the index finds a
 * chain's roots, though the index reads only each one's subject and a handshake the whole of it
 * Arguments: the bundle files, read as one store */
#include "ca_index.h"
#include "vitals/ca_store.h"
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

/* A saved index, as the kernel plugin gives it (offsets into it), or its error */
static unsigned char g_saved[sizeof(VitalsCaSavedHeader) + VITALS_CA_SAVED_MAX_ENTRIES * sizeof(VitalsCaEntry)];
static size_t g_saved_length;
static int g_saved_error, g_saved_reads;

static int saved_read(void *context, uint32_t offset, void *buffer, uint32_t size) {
    (void)context;
    ++g_saved_reads;
    if (g_saved_error) return g_saved_error;
    if (offset >= g_saved_length) return 0;
    if (size > g_saved_length - offset) size = (uint32_t)(g_saved_length - offset);
    memcpy(buffer, g_saved + offset, size);
    return (int)size;
}

/* The saved index's paths (vitals/ca_store.h) against a scan of the whole store: the two files given
 * are Sony's and Mozilla's parts, and a user's part is added after them (a note, a copy of a
 * certificate, more text), all saved as the app saves them. With it, the store isn't read at all */
static int g_store_reads;

static int counted_store_read(void *context, uint32_t offset, void *buffer, uint32_t size) {
    ++g_store_reads;
    return store_read(context, offset, buffer, size);
}

static void saved_index(const char *first, const char *second) {
    size_t parts[3];
    const char *paths[2] = {first, second};
    g_length = 0;
    for (int i = 0; i < 2; ++i) {
        FILE *file = fopen(paths[i], "rb");
        assert(file != NULL);
        parts[i] = fread(g_store + g_length, 1, sizeof(g_store) / 2, file);
        fclose(file);
        g_length += parts[i];
        g_store[g_length++] = '\n';
    }
    const char *begin = strstr((const char *)g_store, "-----BEGIN CERTIFICATE-----");
    const char *end = strstr(begin, "-----END CERTIFICATE-----\n");
    assert(begin != NULL && end != NULL);
    size_t certificate = (size_t)(end - begin) + strlen("-----END CERTIFICATE-----\n");
    size_t custom = g_length;
    static const char note[] = "my own CA\n";
    memcpy(g_store + g_length, note, strlen(note));
    g_length += strlen(note);
    memmove(g_store + g_length, begin, certificate);
    g_length += certificate;
    memcpy(g_store + g_length, "the end\n", 8);
    g_length += 8;
    parts[2] = g_length - custom;
    g_store[g_length++] = '\n';
    g_store[g_length] = '\0';

    /* As the app makes it: an index of the whole store, with the parts' sizes */
    VitalsCaIndex whole;
    assert(vitals_ca_index_build(&whole, store_read, NULL) == 0);
    VitalsCaSavedHeader header;
    memset(&header, 0, sizeof(header));
    memcpy(header.magic, VITALS_CA_SAVED_MAGIC, sizeof(header.magic));
    header.version = VITALS_CA_SAVED_VERSION;
    header.count = (uint32_t)whole.count;
    for (int i = 0; i < 3; ++i) header.sizes[i] = (uint32_t)parts[i];
    assert(vitals_ca_saved_store_length(&header) == g_length);
    memcpy(g_saved, &header, sizeof(header));
    memcpy(g_saved + sizeof(header), whole.entries, whole.count * sizeof(*whole.entries));
    g_saved_length = sizeof(header) + whole.count * sizeof(*whole.entries);

    /* The user's copy of a certificate is in it too */
    VitalsCaIndex two_parts;
    size_t full = g_length;
    g_length = custom;
    assert(vitals_ca_index_build(&two_parts, store_read, NULL) == 0);
    g_length = full;
    assert(whole.count == two_parts.count + 1);
    vitals_ca_index_free(&two_parts);

    VitalsCaIndex from_saved;
    g_saved_error = g_saved_reads = g_store_reads = 0;
    assert(vitals_ca_index_build_saved(&from_saved, counted_store_read, NULL, VITALS_CA_INDEX_READ_LARGE, saved_read,
                                       NULL) == 0);
    assert(g_saved_reads == 2 && g_store_reads == 0 && from_saved.count == whole.count &&
           memcmp(from_saved.entries, whole.entries, whole.count * sizeof(*whole.entries)) == 0);
    /* A root is still read from the store, through the index's function */
    unsigned char block[64];
    assert(vitals_ca_index_read(&from_saved, from_saved.entries[0].offset, block, 27) == 0 &&
           memcmp(block, "-----BEGIN CERTIFICATE-----", 27) == 0 && g_store_reads > 0);
    vitals_ca_index_free(&from_saved);

    /* Without a saved index, or with one that can't be used, the whole store is scanned */
    VitalsCaSavedHeader *saved_header = (VitalsCaSavedHeader *)g_saved;
    VitalsCaEntry *entries = (VitalsCaEntry *)(g_saved + sizeof(header));
    for (int bad = 0; bad < 9; ++bad) {
        memcpy(g_saved, &header, sizeof(header));
        memcpy(entries, whole.entries, whole.count * sizeof(*whole.entries));
        g_saved_length = sizeof(header) + whole.count * sizeof(*whole.entries);
        g_saved_error = 0;
        switch (bad) {
        case 0: g_saved_error = (int)0x8001FF01; break;                /* stale, as the kernel says */
        case 1: g_saved_error = (int)0x80010002; break;                /* none */
        case 2: saved_header->magic[0] = 'V'; break;
        case 3: saved_header->version = 2; break;
        case 4: saved_header->count = 0; break;
        case 5: saved_header->count = VITALS_CA_INDEX_MAX_ENTRIES + 1; break;
        case 6: g_saved_length -= 1; break;                            /* an entry cut short */
        case 7: entries[3].offset = (uint32_t)(g_length - 10); break;  /* past the store's end */
        case 8: entries[0].length = VITALS_CA_INDEX_MAX_BLOCK; break;
        }
        assert(vitals_ca_index_build_saved(&from_saved, store_read, NULL, VITALS_CA_INDEX_READ_SMALL, saved_read, NULL) == 0);
        assert(from_saved.count == whole.count &&
               memcmp(from_saved.entries, whole.entries, whole.count * sizeof(*whole.entries)) == 0);
        vitals_ca_index_free(&from_saved);
    }
    vitals_ca_index_free(&whole);
    puts("saved index, and the whole store scanned without a usable one: PASS");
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
    puts("store index of the shipped bundles, in both read sizes: PASS");
    if (argc >= 3) saved_index(argv[1], argv[2]);
    mbedtls_psa_crypto_free();
    return 0;
}
