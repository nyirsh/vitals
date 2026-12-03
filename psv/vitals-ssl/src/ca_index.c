#include "ca_index.h"
#include "vitals/log.h"
#include "vitals/ca_scan.h"

#include <mbedtls/asn1.h>
#include <mbedtls/pem.h>
#include <mbedtls/platform.h>
#include <psp2/io/fcntl.h>
#include <stdlib.h>
#include <string.h>

#define MAX_FILE_SIZE (4 * 1024 * 1024)
_Static_assert(VITALS_CA_INDEX_MAX_BLOCK == VITALS_CA_SCAN_BLOCK, "the index reads back what the scanner found");

/* Debug builds on the console time the build's two parts, the bundle's reads and the certificates'
 * parsing, logged with its event line. The build runs once, under libssl's lock */
#if VITALS_DEBUG >= 1 && defined(__vita__)
#include <psp2/kernel/processmgr.h>
#define CA_TIMED 1
static VitalsCaRead g_timed_read;
static uint64_t g_read_us, g_parse_us;
static unsigned int g_reads;

static int timed_read(void *context, uint32_t offset, void *buffer, uint32_t size) {
    uint64_t started = sceKernelGetSystemTimeWide();
    int result = g_timed_read(context, offset, buffer, size);
    g_read_us += sceKernelGetSystemTimeWide() - started;
    ++g_reads;
    return result;
}
#endif

/* Hash of a distinguished name that agrees for names Mbed TLS considers equal (string values
 * compare case-insensitively)
 * Used only to pre-select candidates; Mbed TLS still performs the real name comparison */
static uint32_t hash_name(const mbedtls_x509_name *name) {
    uint32_t hash = 2166136261u;
    for (; name != NULL; name = name->next) {
        for (size_t i = 0; i < name->oid.len; ++i) hash = (hash ^ name->oid.p[i]) * 16777619u;
        hash = (hash ^ 0xFFu) * 16777619u;
        for (size_t i = 0; i < name->val.len; ++i) {
            unsigned char c = name->val.p[i];
            if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
            hash = (hash ^ c) * 16777619u;
        }
        hash = (hash ^ 0xFEu) * 16777619u;
    }
    return hash;
}

/* Mbed TLS's own name parser (its library/x509_internal.h), which a certificate's parse uses for its
 * issuer and subject: the index's hash then agrees with the one taken of a child's issuer */
int mbedtls_x509_get_name(unsigned char **p, const unsigned char *end, mbedtls_x509_name *cur);

/* The subject of a certificate's DER, as Mbed TLS reads it (x509_crt_parse_der_core): tbsCertificate's
 * version, serial, signature algorithm, issuer and validity are stepped over, unchecked */
static int subject_hash(unsigned char *p, const unsigned char *end, uint32_t *hash) {
    size_t len;
    mbedtls_x509_name subject;
    if (mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) return -1;
    end = p + len;
    if (mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) return -1;
    end = p + len;
    /* version, [0] and optional */
    if (mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED | 0) == 0)
        p += len;
    if (mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_INTEGER) != 0) return -1;
    p += len;
    for (int i = 0; i < 3; ++i) { /* signature, issuer, validity */
        if (mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) return -1;
        p += len;
    }
    if (mbedtls_asn1_get_tag(&p, end, &len, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0) return -1;
    memset(&subject, 0, sizeof(subject));
    int result = len != 0 ? mbedtls_x509_get_name(&p, p + len, &subject) : 0;
    /* An empty subject is hashed as Mbed TLS leaves it: one entry, all zero */
    if (result == 0) *hash = hash_name(&subject);
    mbedtls_asn1_free_named_data_list_shallow(subject.next);
    return result;
}

/* A block of the store (vitals/ca_scan.h): indexed by its subject when it's a certificate. Only the
 * PEM is decoded and the subject read, not the whole certificate (its key, extensions): a handshake
 * parses the roots it's given in full (vitals_ca_index_find). The full parse was about a quarter of
 * the index's build on the console, which every process makes for its first https connection */
static int add_entry(void *context, const unsigned char *block, size_t block_length, uint32_t start,
    uint32_t end) {
    VitalsCaIndex *index = context;
    mbedtls_pem_context pem;
    size_t used, der_length;
    uint32_t hash = 0;
    (void)block_length;
    if (index->count >= VITALS_CA_INDEX_MAX_ENTRIES) return 0;
    mbedtls_pem_init(&pem);
#ifdef CA_TIMED
    uint64_t started = sceKernelGetSystemTimeWide();
#endif
    int indexed = mbedtls_pem_read_buffer(&pem, "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----",
                                          block, NULL, 0, &used) == 0;
    if (indexed) {
        unsigned char *der = (unsigned char *)mbedtls_pem_get_buffer(&pem, &der_length);
        indexed = subject_hash(der, der + der_length, &hash) == 0;
    }
#ifdef CA_TIMED
    g_parse_us += sceKernelGetSystemTimeWide() - started;
#endif
    if (indexed) {
        VitalsCaEntry *entry = &index->entries[index->count++];
        entry->name_hash = hash;
        entry->offset = start;
        entry->length = end - start;
    }
    mbedtls_pem_free(&pem);
    return 0;
}

int vitals_ca_file_read(void *path, uint32_t offset, void *buffer, uint32_t size) {
    SceUID fd = sceIoOpen((const char *)path, SCE_O_RDONLY, 0);
    int result;
    uint32_t done = 0;
    if (fd < 0) return fd;
    result = sceIoLseek(fd, offset, SCE_SEEK_SET) < 0 ? -1 : 0;
    while (result == 0 && done < size) {
        int count = sceIoRead(fd, (unsigned char *)buffer + done, (SceSize)(size - done));
        if (count < 0) result = count;
        if (count <= 0) break;
        done += (uint32_t)count;
    }
    (void)sceIoClose(fd);
    return result < 0 ? result : (int)done;
}

int vitals_ca_index_read(const VitalsCaIndex *index, uint32_t offset, void *buffer, uint32_t size) {
    uint32_t done = 0;
    while (done < size) {
        int count = index->read(index->context, offset + done, (unsigned char *)buffer + done, size - done);
        if (count <= 0) return -1;
        done += (uint32_t)count;
    }
    return 0;
}

uint32_t vitals_ca_index_read_size(unsigned int capacity, unsigned int used) {
    return capacity > used && capacity - used >= VITALS_CA_INDEX_LARGE_FREE ? VITALS_CA_INDEX_READ_LARGE
                                                                            : VITALS_CA_INDEX_READ_SMALL;
}

int vitals_ca_index_build(VitalsCaIndex *index, VitalsCaRead read, void *context) {
    return vitals_ca_index_build_sized(index, read, context, VITALS_CA_INDEX_READ_SMALL);
}

int vitals_ca_index_build_sized(VitalsCaIndex *index, VitalsCaRead read, void *context, uint32_t read_size) {
    VitalsCaScanner *scanner = NULL;
    int result = MBEDTLS_ERR_X509_FILE_IO_ERROR;

    if (index == NULL || read == NULL) return result;
    memset(index, 0, sizeof(*index));
    if (read_size != VITALS_CA_INDEX_READ_LARGE) read_size = VITALS_CA_INDEX_READ_SMALL;

    /* The blocks, through the scanner both consoles' libssl use (../../../shared/src/ca_scan.c) */
    index->entries = calloc(VITALS_CA_INDEX_MAX_ENTRIES, sizeof(*index->entries));
    scanner = malloc(VITALS_CA_SCANNER_SIZE(read_size));
    if (scanner == NULL && read_size != VITALS_CA_INDEX_READ_SMALL) {
        read_size = VITALS_CA_INDEX_READ_SMALL;
        scanner = malloc(VITALS_CA_SCANNER_SIZE(read_size));
    }
    if (scanner == NULL || index->entries == NULL) {
        result = MBEDTLS_ERR_X509_ALLOC_FAILED;
        goto cleanup;
    }
    scanner->chunk_size = read_size;
#ifdef CA_TIMED
    uint64_t started = sceKernelGetSystemTimeWide();
    g_timed_read = read;
    g_read_us = g_parse_us = 0;
    g_reads = 0;
    int scanned = vitals_ca_scan(scanner, MAX_FILE_SIZE, timed_read, context, add_entry, index);
    VITALS_LOG("event=ca.index took %u ms: %u reads of %u KB %u ms, parsing %u ms",
        (unsigned int)((sceKernelGetSystemTimeWide() - started) / 1000u), g_reads, (unsigned int)(read_size / 1024u),
        (unsigned int)(g_read_us / 1000u), (unsigned int)(g_parse_us / 1000u));
    if (scanned != 0) goto cleanup;
#else
    if (vitals_ca_scan(scanner, MAX_FILE_SIZE, read, context, add_entry, index) != 0) goto cleanup;
#endif

    VITALS_LOG("event=ca.index entries=%u", (unsigned int)index->count);
    if (index->count == 0) {
        result = MBEDTLS_ERR_X509_INVALID_FORMAT;
        goto cleanup;
    }
    index->read = read;
    index->context = context;
    result = 0;

cleanup:
    free(scanner);
    if (result != 0) vitals_ca_index_free(index);
    return result;
}

void vitals_ca_index_free(VitalsCaIndex *index) {
    if (index == NULL) return;
    free(index->entries);
    memset(index, 0, sizeof(*index));
}

int vitals_ca_index_find(void *context, const mbedtls_x509_crt *child,
    mbedtls_x509_crt **candidates) {
    const VitalsCaIndex *index = context;
    mbedtls_x509_crt *head = NULL;
    unsigned char *block = NULL;
    uint32_t hash = 0;
    int result = 0;

    if (candidates == NULL) return MBEDTLS_ERR_X509_BAD_INPUT_DATA;
    *candidates = NULL;
    if (index == NULL || index->entries == NULL || index->read == NULL || child == NULL) return 0;

    hash = hash_name(&child->issuer);
    for (size_t i = 0; i < index->count; ++i) {
        const VitalsCaEntry *entry = &index->entries[i];
        size_t consumed = entry->length;
        if (entry->name_hash != hash || entry->length >= VITALS_CA_INDEX_MAX_BLOCK) continue;
        if (head == NULL) {
            head = mbedtls_calloc(1, sizeof(*head));
            block = malloc(VITALS_CA_INDEX_MAX_BLOCK + 2u);
            if (head == NULL || block == NULL) {
                result = MBEDTLS_ERR_X509_ALLOC_FAILED;
                goto cleanup;
            }
            mbedtls_x509_crt_init(head);
        }
        if (vitals_ca_index_read(index, entry->offset, block, entry->length) != 0) continue;
        block[consumed++] = '\n';
        block[consumed++] = '\0';
        (void)mbedtls_x509_crt_parse(head, block, consumed);
    }

cleanup:
    free(block);
    if (result != 0 || head == NULL || head->raw.p == NULL) {
        if (head != NULL) {
            mbedtls_x509_crt_free(head);
            mbedtls_free(head);
        }
        return result;
    }
    *candidates = head;
    return 0;
}

int vitals_ca_trusts_exact(mbedtls_x509_crt_ca_cb_t find, void *context,
    const mbedtls_x509_crt *certificate) {
    mbedtls_x509_crt *candidates = NULL;
    int trusted = 0;

    if (find == NULL || certificate == NULL || certificate->raw.p == NULL ||
        certificate->issuer_raw.len != certificate->subject_raw.len ||
        memcmp(certificate->issuer_raw.p, certificate->subject_raw.p, certificate->subject_raw.len) != 0)
        return 0;
    /* Its issuer is itself, so the trusted certificates with its subject include any copy of it */
    if (find(context, certificate, &candidates) == 0) {
        for (const mbedtls_x509_crt *candidate = candidates; candidate != NULL; candidate = candidate->next) {
            if (candidate->raw.len == certificate->raw.len &&
                memcmp(candidate->raw.p, certificate->raw.p, certificate->raw.len) == 0) {
                trusted = 1;
                break;
            }
        }
    }
    if (candidates != NULL) {
        mbedtls_x509_crt_free(candidates);
        mbedtls_free(candidates);
    }
    return trusted;
}
