#ifndef VS_CA_SAVED_H
#define VS_CA_SAVED_H

#include <stddef.h>
#include <stdint.h>

/* The store's saved index (VITALS_CA_SAVED), which the app writes when it installs or updates the
 * certificates and libssl reads in every process, so that a process needn't read and scan Mozilla's
 * file and the user's custom-certs.pem (some 25 ms on the console): a header, then count roots. The
 * header has each part's size and modification time when it was saved (a missing part: 0 and 0);
 * libssl uses it only while they're all still the same, and otherwise scans the parts into memory
 * for itself, saving nothing. A user who edits custom-certs.pem updates the certificates in the app
 * to save it again. Both sides index through vs_ca_block_hash, so the app's roots are libssl's */
#define VS_CA_SAVED_MAGIC "vitalsCA"
#define VS_CA_SAVED_VERSION 1u
/* Mozilla's file, then the user's (vs_platform_store_path's parts) */
#define VS_CA_SAVED_PARTS 2
#define VS_CA_SAVED_MAX_ROOTS 1024u

typedef struct VsCaSavedHeader {
	char magic[8];
	uint32_t version;
	uint32_t count;
	uint64_t sizes[VS_CA_SAVED_PARTS];
	int64_t modified[VS_CA_SAVED_PARTS];
} VsCaSavedHeader;

/* A root: its subject's hash (SSLCERT_NAME_hash's), its part and its PEM block's place there */
typedef struct VsCaSavedRoot {
	uint32_t hash;
	uint32_t offset, length;
	uint32_t part;
} VsCaSavedRoot;

/* The first four bytes of the MD5 of a name's DER, little-endian: OpenSSL 0.9.8's X509_NAME_hash */
uint32_t vs_name_hash_raw(const unsigned char *der, size_t length);

/* A PEM block of the store (vitals/ca_scan.h's, NUL after its length bytes): 0 with its subject's
 * hash when it's a certificate, else -1. Only the DER's first VITALS_CA_PREFIX bytes are decoded,
 * into prefix, and the subject found there (vitals/ca_prefix.h); a subject past them, or text the
 * plain decoder doesn't take, through Mbed TLS's PEM reader (vitals/ca_subject.h) */
int vs_ca_block_hash(const unsigned char *block, size_t length, unsigned char *prefix, uint32_t *hash);

/* The app's: the roots of a part held in memory (text, length bytes) after the count already in
 * roots, up to capacity. 0, or -1 when there's no memory or more roots than capacity */
int vs_ca_saved_index_part(const unsigned char *text, size_t length, uint32_t part, VsCaSavedRoot *roots,
                           size_t capacity, size_t *count);

#endif
