#ifndef VITALS_MD5_H
#define VITALS_MD5_H

#include <stddef.h>
#include <stdint.h>

/* MD5 (RFC 1321), for HTTP Digest authentication and the PS3's cookie export: the only hash the
 * libhttps need, so they link no crypto library (TLS is libssl's) */

typedef struct VitalsMd5
{
    uint32_t state[4];
    /* Bytes hashed so far */
    uint64_t length;
    unsigned char buffer[64];
} VitalsMd5;

void vitals_md5_init(VitalsMd5 *md5);
void vitals_md5_update(VitalsMd5 *md5, const void *data, size_t size);
/* The digest; the context is wiped */
void vitals_md5_finish(VitalsMd5 *md5, unsigned char digest[16]);
/* The digest of size bytes at once */
void vitals_md5(const void *data, size_t size, unsigned char digest[16]);
/* A digest as lowercase hex */
void vitals_md5_hex(const unsigned char digest[16], char out[33]);

#endif
