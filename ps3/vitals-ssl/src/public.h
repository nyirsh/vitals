#ifndef VITALS_SSL_PUBLIC_H
#define VITALS_SSL_PUBLIC_H

#include <stddef.h>
#include <stdint.h>

/* The public certificate functions and memory (public.c) */
int cellSslCertGetSerialNumber(void *cert, const unsigned char **data, size_t *length);
int cellSslCertGetPublicKey(void *cert, const unsigned char **data, size_t *length);
int cellSslCertGetRsaPublicKeyModulus(void *cert, const unsigned char **data, size_t *length);
int cellSslCertGetRsaPublicKeyExponent(void *cert, const unsigned char **data, size_t *length);
int cellSslCertGetNotBefore(void *cert, uint64_t *tick);
int cellSslCertGetNotAfter(void *cert, uint64_t *tick);
int cellSslCertGetSubjectName(void *cert, void **name);
int cellSslCertGetIssuerName(void *cert, void **name);
int cellSslCertGetNameEntryCount(const void *name, uint32_t *count);
int cellSslCertGetNameEntryInfo(const void *name, uint32_t index, const char **oid_name, const unsigned char **value,
                                size_t *value_length, int short_names);
int cellSslCertGetMd5Fingerprint(void *cert, unsigned char *buffer, uint32_t *length);
int cellSslGetMemoryInfo(uint32_t *free_size, uint32_t *arena, uint32_t *mallinfo);

#endif
