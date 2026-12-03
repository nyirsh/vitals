#ifndef VITALS_CA_PREFIX_H
#define VITALS_CA_PREFIX_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* A certificate's subject from the first bytes of its PEM block, for both consoles' libssl to index
 * their CA store by: the subject is in a certificate's first few hundred bytes, so only those are
 * decoded and nothing else is parsed (its key, extensions). Plain C, no allocation; in a header, as
 * it's small and each console's index is its only user. The full certificate is still parsed when a
 * handshake asks for a root, so a block this reads wrongly is only a wasted candidate */

/* How much of the DER is decoded: a subject past it is left to the caller's full parse */
#define VITALS_CA_PREFIX 1024u

/* The first bytes of a PEM block's DER (the block from its BEGIN line, NUL-terminated), up to
 * capacity: how many, or -1 when it isn't plain base64. Not Mbed TLS's decoder, which takes the same
 * time whatever the text (as for keys) and goes over the whole of it twice: the store is public */
static inline int vitals_ca_base64_prefix(const unsigned char *block, unsigned char *out, size_t capacity)
{
	const unsigned char *at = (const unsigned char *)strchr((const char *)block, '\n');
	size_t have = 0;
	uint32_t quantum = 0;
	int chars = 0;
	if (at == NULL)
		return -1;
	for (++at; *at != '\0' && *at != '-' && *at != '='; ++at) {
		unsigned char c = *at;
		uint32_t value;
		if (c >= 'A' && c <= 'Z')
			value = c - 'A';
		else if (c >= 'a' && c <= 'z')
			value = c - 'a' + 26;
		else if (c >= '0' && c <= '9')
			value = c - '0' + 52;
		else if (c == '+')
			value = 62;
		else if (c == '/')
			value = 63;
		else if (c == '\n' || c == '\r' || c == ' ' || c == '\t')
			continue;
		else
			return -1;
		quantum = (quantum << 6) | value;
		if (++chars == 4) {
			if (capacity - have < 3)
				return (int)have;
			out[have++] = (unsigned char)(quantum >> 16);
			out[have++] = (unsigned char)(quantum >> 8);
			out[have++] = (unsigned char)quantum;
			quantum = 0;
			chars = 0;
		}
	}
	/* The end's padding: 2 or 3 characters left are 1 or 2 bytes */
	if (chars == 2 && have < capacity) {
		out[have++] = (unsigned char)(quantum >> 4);
	} else if (chars == 3 && capacity - have >= 2) {
		out[have++] = (unsigned char)(quantum >> 10);
		out[have++] = (unsigned char)(quantum >> 2);
	} else if (chars == 1) {
		return -1;
	}
	return (int)have;
}

/* A DER element's tag and length at *p, *p moved to its contents: 0, 1 when the header runs past
 * end (more of the certificate is needed), -1 when it isn't tag or can't be DER. The contents aren't
 * checked against end: the outer elements run past what a prefix holds */
static inline int vitals_ca_der_header(const unsigned char **p, const unsigned char *end, unsigned char tag,
                                       size_t *length)
{
	const unsigned char *at = *p;
	if (at >= end)
		return 1;
	if (*at++ != tag)
		return -1;
	if (at >= end)
		return 1;
	size_t value = *at++;
	if (value & 0x80u) {
		size_t bytes = value & 0x7Fu;
		if (bytes == 0 || bytes > 4)
			return -1;
		if ((size_t)(end - at) < bytes)
			return 1;
		value = 0;
		while (bytes-- > 0)
			value = (value << 8) | *at++;
	}
	*p = at;
	*length = value;
	return 0;
}

/* The same, then past its contents, which must be there */
static inline int vitals_ca_der_skip(const unsigned char **p, const unsigned char *end, unsigned char tag)
{
	size_t length;
	int result = vitals_ca_der_header(p, end, tag, &length);
	if (result != 0)
		return result;
	if ((size_t)(end - *p) < length)
		return 1;
	*p += length;
	return 0;
}

/* A certificate's subject, as Mbed TLS finds it (x509_crt_parse_der_core): raw, with its header, as
 * its subject_raw; contents, without */
typedef struct VitalsCaSubject {
	const unsigned char *raw;
	size_t raw_length;
	const unsigned char *contents;
	size_t length;
} VitalsCaSubject;

/* The subject of a certificate's DER, or of its first bytes: tbsCertificate's version, serial,
 * signature algorithm, issuer and validity are stepped over, unchecked. 0, 1 when more of the DER is
 * needed, -1 when it isn't a certificate */
static inline int vitals_ca_der_subject(const unsigned char *p, const unsigned char *end, VitalsCaSubject *subject)
{
	const unsigned char sequence = 0x30; /* constructed SEQUENCE */
	size_t length;
	int result;
	/* Certificate, then tbsCertificate */
	if ((result = vitals_ca_der_header(&p, end, sequence, &length)) != 0 ||
	    (result = vitals_ca_der_header(&p, end, sequence, &length)) != 0)
		return result;
	/* version, [0] and optional */
	if (p < end && *p == 0xA0 && (result = vitals_ca_der_skip(&p, end, 0xA0)) != 0)
		return result;
	if ((result = vitals_ca_der_skip(&p, end, 0x02)) != 0) /* serial, an INTEGER */
		return result;
	for (int i = 0; i < 3; ++i) /* signature, issuer, validity */
		if ((result = vitals_ca_der_skip(&p, end, sequence)) != 0)
			return result;
	const unsigned char *raw = p;
	if ((result = vitals_ca_der_header(&p, end, sequence, &length)) != 0)
		return result;
	if ((size_t)(end - p) < length)
		return 1;
	subject->raw = raw;
	subject->raw_length = (size_t)(p - raw) + length;
	subject->contents = p;
	subject->length = length;
	return 0;
}

#endif
