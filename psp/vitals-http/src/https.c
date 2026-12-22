/* The app's certificates for the PSP's vitals-http (vh.h), as Sony's 6.61 libhttp keeps them
 * (../../docs/libhttp-https.md): sceHttpsInit's CA list (the first PEM block of each, as libssl
 * certificates, which sceHttpsGetCaList hands out), its client certificate (DER) and key (PEM text,
 * read at each handshake that asks for it). The CAs are trusted besides vitals' store: on vitals'
 * libssl as a store of the app's (tls.c), on Sony's by the chain check (tls_sony.c) */

#include "vh.h"

#include <string.h>

/* libssl's (imports.S) */
void *d2i_X509(void **out, const unsigned char **data, long length);
void X509_free(void *cert);
void *X509_get_issuer_name(void *cert);
int X509_NAME_cmp(const void *a, const void *b);
void *d2i_PrivateKey(int type, void **out, const unsigned char **data, long length);
void *PEM_ASN1_read_bio(void *d2i, const char *name, void *bio, void **out, void *callback, void *argument);
void EVP_PKEY_free(void *key);
void *BIO_new_memory(void);
int BIO_printf(void *bio, const char *format, ...);
int BIO_free(void *bio);
int SSL_get_client_CA_count(void *ssl);
void *SSL_get_client_CA(void *ssl, int index);
void *vitalsSslStoreNew(void);
int vitalsSslStoreAdd(void *store, const void *data, size_t size);
void vitalsSslStoreRelease(void *store);

static int initialized;
static void **ca_list;
static int ca_count;
static void *store;
static unsigned char *client_der;
static unsigned int client_size;
static char *key_text;

/* ---- PEM ---- */

static int base64_value(char c)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 26;
	if (c >= '0' && c <= '9')
		return c - '0' + 52;
	return c == '+' ? 62 : c == '/' ? 63 : -1;
}

/* The first PEM block of text (size bytes) decoded into a new buffer (vh_free it): its size, or a
 * libhttp error. As Sony's reader: from the line after the first '-' to the next line starting with
 * '-', the labels not checked; DER isn't taken */
static int pem_first_block(const char *text, unsigned int size, unsigned char **out)
{
	*out = NULL;
	const char *end = text + size;
	const char *at = memchr(text, '-', size);
	if (at == NULL)
		return VH_ERROR_SSL;
	at = memchr(at, '\n', (size_t)(end - at));
	if (at == NULL)
		return VH_ERROR_SSL;
	++at;
	const char *stop = at;
	while (stop < end && *stop != '-')
		++stop;
	if (stop >= end)
		return VH_ERROR_SSL;
	unsigned char *der = vh_alloc((size_t)(stop - at) * 3u / 4u + 3u);
	if (der == NULL)
		return VH_ERROR_OUT_OF_MEMORY;
	unsigned int used = 0, bits = 0, count = 0;
	for (const char *c = at; c < stop; ++c) {
		if (*c == '\r' || *c == '\n' || *c == ' ' || *c == '\t')
			continue;
		if (*c == '=')
			break;
		int value = base64_value(*c);
		if (value < 0) {
			vh_free(der);
			return VH_ERROR_SSL;
		}
		bits = bits << 6 | (unsigned)value;
		if (++count == 4) {
			der[used++] = (unsigned char)(bits >> 16);
			der[used++] = (unsigned char)(bits >> 8);
			der[used++] = (unsigned char)bits;
			bits = count = 0;
		}
	}
	if (count == 2)
		der[used++] = (unsigned char)(bits >> 4);
	else if (count == 3) {
		der[used++] = (unsigned char)(bits >> 10);
		der[used++] = (unsigned char)(bits >> 2);
	} else if (count == 1) {
		vh_free(der);
		return VH_ERROR_SSL;
	}
	if (used == 0) {
		vh_free(der);
		return VH_ERROR_SSL;
	}
	*out = der;
	return (int)used;
}

/* ---- set-up ---- */

int vh_https_ready(void)
{
	return initialized;
}

void vh_https_end(void)
{
	for (int i = 0; ca_list != NULL && i < ca_count; ++i)
		if (ca_list[i] != NULL)
			X509_free(ca_list[i]);
	vh_free(ca_list);
	ca_list = NULL;
	if (store != NULL)
		vitalsSslStoreRelease(store);
	store = NULL;
	vh_free(client_der);
	client_der = NULL;
	client_size = 0;
	vh_free(key_text);
	key_text = NULL;
	initialized = 0;
}

int vh_https_init(int count, const VhHttpsData *const *roots, const VhHttpsData *client, const VhHttpsData *key)
{
	if (initialized)
		return VH_ERROR_ALREADY_INITED;
	ca_count = 0;
	int rc = 0;
	if (roots != NULL && count > 0) {
		ca_count = count;
		if ((ca_list = vh_calloc((size_t)count, sizeof(*ca_list))) == NULL) {
			rc = VH_ERROR_OUT_OF_MEMORY;
			goto failed;
		}
		/* On vitals' libssl the same certificates as a store, trusted besides vitals' own */
		if (vh_tls_vitals_libssl() && (store = vitalsSslStoreNew()) == NULL) {
			rc = VH_ERROR_OUT_OF_MEMORY;
			goto failed;
		}
		for (int i = 0; i < count; ++i) {
			if (roots[i] == NULL || roots[i]->ptr == NULL) {
				rc = VH_ERROR_SSL;
				goto failed;
			}
			unsigned char *der;
			int size = pem_first_block(roots[i]->ptr, roots[i]->size, &der);
			if (size < 0) {
				rc = size;
				goto failed;
			}
			const unsigned char *at = der;
			ca_list[i] = d2i_X509(NULL, &at, size);
			if (ca_list[i] != NULL && store != NULL && vitalsSslStoreAdd(store, der, (size_t)size) != 0)
				VH_LOG("sceHttpsInit: CA %d not taken by the store", i);
			vh_free(der);
			if (ca_list[i] == NULL) {
				rc = VH_ERROR_SSL;
				goto failed;
			}
		}
	}
	if (client != NULL) {
		int size = client->ptr != NULL ? pem_first_block(client->ptr, client->size, &client_der) : VH_ERROR_SSL;
		if (size < 0) {
			rc = size;
			goto failed;
		}
		client_size = (unsigned int)size;
	}
	if (key != NULL) {
		if (key->ptr == NULL || (key_text = vh_alloc(key->size + 1u)) == NULL) {
			rc = key->ptr == NULL ? VH_ERROR_SSL : VH_ERROR_OUT_OF_MEMORY;
			goto failed;
		}
		memcpy(key_text, key->ptr, key->size);
		key_text[key->size] = '\0';
	}
	initialized = 1;
	VH_LOG("sceHttpsInit: %d CAs, client certificate %s, key %s", ca_count, client_der != NULL ? "yes" : "no",
	       key_text != NULL ? "yes" : "no");
	return 0;
failed:
	VH_LOG("sceHttpsInit(%d CAs): 0x%08X", count, (unsigned)rc);
	initialized = 1;
	vh_https_end();
	return rc;
}

int vh_https_init_empty(void)
{
	if (initialized)
		return VH_ERROR_ALREADY_INITED;
	ca_count = 0;
	ca_list = NULL;
	initialized = 1;
	return 0;
}

void *const *vh_https_ca_list(int *count)
{
	*count = ca_count;
	return ca_list;
}

void *vh_https_store(void)
{
	return initialized ? store : NULL;
}

int vh_https_has_client(void)
{
	return initialized && client_der != NULL;
}

/* libssl's client certificate callback (SSL_CTX_set_client_cert_cb), as Sony's: the certificate
 * and key, given only when the server's request names the certificate's issuer */
int vh_https_client_cert(void *ssl, void **cert, void **key)
{
	*cert = *key = NULL;
	if (client_der == NULL || key_text == NULL)
		return 0;
	const unsigned char *at = client_der;
	void *x509 = d2i_X509(NULL, &at, (long)client_size);
	void *pkey = NULL, *bio = BIO_new_memory();
	if (bio != NULL) {
		BIO_printf(bio, "%s", key_text);
		pkey = PEM_ASN1_read_bio((void *)d2i_PrivateKey, "PRIVATE KEY", bio, NULL, NULL, NULL);
		BIO_free(bio);
	}
	int match = 0;
	const void *issuer = x509 != NULL ? X509_get_issuer_name(x509) : NULL;
	int names = SSL_get_client_CA_count(ssl);
	for (int i = 0; issuer != NULL && i < names && !match; ++i) {
		const void *name = SSL_get_client_CA(ssl, i);
		match = name != NULL && X509_NAME_cmp(issuer, name) == 0;
	}
	VH_LOG("client certificate asked for: %s", x509 == NULL ? "unreadable" : pkey == NULL ? "its key unreadable"
	                                            : match ? "sent" : "its issuer isn't one the server names");
	if (x509 != NULL && pkey != NULL && match) {
		*cert = x509;
		*key = pkey;
		return 1;
	}
	if (x509 != NULL)
		X509_free(x509);
	if (pkey != NULL)
		EVP_PKEY_free(pkey);
	return 0;
}
