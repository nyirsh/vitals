/* TLS for the PSP's vitals-http (vh.h), on libssl, as Sony's libhttp has it: the connection through
 * sceSsl_lib's OpenSSL calls, which vitals-ssl (../../vitals-ssl) answers with TLS 1.2 and 1.3, and
 * vitals' additions to it (its VitalsSsl library, as on the Vita): a BIO over vitals-http's own
 * socket, so the timeouts and aborts stay this library's, and the server's certificate checked by
 * libssl against vitals' CA store with the decision left here, so only the checks the app's HTTPS
 * options keep refuse a server. A failure is reported as Sony's libhttp reports one: VH_ERROR_SSL,
 * with sceHttpsGetSslError's error and detail.
 *
 * The app sets libssl up (sceSslInit), as for Sony's libhttp; without it no connection starts. On
 * Sony's libssl (the Options' TLS off) the connection is tls_sony.c's */

#include "vh.h"

#include <stddef.h>
#include <stdint.h>

/* ---- libssl's functions (imports.S) ---- */

/* sceSsl_lib: OpenSSL's, under Sony's NIDs */
const void *TLSv1_client_method(void);
void *SSL_CTX_new(const void *method);
void SSL_CTX_free(void *context);
void SSL_CTX_set_verify(void *context, int mode, void *callback);
void *SSL_new(void *context);
void SSL_free(void *ssl);
void SSL_set_bio(void *ssl, void *read_bio, void *write_bio);
void SSL_set_connect_state(void *ssl);
int SSL_do_handshake(void *ssl);
int SSL_read(void *ssl, void *buffer, int size);
int SSL_write(void *ssl, const void *buffer, int size);
long BIO_ctrl(void *bio, int command, long value, void *pointer);
typedef int (*ClientCertCallback)(void *ssl, void **cert, void **key);
void SSL_CTX_set_client_cert_cb(void *context, ClientCertCallback callback);
void *d2i_X509(void **out, const unsigned char **data, long length);
void X509_free(void *cert);

/* VitalsSsl: vitals' own (psv/vitals-ssl/include/vitals_ssl.h) */
typedef int (*VitalsSslSend)(void *context, const unsigned char *data, size_t size);
typedef int (*VitalsSslReceive)(void *context, unsigned char *data, size_t size);
void *vitalsSslBioNew(VitalsSslSend send, VitalsSslReceive receive, void *context);
int vitalsSslCtxSetDeferredVerify(void *context, int deferred);
unsigned int vitalsSslGetVerifyResult(void *ssl);
unsigned int vitalsSslGetCertificateFlags(void *ssl);
int vitalsSslGetTlsError(void *ssl);
int vitalsSslTlsErrorIsMemory(int error);
const char *vitalsSslGetVersion(void *ssl);
const char *vitalsSslGetCiphersuite(void *ssl);
int vitalsSslCtxSetStore(void *context, void *store);
int vitalsSslGetPeerCertificate(void *ssl, int index, const unsigned char **der, size_t *size);
/* From sceSsl: an error before sceSslInit */
int sceSslGetUsedMemoryCurrent(unsigned int *memory);

/* BIO_ctrl's command for the server's name (SNI, and the certificate's host check) */
#define BIO_SET_HOST 100
/* SSL_CTX_set_verify's mode: check the server */
#define VERIFY_PEER 1
/* The most one SSL_read or SSL_write is given: a record's */
#define CHUNK 16384u

struct VhTls {
	/* On Sony's libssl (TLS off): tls_sony.c's, and nothing else here */
	VhSonyTls *sony;
	void *ssl;
	VhSocket *socket;
	/* The socket's own error, when the TLS failed under it: what the request reports */
	int io_error;
};

/* ---- the socket under it ---- */

static int bio_send(void *context, const unsigned char *data, size_t size)
{
	VhTls *tls = context;
	int rc = vh_net_send(tls->socket, data, size);
	if (rc < 0) {
		tls->io_error = rc;
		return rc;
	}
	return (int)size;
}

static int bio_recv(void *context, unsigned char *data, size_t size)
{
	VhTls *tls = context;
	int rc = vh_net_recv(tls->socket, data, size);
	if (rc < 0)
		tls->io_error = rc;
	return rc;
}

/* ---- connections ---- */

/* What libssl found wrong with the certificate, as sceHttpsGetSslError's detail, keeping only what
 * options check */
unsigned int vh_tls_detail(unsigned int found, unsigned int options)
{
	if ((options & VH_HTTPS_SERVER_VERIFY) == 0)
		return 0;
	unsigned int detail = 0;
	if ((found & VH_CERT_EXPIRED) && (options & VH_HTTPS_NOT_AFTER_CHECK))
		detail |= VH_SSL_DETAIL_NOT_AFTER;
	if ((found & VH_CERT_FUTURE) && (options & VH_HTTPS_NOT_BEFORE_CHECK))
		detail |= VH_SSL_DETAIL_NOT_BEFORE;
	if ((found & VH_CERT_HOSTNAME) && (options & VH_HTTPS_CN_CHECK))
		detail |= VH_SSL_DETAIL_CN_CHECK;
	if ((found & VH_CERT_UNKNOWN_CA) && (options & VH_HTTPS_KNOWN_CA_CHECK))
		detail |= VH_SSL_DETAIL_UNKNOWN_CA;
	if (found & (VH_CERT_INVALID | VH_CERT_INTERNAL))
		detail |= VH_SSL_DETAIL_INVALID_CERT;
	return detail;
}

/* The connection, its BIO on the socket and the server's name given: 0, or -1 */
static int setup(VhTls *tls, const char *host, unsigned int options)
{
	void *context = SSL_CTX_new(TLSv1_client_method());
	if (context == NULL)
		return -1;
	int verify = (options & VH_HTTPS_SERVER_VERIFY) != 0;
	SSL_CTX_set_verify(context, verify ? VERIFY_PEER : 0, NULL);
	/* Checked after the handshake, against what options keep */
	int rc = verify ? vitalsSslCtxSetDeferredVerify(context, 1) : 0;
	/* The app's CAs (sceHttpsInit), trusted besides vitals' store */
	void *store = vh_https_store();
	if (rc == 0 && store != NULL)
		rc = vitalsSslCtxSetStore(context, store);
	/* Its client certificate, only with the option, as Sony's */
	if (rc == 0 && (options & VH_HTTPS_CLIENT_VERIFY) != 0 && vh_https_has_client())
		SSL_CTX_set_client_cert_cb(context, vh_https_client_cert);
	if (rc == 0)
		tls->ssl = SSL_new(context);
	/* The connection keeps the context */
	SSL_CTX_free(context);
	if (rc != 0 || tls->ssl == NULL)
		return -1;
	void *bio = vitalsSslBioNew(bio_send, bio_recv, tls);
	if (bio == NULL)
		return -1;
	(void)BIO_ctrl(bio, BIO_SET_HOST, 0, (void *)host);
	SSL_set_bio(tls->ssl, bio, bio);
	SSL_set_connect_state(tls->ssl);
	return 0;
}

/* Whether libssl is vitals': its own call answers it, Sony's leaves the import unlinked (0x8002013A).
 * libssl is loaded before libhttp, which imports it, and stays while libhttp is */
static int vitals_libssl(void)
{
	static int known = -1;
	if (known < 0) {
		known = vitalsSslTlsErrorIsMemory(0) == 0;
		VH_LOG("libssl: %s", known ? "vitals'" : "Sony's (TLS off): its TLS, Sony's CA list");
	}
	return known;
}

int vh_tls_vitals_libssl(void)
{
	return vitals_libssl();
}

/* The app's SSL callback (sceHttpsSetSslCallback) asked about the server: the detail found and the
 * chain the server sent, as libssl certificates. 1 when it accepts */
static int ask_app(const VhHttpsCheck *check, void *ssl, unsigned int detail)
{
	enum { CHAIN = 10 };
	void *chain[CHAIN];
	int count = 0;
	const unsigned char *der;
	size_t size;
	while (count < CHAIN && vitalsSslGetPeerCertificate(ssl, count, &der, &size) == 0) {
		const unsigned char *at = der;
		if ((chain[count] = d2i_X509(NULL, &at, (long)size)) == NULL)
			break;
		++count;
	}
	int answer = check->callback(detail, chain, count, check->argument);
	for (int i = 0; i < count; ++i)
		X509_free(chain[i]);
	VH_LOG("the app's SSL callback: detail 0x%02X, a chain of %d: %d", detail, count, answer);
	return answer >= 0;
}

int vh_tls_upgrade_ready(void)
{
	/* libssl's pool before sceSslInit is an error */
	unsigned int used;
	return vitals_libssl() && sceSslGetUsedMemoryCurrent(&used) >= 0;
}

int vh_tls_start(VhTls **out, VhSocket *socket, const char *host, const VhHttpsCheck *check, int *ssl_error,
                 unsigned int *ssl_detail)
{
	unsigned int options = check->options;
	*out = NULL;
	*ssl_error = 0;
	*ssl_detail = 0;
	VhTls *tls = vh_calloc(1, sizeof(*tls));
	if (tls == NULL)
		return VH_ERROR_OUT_OF_MEMORY;
	tls->socket = socket;
	if (!vitals_libssl()) {
		int rc = vh_sony_tls_start(&tls->sony, socket, host, check, ssl_error, ssl_detail);
		if (rc != 0) {
			vh_free(tls);
			return rc;
		}
		*out = tls;
		return 0;
	}
	if (setup(tls, host, options) != 0) {
		VH_LOG("TLS set-up for %s failed: is libssl set up (sceSslInit)?", host);
		vh_tls_close(tls);
		*ssl_error = VH_SSL_ERROR_INTERNAL;
		*ssl_detail = VH_SSL_DETAIL_INTERNAL;
		return VH_ERROR_SSL;
	}
	uint64_t started = vh_clock_us();
	int rc = SSL_do_handshake(tls->ssl);
	unsigned int ms = (unsigned)((vh_clock_us() - started) / 1000u);
	unsigned int found = vitalsSslGetCertificateFlags(tls->ssl);
	if (rc != 1) {
		int io = tls->io_error, error = vitalsSslGetTlsError(tls->ssl);
		VH_LOG("TLS handshake with %s: -0x%04X%s, certificate 0x%02X, %u ms", host, (unsigned)-error,
		       io != 0 ? " (the socket's)" : "", found, ms);
		vh_tls_close(tls);
		if (io != 0) {
			*ssl_error = VH_SSL_ERROR_IO;
			return io;
		}
		if (found != 0 && (*ssl_detail = vh_tls_detail(found, options)) != 0) {
			*ssl_error = VH_SSL_ERROR_CERT;
			return VH_ERROR_SSL;
		}
		if (vitalsSslTlsErrorIsMemory(error))
			return VH_ERROR_OUT_OF_MEMORY;
		/* As the Vita's vitals-http: Mbed TLS's error in the detail */
		*ssl_error = VH_SSL_ERROR_HANDSHAKE;
		*ssl_detail = (unsigned int)error;
		return VH_ERROR_SSL;
	}
	unsigned int detail = vh_tls_detail(found, options);
	VH_LOG("TLS with %s: %s, %s, verify flags 0x%X, certificate 0x%02X, %u ms", host,
	       vitalsSslGetVersion(tls->ssl), vitalsSslGetCiphersuite(tls->ssl), vitalsSslGetVerifyResult(tls->ssl),
	       found, ms);
	/* As Sony's: the app's callback, when it has one, decides, whatever was found */
	int refused = check->callback != NULL ? !ask_app(check, tls->ssl, detail) : detail != 0;
	if (refused) {
		vh_tls_close(tls);
		*ssl_error = VH_SSL_ERROR_CERT;
		*ssl_detail = detail;
		return VH_ERROR_SSL;
	}
	*out = tls;
	return 0;
}

int vh_tls_send(VhTls *tls, const void *data, size_t size)
{
	if (tls->sony != NULL)
		return vh_sony_tls_send(tls->sony, data, size);
	const unsigned char *at = data;
	while (size != 0) {
		int chunk = (int)(size > CHUNK ? CHUNK : size);
		int rc = SSL_write(tls->ssl, at, chunk);
		if (rc <= 0) {
			VH_LOG("TLS write: %d, -0x%04X", rc, (unsigned)-vitalsSslGetTlsError(tls->ssl));
			return tls->io_error != 0 ? tls->io_error : VH_ERROR_SSL;
		}
		at += rc;
		size -= (size_t)rc;
	}
	return 0;
}

int vh_tls_recv(VhTls *tls, void *data, size_t size)
{
	if (tls->sony != NULL)
		return vh_sony_tls_recv(tls->sony, data, size);
	tls->io_error = 0;
	/* TLS 1.3's session tickets are read through on the way to the data */
	int rc = SSL_read(tls->ssl, data, (int)(size > CHUNK ? CHUNK : size));
	if (rc > 0)
		return rc;
	/* close_notify, or a server that closes without it, both end the response */
	if (rc == 0)
		return 0;
	if (tls->io_error != 0)
		return tls->io_error;
	VH_LOG("TLS read: %d, -0x%04X", rc, (unsigned)-vitalsSslGetTlsError(tls->ssl));
	return VH_ERROR_SSL;
}

void vh_tls_rebind(VhTls *tls, VhSocket *socket)
{
	if (tls == NULL)
		return;
	tls->socket = socket;
	if (tls->sony != NULL)
		vh_sony_tls_rebind(tls->sony, socket);
}

/* The connection and its BIO; the socket stays the request's */
void vh_tls_close(VhTls *tls)
{
	if (tls == NULL)
		return;
	if (tls->sony != NULL)
		vh_sony_tls_close(tls->sony);
	if (tls->ssl != NULL)
		SSL_free(tls->ssl);
	vh_free(tls);
}
