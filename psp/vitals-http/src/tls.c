/* TLS for the PSP's vitals-http (vh.h): TLS 1.2 and 1.3 with Mbed TLS 4.2 over a VhSocket, the
 * server's certificate checked against vitals' CA store (Mozilla's bundle and the user's own
 * certificates), each root read from the file when a chain needs it (the shared CA index,
 * psv/vitals-ssl/src/ca_index.c), and the checks the app's HTTPS options keep. A failure is
 * reported as Sony's libhttp reports one: VH_ERROR_SSL, with sceHttpsGetSslError's error and detail */

#include "vh.h"
#include "ca_index.h"

#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <pspiofilemgr.h>
#include <string.h>

struct VhTls {
	mbedtls_ssl_context ssl;
	mbedtls_ssl_config config;
	VhSocket *socket;
	/* The socket's own error, when the TLS failed under it: what the request reports */
	int io_error;
};

/* A bio error that isn't Mbed TLS's: the socket's, in io_error */
#define BIO_FAILED (-0x7A00)

/* ---- the CA store: the bundle, then the user's certificates, read as one ---- */

static VitalsCaIndex index_;
/* 0 not built, 1 built, -1 failed (no https verification can succeed then) */
static int index_state;
static uint32_t bundle_size;

static uint32_t file_size(const char *path)
{
	SceIoStat status;
	return sceIoGetstat(path, &status) >= 0 ? (uint32_t)status.st_size : 0;
}

static int read_file(const char *path, uint32_t offset, void *buffer, uint32_t size)
{
	SceUID fd = sceIoOpen(path, PSP_O_RDONLY, 0);
	if (fd < 0)
		return fd;
	int result = sceIoLseek32(fd, (int)offset, PSP_SEEK_SET) < 0 ? -1 : sceIoRead(fd, buffer, size);
	sceIoClose(fd);
	return result;
}

/* The bundle, a line break, then custom-certs.pem */
static int store_read(void *context, uint32_t offset, void *buffer, uint32_t size)
{
	(void)context;
	unsigned char *out = buffer;
	uint32_t done = 0;
	if (offset < bundle_size) {
		uint32_t part = bundle_size - offset < size ? bundle_size - offset : size;
		int got = read_file(VH_CA_BUNDLE, offset, out, part);
		if (got < 0)
			return got;
		done = (uint32_t)got;
		if (done < part)
			return (int)done;
	}
	if (done < size && offset + done == bundle_size) {
		out[done++] = '\n';
	}
	if (done < size && offset + done > bundle_size) {
		int got = read_file(VH_CA_CUSTOM, offset + done - bundle_size - 1, out + done, size - done);
		if (got > 0)
			done += (uint32_t)got;
	}
	return (int)done;
}

static int index_ready(void)
{
	vh_lock();
	if (index_state == 0) {
		bundle_size = file_size(VH_CA_BUNDLE);
		uint64_t started = vh_clock_us();
		int rc = bundle_size == 0 ? -1 : vitals_ca_index_build(&index_, store_read, NULL);
		index_state = rc == 0 ? 1 : -1;
		VH_LOG("CA store %s: %s, %u roots, %u ms", VH_CA_BUNDLE, rc == 0 ? "indexed" : "unusable",
		       (unsigned)index_.count, (unsigned)((vh_clock_us() - started) / 1000u));
	}
	int ready = index_state == 1;
	vh_unlock();
	return ready;
}

static int find_issuers(void *context, const mbedtls_x509_crt *child, mbedtls_x509_crt **candidates)
{
	(void)context;
	*candidates = NULL;
	return index_ready() ? vitals_ca_index_find(&index_, child, candidates) : 0;
}

void vh_tls_term(void)
{
	vh_lock();
	if (index_state == 1)
		vitals_ca_index_free(&index_);
	index_state = 0;
	vh_unlock();
}

/* ---- the socket under it ---- */

static int bio_send(void *context, const unsigned char *data, size_t size)
{
	VhTls *tls = context;
	int rc = vh_net_send(tls->socket, data, size);
	if (rc < 0) {
		tls->io_error = rc;
		return BIO_FAILED;
	}
	return (int)size;
}

static int bio_recv(void *context, unsigned char *data, size_t size)
{
	VhTls *tls = context;
	int rc = vh_net_recv(tls->socket, data, size);
	if (rc < 0) {
		tls->io_error = rc;
		return BIO_FAILED;
	}
	return rc;
}

/* ---- connections ---- */

/* Mbed TLS's verification flags as sceHttpsGetSslError's detail, keeping only what options check */
static unsigned int detail_of(uint32_t flags, unsigned int options)
{
	unsigned int detail = 0;
	if ((flags & MBEDTLS_X509_BADCERT_EXPIRED) && (options & VH_HTTPS_NOT_AFTER_CHECK))
		detail |= VH_SSL_DETAIL_NOT_AFTER;
	if ((flags & MBEDTLS_X509_BADCERT_FUTURE) && (options & VH_HTTPS_NOT_BEFORE_CHECK))
		detail |= VH_SSL_DETAIL_NOT_BEFORE;
	if ((flags & MBEDTLS_X509_BADCERT_CN_MISMATCH) && (options & VH_HTTPS_CN_CHECK))
		detail |= VH_SSL_DETAIL_CN_CHECK;
	if ((flags & MBEDTLS_X509_BADCERT_NOT_TRUSTED) && (options & VH_HTTPS_KNOWN_CA_CHECK))
		detail |= VH_SSL_DETAIL_UNKNOWN_CA;
	uint32_t other = flags & ~(uint32_t)(MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE |
	                                    MBEDTLS_X509_BADCERT_CN_MISMATCH | MBEDTLS_X509_BADCERT_NOT_TRUSTED);
	if (other != 0)
		detail |= VH_SSL_DETAIL_INVALID_CERT;
	return (options & VH_HTTPS_SERVER_VERIFY) ? detail : 0;
}

int vh_tls_start(VhTls **out, VhSocket *socket, const char *host, unsigned int options, int *ssl_error,
                 unsigned int *ssl_detail)
{
	*out = NULL;
	*ssl_error = 0;
	*ssl_detail = 0;
	VhTls *tls = vh_calloc(1, sizeof(*tls));
	if (tls == NULL)
		return VH_ERROR_OUT_OF_MEMORY;
	tls->socket = socket;
	mbedtls_ssl_init(&tls->ssl);
	mbedtls_ssl_config_init(&tls->config);
	int rc = mbedtls_ssl_config_defaults(&tls->config, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
	                                     MBEDTLS_SSL_PRESET_DEFAULT);
	if (rc == 0) {
		mbedtls_ssl_conf_min_tls_version(&tls->config, MBEDTLS_SSL_VERSION_TLS1_2);
		mbedtls_ssl_conf_max_tls_version(&tls->config, MBEDTLS_SSL_VERSION_TLS1_3);
		/* Checked after the handshake, against what options keep */
		mbedtls_ssl_conf_authmode(&tls->config, (options & VH_HTTPS_SERVER_VERIFY) ? MBEDTLS_SSL_VERIFY_OPTIONAL
		                                                                            : MBEDTLS_SSL_VERIFY_NONE);
		mbedtls_ssl_conf_ca_cb(&tls->config, find_issuers, NULL);
		rc = mbedtls_ssl_setup(&tls->ssl, &tls->config);
	}
	if (rc == 0)
		rc = mbedtls_ssl_set_hostname(&tls->ssl, host);
	if (rc != 0) {
		VH_LOG("TLS set-up for %s: -0x%04X", host, (unsigned)-rc);
		vh_tls_close(tls);
		*ssl_error = VH_SSL_ERROR_INTERNAL;
		*ssl_detail = VH_SSL_DETAIL_INTERNAL;
		return rc == MBEDTLS_ERR_SSL_ALLOC_FAILED ? VH_ERROR_OUT_OF_MEMORY : VH_ERROR_SSL;
	}
	mbedtls_ssl_set_bio(&tls->ssl, tls, bio_send, bio_recv, NULL);
	uint64_t started = vh_clock_us();
	while ((rc = mbedtls_ssl_handshake(&tls->ssl)) != 0)
		if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE)
			break;
	unsigned int ms = (unsigned)((vh_clock_us() - started) / 1000u);
	if (rc != 0) {
		int io = tls->io_error;
		VH_LOG("TLS handshake with %s: -0x%04X%s, %u ms", host, (unsigned)-rc, io != 0 ? " (the socket's)" : "", ms);
		vh_tls_close(tls);
		if (io != 0) {
			*ssl_error = VH_SSL_ERROR_IO;
			return io;
		}
		/* As the Vita's vitals-http: Mbed TLS's error in the detail */
		*ssl_error = VH_SSL_ERROR_HANDSHAKE;
		*ssl_detail = (unsigned int)rc;
		return VH_ERROR_SSL;
	}
	uint32_t flags = mbedtls_ssl_get_verify_result(&tls->ssl);
	unsigned int detail = detail_of(flags, options);
	VH_LOG("TLS with %s: %s, %s, verify flags 0x%X, %u ms", host, mbedtls_ssl_get_version(&tls->ssl),
	       mbedtls_ssl_get_ciphersuite(&tls->ssl), (unsigned)flags, ms);
	if (detail != 0) {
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
	const unsigned char *at = data;
	while (size != 0) {
		int rc = mbedtls_ssl_write(&tls->ssl, at, size);
		if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE)
			continue;
		if (rc < 0) {
			VH_LOG("TLS write: -0x%04X", (unsigned)-rc);
			return tls->io_error != 0 ? tls->io_error : VH_ERROR_SSL;
		}
		at += rc;
		size -= (size_t)rc;
	}
	return 0;
}

int vh_tls_recv(VhTls *tls, void *data, size_t size)
{
	for (;;) {
		int rc = mbedtls_ssl_read(&tls->ssl, data, size);
		if (rc >= 0)
			return rc;
		if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE ||
		    rc == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET)
			continue;
		/* The server's end of the connection */
		if (rc == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || rc == MBEDTLS_ERR_SSL_CONN_EOF)
			return 0;
		VH_LOG("TLS read: -0x%04X", (unsigned)-rc);
		return tls->io_error != 0 ? tls->io_error : VH_ERROR_SSL;
	}
}

void vh_tls_close(VhTls *tls)
{
	if (tls == NULL)
		return;
	mbedtls_ssl_free(&tls->ssl);
	mbedtls_ssl_config_free(&tls->config);
	vh_free(tls);
}
