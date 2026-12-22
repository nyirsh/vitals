/* vitals-http's TLS on Sony's libssl (the Options' TLS off), as the Vita's vitals-http has it
 * (psv/vitals-http/src/tls_sony.c), so the redirects and the rest of vitals' HTTP stay on with Sony's
 * TLS: for a server only Sony's TLS 1.0 reaches. It is what Sony's libhttp does
 * (../docs/libssl-internal.md): a socket BIO, verify mode 5, and the server's chain checked here,
 * in libssl's verify callback, with libssl's certificate calls: the order of the chain, each
 * certificate's signature by the next, issuers that are CAs, the dates, the host name, and the last
 * issuer among Sony's CA list. Sony's libhttp has that list from the flash (sceCertLoader); here it
 * is ms0:/vitals/system/sony-certs.pem, the same certificates, which the installer puts there.
 *
 * Only functions Sony's libssl exports are called (all of them among the 54 its libhttp imports),
 * none of vitals-ssl's own: their imports aren't linked under Sony's, and calling one would crash
 * the game */

#include "vh.h"

#include "vitals/ca_scan.h"
#include "vitals/path.h"
#include "vitals/storage.h"
#include "vitals_psp.h"

#include <pspiofilemgr.h>
#include <pspnet_inet.h>
#include <psprtc.h>
#include <string.h>

/* ---- libssl's functions (imports.S): OpenSSL's under Sony's NIDs, and Sony's certificate calls ---- */

typedef int (*SonyVerify)(void *ssl, void *certificates[], int count, void *argument, int *reason);
const void *TLSv1_client_method(void);
void *SSL_CTX_new(const void *method);
void SSL_CTX_free(void *context);
void SSL_CTX_set_verify(void *context, int mode, void *callback);
void SSL_CTX_set_cert_verify_callback(void *context, SonyVerify callback, void *argument);
void *SSL_new(void *context);
void SSL_free(void *ssl);
void SSL_set_bio(void *ssl, void *read_bio, void *write_bio);
void SSL_set_connect_state(void *ssl);
int SSL_do_handshake(void *ssl);
int SSL_read(void *ssl, void *buffer, int size);
int SSL_write(void *ssl, const void *buffer, int size);
int SSL_get_error(void *ssl, int returned);
void *BIO_new_socket(int fd, int close_flag);
typedef int (*ClientCertCallback)(void *ssl, void **cert, void **key);
void SSL_CTX_set_client_cert_cb(void *context, ClientCertCallback callback);
void CRYPTO_free(void *pointer);
void *d2i_X509(void **out, const unsigned char **data, long length);
void X509_free(void *cert);
int X509_verify(void *cert, void *key);
void *X509_get_pubkey(void *cert);
void *X509_get_subject_name(void *cert);
void *X509_get_issuer_name(void *cert);
int X509_NAME_cmp(const void *a, const void *b);
int X509_NAME_entry_count(const void *name);
const void *X509_NAME_get_entry(const void *name, int index);
/* Sony's (libssl-internal.md): an entry's parts; an extension's value by its 2.5.29.x OID;
 * basicConstraints; the dates as text, to CRYPTO_free */
int sony_name_entry_parts(const void *entry, int *oid_tag, const unsigned char **oid, int *oid_length,
                          int *value_tag, const unsigned char **value, int *value_length);
int sony_extension(void *cert, const unsigned char *oid, int *critical, const unsigned char **data, int *length);
int sony_basic_constraints(void *cert, int *critical, int *path_length, int *ca);
int sony_not_after(void *cert, int *tag, char **text, int *length);
int sony_not_before(void *cert, int *tag, char **text, int *length);

/* What libhttp gives SSL_CTX_set_verify: the server checked, failing without a certificate */
#define VERIFY_MODE 5
/* SSL_get_error's */
#define SSL_ERROR_WANT_READ 2
#define SSL_ERROR_WANT_WRITE 3
#define SSL_ERROR_SYSCALL 5
#define SSL_ERROR_ZERO_RETURN 6
/* The verify callback's reason for a refusal: bad_certificate */
#define REASON_REFUSED 42
/* sceNetInet's errno for a timeout (net.c's) */
#define NET_EAGAIN 11
#define NET_ETIMEDOUT 116
/* The longest chain looked at; the CA list's file at most */
#define CHAIN_MAX 10
#define CA_LIST VITALS_SYSTEM_DIRECTORY "/sony-certs.pem"
#define CA_LIST_LIMIT (1024u * 1024u)
#define CA_LIST_CHUNK 1024u
/* A certificate's DER at most: the scanner's longest block, decoded */
#define DER_MAX (VITALS_CA_SCAN_BLOCK / 4u * 3u)
/* The most one SSL_read or SSL_write is given */
#define CHUNK 16384u

struct VhSonyTls {
	void *context, *ssl;
	VhSocket *socket;
	const char *host;
	unsigned int options;
	VhHttpsCheck check;
	/* What the verify callback found, and whether it refused the server */
	unsigned int found;
	int refused;
};

/* ---- dates ---- */

static int digits(const char *text, int count)
{
	int value = 0;
	for (int i = 0; i < count; ++i) {
		if (text[i] < '0' || text[i] > '9')
			return -1;
		value = value * 10 + (text[i] - '0');
	}
	return value;
}

/* A certificate's time, UTCTime's "YYMMDDHHMMSSZ" or GeneralizedTime's "YYYYMMDDHHMMSSZ", as
 * YYYYMMDDHHMMSS (so times compare as numbers); 0 when it can't be read */
static uint64_t time_value(const char *text, int length)
{
	int year, at;
	if (length == 13) {
		year = digits(text, 2);
		year = year < 0 ? -1 : year < 50 ? 2000 + year : 1900 + year;
		at = 2;
	} else if (length == 15) {
		year = digits(text, 4);
		at = 4;
	} else
		return 0;
	int rest = digits(text + at, 10);
	if (year < 0 || rest < 0 || text[at + 10] != 'Z')
		return 0;
	/* MMDDHHMMSS fits an int: up to 1231235959 */
	return (uint64_t)year * 10000000000ull + (uint64_t)(unsigned)rest;
}

static uint64_t now_value(void)
{
	ScePspDateTime now;
	if (sceRtcGetCurrentClock(&now, 0) < 0)
		return 0;
	return (uint64_t)now.year * 10000000000ull + (uint64_t)now.month * 100000000ull + (uint64_t)now.day * 1000000ull +
	       (uint64_t)now.hour * 10000ull + (uint64_t)now.minute * 100ull + (uint64_t)now.second;
}

static uint64_t cert_time(void *cert, int after)
{
	int tag = 0, length = 0;
	char *text = NULL;
	if (!(after ? sony_not_after(cert, &tag, &text, &length) : sony_not_before(cert, &tag, &text, &length)) ||
	    text == NULL)
		return 0;
	uint64_t value = time_value(text, length);
	VH_VERBOSE("  %s: tag %d, %d bytes \"%.*s\" -> %llu", after ? "notAfter" : "notBefore", tag, length,
	           length > 0 && length < 32 ? length : 0, text, (unsigned long long)value);
	CRYPTO_free(text);
	return value;
}

static unsigned int check_times(void *certificates[], int count)
{
	uint64_t now = now_value();
	VH_VERBOSE("  now %llu", (unsigned long long)now);
	if (now == 0)
		return VH_CERT_INTERNAL;
	unsigned int found = 0;
	for (int i = 0; i < count; ++i) {
		uint64_t after = cert_time(certificates[i], 1), before = cert_time(certificates[i], 0);
		if (after == 0 || before == 0)
			found |= VH_CERT_INVALID;
		if (after != 0 && now > after)
			found |= VH_CERT_EXPIRED;
		if (before != 0 && now < before)
			found |= VH_CERT_FUTURE;
	}
	return found;
}

/* ---- the host name: subjectAltName's names and addresses, else the subject's common names ---- */

static int lower(int c)
{
	return c >= 'A' && c <= 'Z' ? c + 32 : c;
}

static int same_text(const unsigned char *a, const char *b, size_t length)
{
	for (size_t i = 0; i < length; ++i)
		if (lower(a[i]) != lower((unsigned char)b[i]))
			return 0;
	return 1;
}

/* A certificate's DNS name against the host: the same, or "*.rest" for one label in front of rest */
static int dns_matches(const unsigned char *name, size_t length, const char *host)
{
	size_t host_length = strlen(host);
	if (length == host_length && same_text(name, host, length))
		return 1;
	if (length < 3 || name[0] != '*' || name[1] != '.')
		return 0;
	const char *dot = strchr(host, '.');
	if (dot == NULL || dot == host)
		return 0;
	size_t rest = host_length - (size_t)(dot + 1 - host);
	return rest == length - 2 && same_text(name + 2, dot + 1, rest);
}

static int ipv4(const char *host, unsigned char out[4])
{
	for (int i = 0; i < 4; ++i) {
		int value = 0, count = 0;
		while (*host >= '0' && *host <= '9' && count < 3) {
			value = value * 10 + (*host++ - '0');
			++count;
		}
		if (count == 0 || value > 255 || (i < 3 ? *host++ != '.' : *host != '\0'))
			return 0;
		out[i] = (unsigned char)value;
	}
	return 1;
}

/* A DER element's header at *p: its tag, and its contents' length (*p moved to them); -1 */
static long der_element(const unsigned char **p, const unsigned char *end, int *tag)
{
	if (end - *p < 2)
		return -1;
	*tag = *(*p)++;
	unsigned long length = *(*p)++;
	if (length & 0x80u) {
		unsigned int bytes = length & 0x7Fu;
		if (bytes == 0 || bytes > 3 || (size_t)(end - *p) < bytes)
			return -1;
		length = 0;
		while (bytes-- != 0)
			length = (length << 8) | *(*p)++;
	}
	return length > (unsigned long)(end - *p) ? -1 : (long)length;
}

/* subjectAltName against the host: 1 matched, 0 not, -1 when it names no DNS name or address */
static int san_matches(const unsigned char *der, int size, const char *host)
{
	const unsigned char *p = der, *end = der + size;
	int tag = 0;
	long length = der_element(&p, end, &tag);
	/* The extension's value may come still in its OCTET STRING */
	if (length >= 0 && tag == 0x04) {
		end = p + length;
		length = der_element(&p, end, &tag);
	}
	if (length < 0 || tag != 0x30)
		return -1;
	end = p + length;
	unsigned char address[4];
	int is_address = ipv4(host, address), named = 0;
	while (p < end) {
		length = der_element(&p, end, &tag);
		if (length < 0)
			break;
		/* [2] dNSName, [7] iPAddress */
		if (tag == 0x82) {
			named = 1;
			if (!is_address && dns_matches(p, (size_t)length, host))
				return 1;
		} else if (tag == 0x87) {
			named = 1;
			if (is_address && length == 4 && memcmp(p, address, 4) == 0)
				return 1;
		}
		p += length;
	}
	return named ? 0 : -1;
}

static int host_matches(void *cert, const char *host)
{
	static const unsigned char san_oid[3] = {0x55, 0x1D, 0x11};
	static const unsigned char cn_oid[3] = {0x55, 0x04, 0x03};
	const unsigned char *data = NULL;
	int length = 0;
	int has_san = sony_extension(cert, san_oid, NULL, &data, &length);
	VH_VERBOSE("  subjectAltName: %d, %d bytes (%02X %02X %02X %02X)", has_san, length,
	           data != NULL && length > 0 ? data[0] : 0, data != NULL && length > 1 ? data[1] : 0,
	           data != NULL && length > 2 ? data[2] : 0, data != NULL && length > 3 ? data[3] : 0);
	if (has_san && data != NULL) {
		int matched = san_matches(data, length, host);
		VH_VERBOSE("  subjectAltName against %s: %d", host, matched);
		if (matched >= 0)
			return matched;
	}
	const void *name = X509_get_subject_name(cert);
	int count = name != NULL ? X509_NAME_entry_count(name) : 0;
	VH_VERBOSE("  subject %p: %d entries", name, count);
	for (int i = 0; i < count; ++i) {
		const unsigned char *oid = NULL, *value = NULL;
		int oid_length = 0, value_length = 0;
		const void *entry = X509_NAME_get_entry(name, i);
		int parts = entry != NULL ? sony_name_entry_parts(entry, NULL, &oid, &oid_length, NULL, &value, &value_length) : -1;
		VH_VERBOSE("  entry %d: %p, %d, oid %d bytes (%02X %02X %02X), value \"%.*s\"", i, entry, parts, oid_length,
		           oid != NULL && oid_length > 0 ? oid[0] : 0, oid != NULL && oid_length > 1 ? oid[1] : 0,
		           oid != NULL && oid_length > 2 ? oid[2] : 0, value != NULL && value_length > 0 && value_length < 80 ? value_length : 0,
		           value != NULL ? (const char *)value : "");
		if (entry != NULL && parts && oid != NULL &&
		    oid_length == 3 && memcmp(oid, cn_oid, 3) == 0 && value != NULL &&
		    dns_matches(value, (size_t)value_length, host))
			return 1;
	}
	return 0;
}

/* ---- the chain ---- */

/* cert's issuer is issuer's subject: 1 when issuer's key checks cert's signature, -1 when it
 * doesn't, 0 for another issuer */
static int issued_by(void *cert, void *issuer)
{
	const void *issuer_name = X509_get_issuer_name(cert), *subject = X509_get_subject_name(issuer);
	if (issuer_name == NULL || subject == NULL || X509_NAME_cmp(issuer_name, subject) != 0)
		return 0;
	/* The key stays the certificate's: Sony's libhttp doesn't free it either */
	void *key = X509_get_pubkey(issuer);
	if (key == NULL) {
		VH_VERBOSE("  issuer's key: none");
		return -1;
	}
	int verified = X509_verify(cert, key);
	VH_VERBOSE("  signature by the issuer: %d", verified);
	return verified == 1 ? 1 : -1;
}

typedef struct {
	SceUID fd;
	void *cert;
	unsigned char *der;
	/* 1 when a CA of the list issued cert, -1 when one with its name didn't sign it */
	int result;
	int blocks, parsed;
} RootSearch;

static int read_ca_list(void *context, uint32_t offset, void *buffer, uint32_t size)
{
	RootSearch *search = context;
	if (sceIoLseek32(search->fd, (int)offset, PSP_SEEK_SET) != (int)offset)
		return -1;
	return sceIoRead(search->fd, buffer, size);
}

static int base64_value(unsigned char c)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 26;
	if (c >= '0' && c <= '9')
		return c - '0' + 52;
	return c == '+' ? 62 : c == '/' ? 63 : -1;
}

/* A PEM block's certificate: its DER, into out (DER_MAX bytes); its size, 0 when it isn't one */
static size_t pem_der(const unsigned char *block, size_t length, unsigned char *out)
{
	static const char begin[] = "-----BEGIN CERTIFICATE-----";
	if (length < sizeof(begin) - 1 || memcmp(block, begin, sizeof(begin) - 1) != 0)
		return 0;
	const unsigned char *p = memchr(block, '\n', length), *end = block + length;
	if (p == NULL)
		return 0;
	size_t size = 0;
	unsigned int bits = 0, count = 0;
	for (++p; p < end && *p != '-'; ++p) {
		int value = base64_value(*p);
		if (value < 0)
			continue;
		bits = (bits << 6) | (unsigned)value;
		if (++count == 4) {
			if (size + 3 > DER_MAX)
				return 0;
			out[size++] = (unsigned char)(bits >> 16);
			out[size++] = (unsigned char)(bits >> 8);
			out[size++] = (unsigned char)bits;
			bits = count = 0;
		}
	}
	/* "==" and "=" padding: the bits left over */
	if (count == 3 && size + 2 <= DER_MAX) {
		out[size++] = (unsigned char)(bits >> 10);
		out[size++] = (unsigned char)(bits >> 2);
	} else if (count == 2 && size + 1 <= DER_MAX)
		out[size++] = (unsigned char)(bits >> 4);
	return size;
}

static int found_block(void *context, const unsigned char *block, size_t length, uint32_t start, uint32_t end)
{
	(void)start, (void)end;
	RootSearch *search = context;
	size_t size = pem_der(block, length, search->der);
	if (size == 0)
		return 0;
	const unsigned char *p = search->der;
	void *root = d2i_X509(NULL, &p, (long)size);
	++search->blocks;
	if (root == NULL)
		return 0;
	++search->parsed;
	int issued = issued_by(search->cert, root);
	X509_free(root);
	if (issued != 0)
		VH_VERBOSE("  CA list: certificate %d names the issuer: %d", search->blocks, issued);
	if (issued > 0) {
		search->result = 1;
		return 1;
	}
	if (issued < 0)
		search->result = -1;
	return 0;
}

/* Whether a CA of Sony's list issued cert: 1, 0 when none did, -1 when one with its issuer's name
 * didn't sign it, VH_CERT_INTERNAL's -2 when the list can't be read */
static int issued_by_root(void *cert)
{
	RootSearch search = {-1, cert, NULL, 0, 0, 0};
	VitalsCaScanner *scanner = vh_alloc(VITALS_CA_SCANNER_SIZE(CA_LIST_CHUNK));
	search.der = vh_alloc(DER_MAX);
	char path[VITALS_STORAGE_PATH_MAX];
	search.fd = sceIoOpen(vitals_psp_path(CA_LIST, path, sizeof(path)), PSP_O_RDONLY, 0);
	int rc = -1;
	if (scanner != NULL && search.der != NULL && search.fd >= 0) {
		scanner->chunk_size = CA_LIST_CHUNK;
		rc = vitals_ca_scan(scanner, CA_LIST_LIMIT, read_ca_list, &search, found_block, &search);
	} else
		VH_LOG("Sony's CA list: %s", search.fd < 0 ? "can't open sony-certs.pem" : "out of memory");
	if (search.fd >= 0)
		sceIoClose(search.fd);
	vh_free(search.der);
	vh_free(scanner);
	VH_VERBOSE("  CA list: scan %d, %d certificates, %d read: %d", rc, search.blocks, search.parsed, search.result);
	return rc < 0 ? -2 : search.result;
}

/* Up from the server's certificate, through the ones it sent, to one Sony's list issued */
static unsigned int check_chain(void *certificates[], int count)
{
	unsigned int found = 0;
	int used[CHAIN_MAX] = {0};
	if (count > CHAIN_MAX)
		count = CHAIN_MAX;
	void *cert = certificates[0];
	for (int i = 0; i < count; ++i)
		VH_VERBOSE("  chain %d: %p", i, certificates[i]);
	for (int depth = 1; depth < count; ++depth) {
		int next = -1, issued = 0;
		for (int i = 1; i < count && next < 0; ++i) {
			if (used[i] || (issued = issued_by(cert, certificates[i])) == 0)
				continue;
			if (issued < 0)
				return found | VH_CERT_INVALID | VH_CERT_UNKNOWN_CA;
			next = i;
		}
		if (next < 0)
			break;
		used[next] = 1;
		/* An issuer that says it isn't a CA */
		int ca = 1;
		if (sony_basic_constraints(certificates[next], NULL, NULL, &ca) && !ca)
			found |= VH_CERT_INVALID;
		cert = certificates[next];
	}
	/* The app's CAs (sceHttpsInit) first, then Sony's list */
	int loaded = 0;
	void *const *list = vh_https_ca_list(&loaded);
	int root = 0;
	for (int i = 0; list != NULL && i < loaded && root <= 0; ++i)
		if (list[i] != NULL && (root = issued_by(cert, list[i])) > 0)
			VH_VERBOSE("  issued by the app's CA %d", i);
	if (root <= 0)
		root = issued_by_root(cert);
	if (root == -2)
		return found | VH_CERT_INTERNAL | VH_CERT_UNKNOWN_CA;
	if (root < 0)
		found |= VH_CERT_INVALID;
	if (root <= 0)
		found |= VH_CERT_UNKNOWN_CA;
	return found;
}

/* libssl's verify callback, as Sony's libhttp's: the whole check, the decision the HTTPS options'
 * (vh_tls_detail) */
static int verify(void *ssl, void *certificates[], int count, void *argument, int *reason)
{
	(void)ssl;
	VhSonyTls *tls = argument;
	unsigned int found = 0;
	if ((tls->options & VH_HTTPS_SERVER_VERIFY) != 0 && certificates != NULL && count > 0) {
		uint64_t started = vh_clock_us();
		found = check_times(certificates, count) | check_chain(certificates, count);
		if ((tls->options & VH_HTTPS_CN_CHECK) != 0 && !host_matches(certificates[0], tls->host))
			found |= VH_CERT_HOSTNAME;
		VH_VERBOSE("Sony's TLS: %s's chain of %d, certificate 0x%02X, %u ms", tls->host, count, found,
		           (unsigned)((vh_clock_us() - started) / 1000u));
	}
	tls->found = found;
	unsigned int detail = vh_tls_detail(found, tls->options);
	/* As Sony's: the app's callback, when it has one, decides, whatever was found */
	if (tls->check.callback != NULL) {
		int answer = tls->check.callback(detail, certificates, count, tls->check.argument);
		VH_LOG("the app's SSL callback: detail 0x%02X, a chain of %d: %d", detail, count, answer);
		tls->refused = answer < 0;
	} else
		tls->refused = detail != 0;
	if (reason != NULL)
		*reason = tls->refused ? REASON_REFUSED : 0;
	return !tls->refused;
}

/* ---- the connection ---- */

/* A failed read, write or handshake: the socket's error when it was the socket's, else -1 */
static int socket_error(VhSonyTls *tls, int error)
{
	if (tls->socket->aborted)
		return VH_ERROR_ABORTED;
	if (error != SSL_ERROR_SYSCALL && error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
		return -1;
	int number = sceNetInetGetErrno();
	tls->socket->last_errno = number;
	if (number == NET_EAGAIN || number == NET_ETIMEDOUT)
		return VH_ERROR_TIMEOUT;
	return number != 0 ? VH_ERROR_NETWORK : -1;
}

int vh_sony_tls_start(VhSonyTls **out, VhSocket *socket, const char *host, const VhHttpsCheck *check,
                      int *ssl_error, unsigned int *ssl_detail)
{
	unsigned int options = check->options;
	*out = NULL;
	*ssl_error = 0;
	*ssl_detail = 0;
	VhSonyTls *tls = vh_calloc(1, sizeof(*tls));
	if (tls == NULL)
		return VH_ERROR_OUT_OF_MEMORY;
	tls->socket = socket;
	tls->host = host;
	tls->options = options;
	tls->check = *check;
	void *bio = NULL;
	tls->context = SSL_CTX_new(TLSv1_client_method());
	if (tls->context != NULL) {
		SSL_CTX_set_verify(tls->context, VERIFY_MODE, NULL);
		SSL_CTX_set_cert_verify_callback(tls->context, verify, tls);
		if ((options & VH_HTTPS_CLIENT_VERIFY) != 0 && vh_https_has_client())
			SSL_CTX_set_client_cert_cb(tls->context, vh_https_client_cert);
		tls->ssl = SSL_new(tls->context);
	}
	if (tls->ssl != NULL)
		bio = BIO_new_socket(socket->fd, 0);
	if (bio == NULL) {
		VH_LOG("Sony's TLS set-up for %s failed: is libssl set up (sceSslInit)?", host);
		vh_sony_tls_close(tls);
		*ssl_error = VH_SSL_ERROR_INTERNAL;
		*ssl_detail = VH_SSL_DETAIL_INTERNAL;
		return VH_ERROR_SSL;
	}
	SSL_set_bio(tls->ssl, bio, bio);
	SSL_set_connect_state(tls->ssl);
	uint64_t started = vh_clock_us();
	int rc = SSL_do_handshake(tls->ssl);
	unsigned int ms = (unsigned)((vh_clock_us() - started) / 1000u);
	if (rc != 1) {
		int error = SSL_get_error(tls->ssl, rc), io = socket_error(tls, error);
		int refused = tls->refused;
		unsigned int found = tls->found;
		VH_LOG("Sony's TLS handshake with %s: %d, error %d, certificate 0x%02X%s, %u ms", host, rc, error, found,
		       refused ? " (refused)" : "", ms);
		vh_sony_tls_close(tls);
		if (refused) {
			*ssl_error = VH_SSL_ERROR_CERT;
			*ssl_detail = vh_tls_detail(found, options);
			return VH_ERROR_SSL;
		}
		if (io != -1) {
			*ssl_error = VH_SSL_ERROR_IO;
			return io;
		}
		*ssl_error = VH_SSL_ERROR_HANDSHAKE;
		*ssl_detail = (unsigned int)error;
		return VH_ERROR_SSL;
	}
	VH_LOG("Sony's TLS with %s: certificate 0x%02X, %u ms", host, tls->found, ms);
	*out = tls;
	return 0;
}

int vh_sony_tls_send(VhSonyTls *tls, const void *data, size_t size)
{
	const unsigned char *at = data;
	while (size != 0) {
		int chunk = (int)(size > CHUNK ? CHUNK : size);
		int rc = SSL_write(tls->ssl, at, chunk);
		if (rc <= 0) {
			int error = SSL_get_error(tls->ssl, rc), io = socket_error(tls, error);
			VH_LOG("Sony's TLS write: %d, error %d", rc, error);
			return io != -1 ? io : VH_ERROR_SSL;
		}
		at += rc;
		size -= (size_t)rc;
	}
	return 0;
}

int vh_sony_tls_recv(VhSonyTls *tls, void *data, size_t size)
{
	int rc = SSL_read(tls->ssl, data, (int)(size > CHUNK ? CHUNK : size));
	if (rc > 0)
		return rc;
	int error = SSL_get_error(tls->ssl, rc);
	/* close_notify, or a server that closes without it, both end the response */
	if (error == SSL_ERROR_ZERO_RETURN || (error == SSL_ERROR_SYSCALL && rc == 0))
		return 0;
	int io = socket_error(tls, error);
	VH_LOG("Sony's TLS read: %d, error %d", rc, error);
	return io != -1 ? io : VH_ERROR_SSL;
}

/* Its BIO reads the descriptor, which doesn't move: only where the socket's errors go does */
void vh_sony_tls_rebind(VhSonyTls *tls, VhSocket *socket)
{
	if (tls != NULL)
		tls->socket = socket;
}

/* The connection, its BIO (SSL_free's) and its context; the socket stays the request's */
void vh_sony_tls_close(VhSonyTls *tls)
{
	if (tls == NULL)
		return;
	if (tls->ssl != NULL)
		SSL_free(tls->ssl);
	if (tls->context != NULL)
		SSL_CTX_free(tls->context);
	vh_free(tls);
}
