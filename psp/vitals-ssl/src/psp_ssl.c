/* The PSP's libssl, as Sony's 6.61 exports it (../../docs/libssl-internal.md): sceSsl, the 12
 * public functions (sceSslInit, memory statistics, certificate getters, which the browser uses),
 * and of sceSsl_lib, Sony's OpenSSL 0.9.7 with its own certificate calls, the 54 functions Sony's
 * libhttp imports, the ones DNAS and NP matching add, and BIO_ctrl for vitals' libhttp.
 *
 * Each is the Vita's vitals-ssl underneath (psv/vitals-ssl/src: connections on Mbed TLS,
 * certificates, the CA store's index), which is SSL-C, the same OpenSSL kin: the PSP's OpenSSL
 * calls are its sceSslInternal ones under OpenSSL's names, and Sony's PSP certificate calls take
 * the same certificate objects (VsCert) libhttp's verify callback is given */

#include "vs.h"

#include "vitals/log.h"
#include "vitals_psp.h"
#include "crypto_platform.h"

#include <mbedtls/asn1.h>
#include <mbedtls/md.h>
#include <psa/crypto.h>
#include <psptypes.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Sony's PSP libssl's errors */
#define PSP_ERROR_BEFORE_INIT ((int)0x80435001)
#define PSP_ERROR_NOT_FOUND ((int)0x80435025)
#define PSP_ERROR_INVALID_FORMAT ((int)0x80435108)
#define PSP_ERROR_INVALID_VALUE ((int)0x804351FE)

/* SSL_CTX_ctrl's command for the options (OpenSSL's SSL_CTRL_OPTIONS) */
#define CTRL_OPTIONS 32
/* Sony's flag on a context (D5ABC603), copied to each connection SSL_new makes: SSL_shutdown
 * sends its close_notify even during the handshake, which the shared code has as this option */
#define OPTION_SHUTDOWN_IN_HANDSHAKE 0x40000u

/* The memory BIO's first word (certificate.c's VsBuffer) */
#define BUFFER_MAGIC 0x42435356u

/* ASN.1 tags of the times and the serial number Sony's calls hand out */
#define TAG_INTEGER 2
#define TAG_GENERALIZED_TIME 24

/* ---- sceSsl ---- */

/* NID 0x957ECBE2 */
int psp_sceSslInit(int heap_size)
{
    return heap_size <= 0 ? (vs_initialized() ? VS_ERROR_ALREADY_INITED : VS_ERROR_INVALID_VALUE)
                          : sceSslInit((unsigned int)heap_size);
}

/* NID 0x191CDEFF */
int psp_sceSslEnd(void)
{
    return sceSslTerm();
}

static int memory_stat(unsigned int *out, int peak)
{
    if (!vs_initialized())
        return PSP_ERROR_BEFORE_INIT;
    if (out == NULL)
        return PSP_ERROR_INVALID_VALUE;
    unsigned int capacity = 0, most = 0, used = 0;
    vs_platform_heap_stats(&capacity, &most, &used);
    *out = peak ? most : used;
    return 0;
}

/* NID 0xB99EDE6A */
int psp_sceSslGetUsedMemoryMax(unsigned int *memory)
{
    return memory_stat(memory, 1);
}

/* NID 0x0EB43B06 */
int psp_sceSslGetUsedMemoryCurrent(unsigned int *memory)
{
    return memory_stat(memory, 0);
}

/* ---- certificates: what the accessors below hand out ---- */

static VsCert *cert_of(void *handle)
{
    return vs_certificate(handle) != NULL ? handle : NULL;
}

/* A certificate's name or key, made on first use and kept with it (VsCert's kept), as Sony's
 * point into the certificate: no caller frees them */
static void *kept_name(void *handle, int which)
{
    VsCert *cert = cert_of(handle);
    if (cert == NULL)
        return NULL;
    if (cert->kept[which] == NULL)
        cert->kept[which] = vs_name_new(which == VS_CERT_KEPT_SUBJECT ? &cert->crt->subject_raw : &cert->crt->issuer_raw);
    return cert->kept[which];
}

/* An X.509v3 extension's OID as Sony's take it: 2.5.29.x's three bytes, which have no end of their
 * own, else NUL-terminated */
static size_t oid_length(const unsigned char *oid)
{
    return oid[0] == 0x55 && oid[1] == 0x1D ? 3 : strlen((const char *)oid);
}

/* Seconds since 1970 for a certificate's time */
static int64_t epoch_seconds(const mbedtls_x509_time *time)
{
    /* Years from March 1st, and 400 more, a whole cycle of leap years, so that none is negative. The
     * days fit in 32 bits up to year 9999, without libgcc's 64-bit division */
    unsigned int year = (unsigned int)(time->year + 400 - (time->mon <= 2));
    unsigned int month = (unsigned int)(time->mon + (time->mon > 2 ? -3 : 9));
    int days = (int)(year * 365 + year / 4 - year / 100 + year / 400 + (153 * month + 2) / 5) + time->day - 1 -
               719468 - 146097;
    return (int64_t)days * 86400 + (time->hour * 60 + time->min) * 60 + time->sec;
}

/* ---- sceSsl's certificate getters ---- */

/* NID 0x3DD5E023: the certificate's subject, NULL before sceSslInit or without one */
void *psp_sceSslGetSubjectName(void *cert)
{
    return vs_initialized() ? kept_name(cert, VS_CERT_KEPT_SUBJECT) : NULL;
}

/* NID 0x1B7C8191 */
void *psp_sceSslGetIssuerName(void *cert)
{
    return vs_initialized() ? kept_name(cert, VS_CERT_KEPT_ISSUER) : NULL;
}

/* NID 0x058D21C0: how many entries the name has */
int psp_sceSslGetNameEntryCount(void *name)
{
    if (!vs_initialized())
        return PSP_ERROR_BEFORE_INIT;
    if (name == NULL)
        return PSP_ERROR_INVALID_VALUE;
    int count = vs_name_count(name);
    return count < 0 ? PSP_ERROR_INVALID_FORMAT : count;
}

const char *sony_oid_name(const unsigned char *oid, int length, int short_name);

/* NID 0xD6D097B4: an entry's attribute (its long name, as "commonName"; NULL for one Sony's table
 * doesn't name) and its value's bytes */
int psp_sceSslGetNameEntryInfo(void *name, int index, const char **attribute, const unsigned char **value,
                               int *length)
{
    if (!vs_initialized())
        return PSP_ERROR_BEFORE_INIT;
    if (name == NULL || attribute == NULL || value == NULL || length == NULL)
        return PSP_ERROR_INVALID_VALUE;
    const mbedtls_x509_name *entry = vs_name_entry(name, index);
    if (entry == NULL)
        return PSP_ERROR_INVALID_FORMAT;
    *value = entry->val.p;
    *length = (int)entry->val.len;
    *attribute = sony_oid_name(entry->oid.p, (int)entry->oid.len, 0);
    return 0;
}

static int date_of(void *handle, ScePspDateTime *date, int not_after)
{
    if (!vs_initialized())
        return PSP_ERROR_BEFORE_INIT;
    VsCert *cert = cert_of(handle);
    if (handle == NULL || date == NULL)
        return PSP_ERROR_INVALID_VALUE;
    if (cert == NULL)
        return PSP_ERROR_INVALID_FORMAT;
    const mbedtls_x509_time *time = not_after ? &cert->crt->valid_to : &cert->crt->valid_from;
    memset(date, 0, sizeof(*date));
    date->year = (unsigned short)time->year;
    date->month = (unsigned short)time->mon;
    date->day = (unsigned short)time->day;
    date->hour = (unsigned short)time->hour;
    date->minute = (unsigned short)time->min;
    date->second = (unsigned short)time->sec;
    return 0;
}

/* NID 0x5BFB6B61 */
int psp_sceSslGetNotAfter(void *cert, ScePspDateTime *date)
{
    return date_of(cert, date, 1);
}

/* NID 0x17A10DCC */
int psp_sceSslGetNotBefore(void *cert, ScePspDateTime *date)
{
    return date_of(cert, date, 0);
}

/* NID 0xCC0919B0: the serial number's bytes, which stay the certificate's */
int psp_sceSslGetSerialNumber(void *handle, const unsigned char **data, int *length)
{
    if (!vs_initialized())
        return PSP_ERROR_BEFORE_INIT;
    if (handle == NULL || data == NULL || length == NULL)
        return PSP_ERROR_INVALID_VALUE;
    VsCert *cert = cert_of(handle);
    if (cert == NULL)
        return PSP_ERROR_INVALID_FORMAT;
    if (cert->crt->serial.len == 0)
        return PSP_ERROR_NOT_FOUND;
    *data = cert->crt->serial.p;
    *length = (int)cert->crt->serial.len;
    return 0;
}

/* NID 0xF57765D3: keyUsage: whether it's there (1) and its bits, as Mbed TLS reads them */
int psp_sceSslGetKeyUsage(void *handle, int *present, unsigned int *usage)
{
    if (!vs_initialized())
        return PSP_ERROR_BEFORE_INIT;
    VsCert *cert = cert_of(handle);
    if (handle == NULL || present == NULL || usage == NULL)
        return PSP_ERROR_INVALID_VALUE;
    if (cert == NULL || (cert->crt->MBEDTLS_PRIVATE(ext_types) & MBEDTLS_X509_EXT_KEY_USAGE) == 0)
        return PSP_ERROR_NOT_FOUND;
    *present = 1;
    *usage = cert->crt->MBEDTLS_PRIVATE(key_usage);
    return 0;
}

/* ---- sceSsl_lib: OpenSSL's names ---- */

/* 0x0861D934 */
void *psp_CRYPTO_malloc(int size, const char *file, int line)
{
    (void)file, (void)line;
    return size >= 0 ? malloc((size_t)size) : NULL;
}

/* 0x5E5C873A */
void psp_CRYPTO_free(void *pointer)
{
    free(pointer);
}

/* 0x42FFA860, 0xB40D11EA: TLS 1.2 to 1.3 whichever the caller asks for, as the Vita's */
const void *psp_TLSv1_client_method(void)
{
    return sceSslInternalClientMethod();
}

const void *psp_SSLv3_client_method(void)
{
    return sceSslInternalClientMethod();
}

/* 0xFB8273FE */
void *psp_SSL_CTX_new(const void *method)
{
    void *library = NULL;
    if (sceSslInternalGetLibrary(&library) != 0)
        return NULL;
    return sceSslInternalCtxNew(library, method);
}

/* 0x588F2FE8 */
void psp_SSL_CTX_free(void *context)
{
    sceSslInternalCtxFree(context);
}

/* 0xB4D78E98: the options (32) add bits; the rest as the Vita's */
long psp_SSL_CTX_ctrl(void *context, int command, long value, void *pointer)
{
    if (command == CTRL_OPTIONS)
        return (long)sceSslInternalCtxSetOptions(context, (uint32_t)value);
    return sceSslInternalCtxCtrl(context, command, value, pointer);
}

/* 0xAEBF278B: libhttp's mode is 5 (the peer, and fail without its certificate); no callback */
void psp_SSL_CTX_set_verify(void *context, int mode, void *callback)
{
    (void)callback;
    sceSslInternalCtxSetVerify(context, mode);
}

/* 0xBF55C31C */
void psp_SSL_CTX_set_client_cert_cb(void *context, VsClientCertCallback callback)
{
    sceSslInternalCtxSetClientCertCallback(context, callback);
}

/* 0x529A9477: SSL_CTX_set_cert_verify_callback, called as Sony's PSP libssl calls it, as on the
 * Vita: (ssl, certificates, count, argument, &reason) */
void psp_SSL_CTX_set_cert_verify_callback(void *context, VsVerifyCallback callback, void *argument)
{
    sceSslInternalCtxSetCertVerifyCallback(context, callback, argument);
}

/* 0xD5ABC603: Sony's flag; libhttp sets 1 */
int psp_SSL_CTX_set_shutdown_in_handshake(void *handle, int flag)
{
    VsContext *context = handle;
    if (context == NULL || context->magic != VS_CONTEXT_MAGIC)
        return 0;
    if (flag)
        context->options |= OPTION_SHUTDOWN_IN_HANDSHAKE;
    else
        context->options &= ~OPTION_SHUTDOWN_IN_HANDSHAKE;
    return flag;
}

/* 0xEBFB0E3C */
void *psp_SSL_new(void *handle)
{
    VsContext *context = handle;
    void *ssl = sceSslInternalNew(handle);
    if (ssl != NULL && (context->options & OPTION_SHUTDOWN_IN_HANDSHAKE) != 0)
        (void)sceSslInternalSetOptions(ssl, OPTION_SHUTDOWN_IN_HANDSHAKE);
    return ssl;
}

/* 0x84833472 */
void psp_SSL_free(void *ssl)
{
    sceSslInternalFree(ssl);
}

/* 0x54A7D8F3: OpenSSL 0.9.8's, the BIOs and the session kept */
int psp_SSL_clear(void *ssl)
{
    return vs_ssl_clear(ssl);
}

/* 0x69F1B678: DNAS gives its kept session back to the connection it reuses; libhttp gives NULL */
int psp_SSL_set_session(void *ssl, void *session)
{
    return vs_ssl_set_session(ssl, session);
}

/* 0xEF5A4BD4: the connection's session, no reference taken (DNAS takes one with 0x86D0771E) */
void *psp_SSL_get_session(void *ssl)
{
    return vs_ssl_get_session(ssl);
}

/* 0xBDAD0841 */
void psp_SSL_SESSION_free(void *session)
{
    vs_session_free(session);
}

/* 0xA8F0AD39: whether the handshake resumed a session */
int psp_SSL_session_reused(void *ssl)
{
    return vs_ssl_session_reused(ssl);
}

/* 0xB9C8CCE6 */
void psp_SSL_set_bio(void *ssl, void *read_bio, void *write_bio)
{
    sceSslInternalSetBio(ssl, read_bio, write_bio);
}

/* 0x2E2E2B09 (NP matching) */
void *psp_SSL_get_rbio(void *handle)
{
    VsSsl *ssl = handle;
    return vs_is_ssl(ssl) ? ssl->rbio : NULL;
}

/* 0x80608663 */
void psp_SSL_set_connect_state(void *ssl)
{
    sceSslInternalSetConnectState(ssl);
}

/* 0xD53ACF30 */
int psp_SSL_do_handshake(void *ssl)
{
    return sceSslInternalDoConnect(ssl);
}

/* 0xE7C29542 */
int psp_SSL_read(void *ssl, void *buffer, int size)
{
    return sceSslInternalRead(ssl, buffer, size);
}

/* 0xB7CA8717 */
int psp_SSL_write(void *ssl, const void *buffer, int size)
{
    return sceSslInternalWrite(ssl, buffer, size);
}

/* 0xB3B04C58 */
int psp_SSL_get_error(void *ssl, int returned)
{
    return sceSslInternalGetError(ssl, returned);
}

/* 0x3E3133D6 */
int psp_SSL_shutdown(void *ssl)
{
    return sceSslInternalShutdown(ssl);
}

/* 0x28B4DE33 */
void *psp_BIO_new_socket(int fd, int close_flag)
{
    return sceSslInternalBioNewSocket(fd, close_flag);
}

/* 0x9566709F: vitals' libhttp gives the host name with Sony's command 100, for SNI */
long psp_BIO_ctrl(void *bio, int command, long value, void *pointer)
{
    return sceSslInternalBioCtrl(bio, command, value, pointer);
}

static int is_buffer(const void *bio)
{
    return bio != NULL && *(const uint32_t *)bio == BUFFER_MAGIC;
}

/* 0x58352068: a memory BIO, which libhttp prints its client key into */
void *psp_BIO_new_memory(void)
{
    return sceSslInternalBufferNew();
}

/* 0x3E040FD4: a memory BIO, or a socket's (closing the socket when it was made to) */
int psp_BIO_free(void *handle)
{
    if (handle == NULL)
        return 0;
    if (is_buffer(handle))
        return sceSslInternalBufferFree(handle);
    VsBio *bio = handle;
    if (bio->magic != VS_BIO_MAGIC)
        return 0;
    if (bio->has_fd && bio->close_on_free)
        (void)vs_platform_socket_close(bio->fd);
    bio->magic = 0;
    free(bio);
    return 1;
}

/* 0x3454E622 */
int psp_BIO_printf(void *bio, const char *format, ...)
{
    if (bio == NULL || format == NULL)
        return 0;
    va_list arguments;
    va_start(arguments, format);
    int length = vsnprintf(NULL, 0, format, arguments);
    va_end(arguments);
    if (length < 0)
        return -1;
    char *text = malloc((size_t)length + 1);
    if (text == NULL)
        return -1;
    va_start(arguments, format);
    vsnprintf(text, (size_t)length + 1, format, arguments);
    va_end(arguments);
    int written = is_buffer(bio) ? sceSslInternalBufferWrite(bio, text, length)
                                 : sceSslInternalBioPrintf(bio, "%s", text);
    free(text);
    return written;
}

/* 0xA920B39E: a private key from DER; libhttp only passes it to PEM_ASN1_read_bio */
void *psp_d2i_PrivateKey(int type, void **out, const unsigned char **data, long length)
{
    (void)type;
    if (data == NULL || *data == NULL || length <= 0)
        return NULL;
    void *key = NULL;
    unsigned int consumed = 0;
    if (sceSslInternalKeyFromBinary(vs_cert_library(), 0, 0, (unsigned int)length, *data, &consumed, &key) != 0)
        return NULL;
    *data += consumed;
    if (out != NULL)
        *out = key;
    return key;
}

/* 0x0217E73C: libhttp's (d2i_PrivateKey, "PRIVATE KEY", the memory BIO it printed the key into):
 * the key, PEM or DER */
void *psp_PEM_ASN1_read_bio(void *d2i, const char *name, void *bio, void **out, void *callback, void *argument)
{
    (void)d2i, (void)name, (void)callback, (void)argument;
    void *key = NULL;
    if (!is_buffer(bio) || sceSslInternalKeyFromBuffer(bio, vs_cert_library(), &key, 6, 0x1100) != 0)
        return NULL;
    if (out != NULL)
        *out = key;
    return key;
}

/* 0x7317C1BC */
void psp_EVP_PKEY_free(void *key)
{
    (void)sceSslInternalKeyFree(key);
}

/* ---- sceSsl_lib: Sony's certificate calls ---- */

/* A copy of a certificate's DER with MD2 and MD4 with RSA (1.2.840.113549.1.1.2 and .3), which
 * Mbed TLS doesn't parse, named SHA-1 with RSA (.5): to free, or NULL when it names neither. Sony's
 * flash CA list has three MD2 roots, and libhttp gives up on the whole list when one isn't read;
 * a root's name and key are what's used, and its own signature is never checked */
static unsigned char *weak_signature_relabelled(const unsigned char *der, size_t length)
{
    static const unsigned char rsa_prefix[] = {0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01};
    unsigned char *copy = NULL;
    for (size_t at = 0; at + sizeof(rsa_prefix) < length; ++at) {
        if (memcmp(der + at, rsa_prefix, sizeof(rsa_prefix)) != 0)
            continue;
        unsigned char kind = der[at + sizeof(rsa_prefix)];
        if (kind != 0x02 && kind != 0x03)
            continue;
        if (copy == NULL && (copy = malloc(length)) != NULL)
            memcpy(copy, der, length);
        if (copy == NULL)
            return NULL;
        copy[at + sizeof(rsa_prefix)] = 0x05;
    }
    return copy;
}

/* 0x6038DEDE: d2i_X509 */
void *psp_d2i_X509(void **out, const unsigned char **data, long length)
{
    if (data == NULL || *data == NULL || length <= 0)
        return NULL;
    void *cert = NULL;
    unsigned int consumed = 0;
    int rc = sceSslInternalCertFromBinary(vs_cert_library(), 0, 0, (unsigned int)length, *data, &consumed, &cert);
    if (rc != 0) {
        unsigned char *relabelled = weak_signature_relabelled(*data, (size_t)length);
        if (relabelled != NULL) {
            rc = sceSslInternalCertFromBinary(vs_cert_library(), 0, 0, (unsigned int)length, relabelled, &consumed,
                                              &cert);
            VITALS_VERBOSE("d2i_X509 %ld bytes: an MD2 or MD4 signature, read as SHA-1's: rc=%08X", length,
                           (unsigned int)rc);
            free(relabelled);
        }
    }
    if (rc != 0) {
        VITALS_LOG("d2i_X509 %ld bytes: not read, rc=%08X", length, (unsigned int)rc);
        return NULL;
    }
    *data += consumed;
    if (out != NULL)
        *out = cert;
    return cert;
}

/* 0xC1A2E14B: X509_free; the server's chain stays the connection's */
void psp_X509_free(void *cert)
{
    if (cert != NULL)
        (void)sceSslInternalCertFree(cert);
}

/* 0x0FF7BA68: X509_verify: 1 when the key made the certificate's signature */
int psp_X509_verify(void *cert, void *key)
{
    int valid = 0;
    return sceSslInternalCertVerifySignature(cert, key, &valid) == 0 && valid ? 1 : 0;
}

/* 0x4BE9030A, 0x12C7718F: the issuer's and the subject's names, the certificate's */
void *psp_X509_get_issuer_name(void *cert)
{
    return kept_name(cert, VS_CERT_KEPT_ISSUER);
}

void *psp_X509_get_subject_name(void *cert)
{
    return kept_name(cert, VS_CERT_KEPT_SUBJECT);
}

/* 0xB87FFE37: X509_get_pubkey, the certificate's (libhttp doesn't free it) */
void *psp_X509_get_pubkey(void *handle)
{
    VsCert *cert = cert_of(handle);
    if (cert == NULL)
        return NULL;
    if (cert->kept[VS_CERT_KEPT_KEY] == NULL &&
        sceSslInternalCertPublicKey(cert, 0, &cert->kept[VS_CERT_KEPT_KEY]) != 0)
        cert->kept[VS_CERT_KEPT_KEY] = NULL;
    return cert->kept[VS_CERT_KEPT_KEY];
}

/* 0x7D0E41F4: X509_NAME_cmp, 0 when the same */
int psp_X509_NAME_cmp(const void *a, const void *b)
{
    return sceSslInternalNameEqual(a, b) ? 0 : 1;
}

/* 0x4C75B8E9: X509_NAME_entry_count */
int psp_X509_NAME_entry_count(const void *name)
{
    int count = vs_name_count(name);
    return count < 0 ? 0 : count;
}

/* 0x5040E836: X509_NAME_get_entry, NULL past the last */
const void *psp_X509_NAME_get_entry(const void *name, int index)
{
    return vs_name_entry(name, index);
}

/* 0x8D484361: an entry's attribute and value, each as its tag, bytes and length: 1 */
int psp_X509_NAME_ENTRY_get(const void *handle, int *oid_tag, const unsigned char **oid, int *oid_length,
                            int *value_tag, const unsigned char **value, int *value_length)
{
    const mbedtls_x509_name *entry = handle;
    if (entry == NULL || entry->oid.p == NULL)
        return 0;
    if (oid_tag != NULL)
        *oid_tag = MBEDTLS_ASN1_OID;
    if (oid != NULL)
        *oid = entry->oid.p;
    if (oid_length != NULL)
        *oid_length = (int)entry->oid.len;
    if (value_tag != NULL)
        *value_tag = entry->val.tag;
    if (value != NULL)
        *value = entry->val.p;
    if (value_length != NULL)
        *value_length = (int)entry->val.len;
    return 1;
}

/* Sony's table of the name attributes (2.5.4.x): long names, then short */
static const struct {
    unsigned char number;
    const char *long_name, *short_name;
} g_attributes[] = {
    {3, "commonName", "CN"},     {4, "surname", "S"},
    {5, "serialNumber", "SN"},   {6, "countryName", "C"},
    {7, "localityName", "L"},    {8, "stateOrProvinceName", "ST"},
    {10, "organizationName", "O"}, {11, "organizationalUnitName", "OU"},
    {12, "title", "T"},          {13, "description", "D"},
    {42, "givenName", "G"},      {43, "initials", "I"},
    {45, "uniqueIdentifier", "UID"},
};

const char *sony_oid_name(const unsigned char *oid, int length, int short_name)
{
    if (oid == NULL || length != 3 || oid[0] != 0x55 || oid[1] != 0x04)
        return NULL;
    for (size_t i = 0; i < sizeof(g_attributes) / sizeof(g_attributes[0]); ++i)
        if (g_attributes[i].number == oid[2])
            return short_name ? g_attributes[i].short_name : g_attributes[i].long_name;
    return NULL;
}

/* 0x2B7BD166: an attribute's name, long (0, "commonName") or short ("CN"), NULL when Sony's table
 * hasn't it */
const char *psp_OBJ_attribute_name(const unsigned char *oid, int length, int short_name)
{
    return sony_oid_name(oid, length, short_name);
}

/* 0x76A46EDA: an extension's value by its OID, its criticality too when asked: 1 when there */
int psp_X509_get_extension(void *handle, const unsigned char *oid, int *critical, const unsigned char **data,
                           int *length)
{
    VsCert *cert = cert_of(handle);
    if (cert == NULL || oid == NULL)
        return 0;
    int is_critical = 0;
    unsigned char *value = NULL;
    size_t size = 0;
    if (vs_cert_find_extension(cert->crt, oid, oid_length(oid), &is_critical, &value, &size) != 0)
        return 0;
    if (critical != NULL)
        *critical = is_critical;
    if (data != NULL)
        *data = value;
    if (length != NULL)
        *length = (int)size;
    return 1;
}

/* 0xCFA2F8EB: basicConstraints, 1 when there: its criticality, cA, and the path length when it has
 * one (left as it was otherwise, as Sony's) */
int psp_X509_get_basic_constraints(void *handle, int *critical, int *path_length, int *ca)
{
    static const unsigned char basic_constraints[] = {0x55, 0x1D, 0x13};
    VsCert *cert = cert_of(handle);
    if (cert == NULL)
        return 0;
    int is_critical = 0;
    unsigned char *value = NULL;
    size_t size = 0;
    if (vs_cert_find_extension(cert->crt, basic_constraints, sizeof(basic_constraints), &is_critical, &value,
                               &size) != 0)
        return 0;
    unsigned char *p = value, *end = value + size;
    size_t length = 0;
    int is_ca = 0, limit = -1;
    if (mbedtls_asn1_get_tag(&p, end, &length, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) != 0)
        return 0;
    end = p + length;
    if (p < end && *p == MBEDTLS_ASN1_BOOLEAN && mbedtls_asn1_get_bool(&p, end, &is_ca) != 0)
        return 0;
    if (p < end && (mbedtls_asn1_get_int(&p, end, &limit) != 0 || limit < 0))
        return 0;
    if (critical != NULL)
        *critical = is_critical;
    if (ca != NULL)
        *ca = is_ca != 0;
    if (path_length != NULL && limit >= 0)
        *path_length = limit;
    return 1;
}

/* A time copied out as text, as Sony's hands its certificate times out: GeneralizedTime's
 * "YYYYMMDDHHMMSSZ", freed with CRYPTO_free */
static int time_text(const mbedtls_x509_time *time, int *tag, char **text, int *length)
{
    char *copy = malloc(16);
    if (copy == NULL)
        return 0;
    snprintf(copy, 16, "%04d%02d%02d%02d%02d%02dZ", time->year, time->mon, time->day, time->hour, time->min,
             time->sec);
    if (tag != NULL)
        *tag = TAG_GENERALIZED_TIME;
    if (text != NULL)
        *text = copy;
    else
        free(copy);
    if (length != NULL)
        *length = 15;
    return 1;
}

/* 0x05E019A4, 0x341843AB: notAfter and notBefore: 1 */
int psp_X509_get_not_after(void *handle, int *tag, char **text, int *length)
{
    VsCert *cert = cert_of(handle);
    return cert != NULL ? time_text(&cert->crt->valid_to, tag, text, length) : 0;
}

int psp_X509_get_not_before(void *handle, int *tag, char **text, int *length)
{
    VsCert *cert = cert_of(handle);
    return cert != NULL ? time_text(&cert->crt->valid_from, tag, text, length) : 0;
}

/* 0x9299C6CE: the serial number's bytes, copied out (freed with CRYPTO_free): 1 */
int psp_X509_get_serial(void *handle, int *tag, unsigned char **data, int *length)
{
    VsCert *cert = cert_of(handle);
    if (cert == NULL)
        return 0;
    size_t size = cert->crt->serial.len;
    unsigned char *copy = malloc(size > 0 ? size : 1);
    if (copy == NULL)
        return 0;
    memcpy(copy, cert->crt->serial.p, size);
    if (tag != NULL)
        *tag = TAG_INTEGER;
    if (data != NULL)
        *data = copy;
    else
        free(copy);
    if (length != NULL)
        *length = (int)size;
    return 1;
}

/* 0x37C7B76C: the certificate's MD5 fingerprint (16 bytes): 1 */
int psp_X509_digest_md5(void *handle, unsigned char *out, int *length)
{
    VsCert *cert = cert_of(handle);
    size_t size = 0;
    if (cert == NULL || out == NULL ||
        psa_hash_compute(PSA_ALG_MD5, cert->crt->raw.p, cert->crt->raw.len, out, 16, &size) != PSA_SUCCESS)
        return 0;
    if (length != NULL)
        *length = (int)size;
    return 1;
}

/* The 12-byte time libhttp allocates for these three: seconds since 1970 */
typedef struct PspTime {
    int64_t seconds;
    int32_t set;
} PspTime;
_Static_assert(sizeof(PspTime) <= 16, "the time fits libhttp's 12 bytes");

static void put_time(void *out, int64_t seconds)
{
    unsigned char bytes[12];
    int32_t set = 1;
    memcpy(bytes, &seconds, 8);
    memcpy(bytes + 8, &set, 4);
    memcpy(out, bytes, sizeof(bytes));
}

static int64_t get_time(const void *in)
{
    int64_t seconds;
    memcpy(&seconds, in, 8);
    return seconds;
}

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

/* 0xE7BFC0EF: a certificate time's text (UTCTime's 13 characters or GeneralizedTime's 15) into a
 * time: 1, 0 when it isn't one */
int psp_time_from_text(const char *text, int length, int kind, void *out)
{
    (void)kind;
    if (text == NULL || out == NULL)
        return 0;
    mbedtls_x509_time time;
    memset(&time, 0, sizeof(time));
    int at = 0;
    if (length == 13) {
        int year = digits(text, 2);
        time.year = year < 0 ? -1 : year < 50 ? 2000 + year : 1900 + year;
        at = 2;
    } else if (length == 15) {
        time.year = digits(text, 4);
        at = 4;
    } else {
        return 0;
    }
    time.mon = digits(text + at, 2);
    time.day = digits(text + at + 2, 2);
    time.hour = digits(text + at + 4, 2);
    time.min = digits(text + at + 6, 2);
    time.sec = digits(text + at + 8, 2);
    if (time.year < 0 || time.mon < 1 || time.mon > 12 || time.day < 1 || time.day > 31 || time.hour < 0 ||
        time.hour > 23 || time.min < 0 || time.min > 59 || time.sec < 0 || time.sec > 60)
        return 0;
    put_time(out, epoch_seconds(&time));
    return 1;
}

/* 0xA7BED83B: now */
int psp_time_now(void *out)
{
    if (out == NULL)
        return 0;
    put_time(out, vitals_crypto_time(NULL));
    return 1;
}

/* 0x047AB6BB: 1 when a is later than b */
int psp_time_later(const void *a, const void *b)
{
    return a != NULL && b != NULL && get_time(a) > get_time(b);
}

/* 0xC85F6FCE: the DER element at data, as Sony's: its contents' length (0) and where they start
 * (4), its tag's number (8), class and constructed bits (12), its header's length (13); 0, 2 when
 * the bytes end early, 3 for a length over 4 bytes */
typedef struct PspElement {
    uint32_t length;
    const unsigned char *contents;
    uint32_t tag;
    unsigned char kind;
    unsigned char header;
    unsigned char flags;
    unsigned char reserved;
} PspElement;

int psp_asn1_element(PspElement *out, const unsigned char *data, int size)
{
    if (out == NULL || data == NULL || size < 2)
        return 2;
    int at = 1;
    out->kind = data[0] & 0xE0;
    out->flags = 0;
    uint32_t tag = data[0] & 0x1F;
    if (tag == 0x1F) {
        tag = 0;
        for (;;) {
            if (at >= size || at > 5)
                return 2;
            unsigned char byte = data[at++];
            tag = (tag << 7) | (byte & 0x7F);
            if ((byte & 0x80) == 0)
                break;
        }
    }
    out->tag = tag;
    if (at >= size)
        return 2;
    unsigned char first = data[at++];
    uint32_t length = first;
    if (first & 0x80) {
        int count = first & 0x7F;
        if (count == 0) {
            /* Indefinite, as Sony's marks it */
            out->kind |= 0x02;
            out->flags |= 0x08;
            length = 0;
        } else {
            if (count > 4)
                return 3;
            if (at + count > size)
                return 2;
            length = 0;
            for (int i = 0; i < count; ++i)
                length = (length << 8) | data[at++];
        }
    }
    if (length > (uint32_t)(size - at))
        return 2;
    out->header = (unsigned char)at;
    out->length = length;
    out->contents = data + at;
    return 0;
}

/* 0x92FA8B34, 0x7BDAF864: the CA names the server's certificate request gave, while the client
 * certificate callback runs */
int psp_SSL_get_client_CA_count(void *ssl)
{
    return sceSslInternalGetCaNameCount(ssl);
}

void *psp_SSL_get_client_CA(void *ssl, int index)
{
    void *name = NULL;
    return sceSslInternalGetCaName(ssl, index, &name) == 0 ? name : NULL;
}

/* 0x9266C0D5: the pool's peak use; libhttp's sceHttpsInit calls it to see libssl is there */
unsigned int psp_used_memory_max(void)
{
    unsigned int capacity = 0, peak = 0, used = 0;
    vs_platform_heap_stats(&capacity, &peak, &used);
    return peak;
}

/* 0xEC4A18D7, 0xECE07B61: BIO_get_cb_arg and BIO_set_cb_arg (NID matches). NP matching keeps its
 * connection on its socket's BIO and finds it again in its certificate check */
void *psp_sceSsl_lib_EC4A18D7(void *bio)
{
    return vs_bio_get_callback_argument(bio);
}

void psp_sceSsl_lib_ECE07B61(void *bio, void *argument)
{
    vs_bio_set_callback_argument(bio, argument);
}

/* 0x86D0771E: one more reference on a session (OpenSSL 1.1's SSL_SESSION_up_ref; DNAS keeps the
 * one it reuses with it): the new count */
int psp_sceSsl_lib_86D0771E(void *session)
{
    return vs_session_reference(session);
}
