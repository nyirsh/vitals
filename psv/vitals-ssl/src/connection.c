#include "vs.h"

#include "ca_index.h"
#include "vitals/log.h"
#include "vitals_ssl.h"

#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/platform_util.h>
#include <psp2/net/net.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* SSL-C's connection API as Sony's libhttp calls it, which is OpenSSL's: SSL_CTX, SSL and a
 * socket BIO, with TLS 1.2 and 1.3 from Mbed TLS. What each call returns follows Sony's:
 * - connect, read and write return what the socket returned when it failed (a negative SceNet
 *   error, which is how libhttp sees a timeout), 0 when the server closed the connection, -1 when
 *   the TLS failed
 * - SSL_get_error then says which it was, as OpenSSL's kinds
 * While a context's verify mode is on the server's certificate is checked: by the verify callback
 * the context was given, which is how libhttp checks it (certificate.c has the objects it uses),
 * or else by Mbed TLS against the CA bundle and the host name */

#define METHOD_MAGIC 0x4D535356u
#define CONTEXT_MAGIC VS_CONTEXT_MAGIC
#define SSL_MAGIC 0x53535356u
#define SESSION_MAGIC 0x45535356u
#define BIO_MAGIC VS_BIO_MAGIC
/* The option that lets SSL_shutdown run before the handshake is done (OpenSSL 0.9.8 Sony's) */
#define VS_OPTION_SHUTDOWN_IN_HANDSHAKE 0x40000u

/* Three client methods, as Sony's: libhttp uses the first for its connections and the second for
 * another; here all are TLS 1.2 to 1.3, and only SSL_version before a handshake tells them apart */
static const VsMethod g_client_method = {METHOD_MAGIC, 1};
static const VsMethod g_client_method_2 = {METHOD_MAGIC, 2};
static const VsMethod g_client_method_3 = {METHOD_MAGIC, 3};

static int is_context(const VsContext *context)
{
    return context != NULL && context->magic == CONTEXT_MAGIC;
}

static int is_ssl(const VsSsl *ssl)
{
    return ssl != NULL && ssl->magic == SSL_MAGIC;
}

int vs_is_ssl(const void *ssl)
{
    return is_ssl(ssl);
}

static int is_bio(const VsBio *bio)
{
    return bio != NULL && bio->magic == BIO_MAGIC;
}

/* NID 0xA374CD7B, Sony 0x81013ED7 */
const void *sceSslInternalClientMethod(void)
{
    return &g_client_method;
}

/* NID 0xAC1DBE40, Sony 0x8100F3E7 */
const void *sceSslInternalClientMethod2(void)
{
    return &g_client_method_2;
}

/* ---- contexts ---- */

/* NID 0xE746465E, Sony 0x8101A645: SSL_CTX_new, with the library object; NULL when it fails */
void *sceSslInternalCtxNew(const void *library, const void *method)
{
    const VsMethod *chosen = method;
    if (!vs_initialized() || !vs_is_library(library) || chosen == NULL || chosen->magic != METHOD_MAGIC)
        return NULL;
    VsContext *context = calloc(1, sizeof(*context));
    if (context == NULL) {
        vs_note_out_of_memory();
        return NULL;
    }
    context->magic = CONTEXT_MAGIC;
    context->method = chosen;
    context->references = 1;
    return context;
}

static void context_release(VsContext *context)
{
    vs_lock();
    unsigned int left = --context->references;
    vs_unlock();
    if (left == 0) {
        vs_context_free_additions(context);
        context->magic = 0;
        free(context);
    }
}

/* NID 0xEF9EBAC7, Sony 0x810192EF: SSL_CTX_free; the connections made from it keep it until
 * they are freed */
void sceSslInternalCtxFree(void *handle)
{
    VsContext *context = handle;
    if (is_context(context))
        context_release(context);
}

/* NID 0x67FB1CD3, Sony 0x8101648B: more bytes for Sony's random generator (libhttp gives 8 bytes
 * of the process time). Accepted and not needed: Mbed TLS's is seeded from the kernel's random
 * numbers. 0, or Sony's reason 32 without any */
int sceSslInternalCtxSeedRandom(void *handle, const void *data, unsigned int size)
{
    (void)handle;
    if (data == NULL || size == 0)
        return 32;
    return 0;
}

/* NID 0xFBEB1FD7, Sony 0x81019C21: SSL_CTX_set_options, which only adds bits; kept, as this TLS
 * has none of SSL-C's options */
uint32_t sceSslInternalCtxSetOptions(void *handle, uint32_t options)
{
    VsContext *context = handle;
    if (!is_context(context))
        return 0;
    context->options |= options;
    return context->options;
}

/* NID 0xCC7F4211, Sony 0x81019BC9: SSL_CTX_ctrl. The session cache mode is kept (there is no
 * session cache); other commands do nothing */
long sceSslInternalCtxCtrl(void *handle, int command, long value, void *pointer)
{
    VsContext *context = handle;
    (void)pointer;
    if (!is_context(context))
        return 0;
    if (command == VS_CTRL_SET_SESS_CACHE_MODE) {
        long old = context->cache_mode;
        context->cache_mode = value;
        return old;
    }
    if (command == VS_CTRL_GET_SESS_CACHE_MODE)
        return context->cache_mode;
    VITALS_VERBOSE("ctx ctrl %d ignored", command);
    return 0;
}

/* NID 0x9E38815D, Sony 0x81016469: SSL_CTX_set_client_cert_cb, called when the server asks for a
 * certificate as (ssl, &certificate, &key) → 1 with them */
void sceSslInternalCtxSetClientCertCallback(void *handle, VsClientCertCallback callback)
{
    VsContext *context = handle;
    if (is_context(context))
        context->client_cert_callback = callback;
}

/* NID 0x260F5A85, Sony 0x81016587: SSL_CTX_set_verify's mode (1 checks the server) */
void sceSslInternalCtxSetVerify(void *handle, int mode)
{
    VsContext *context = handle;
    if (is_context(context))
        context->verify_mode = mode;
}

/* NID 0xAF50B945, Sony 0x81016581: SSL_CTX_set_cert_verify_callback, called in place of the
 * check against the CA bundle as (ssl, certificates, count, argument, &reason) */
void sceSslInternalCtxSetCertVerifyCallback(void *handle, VsVerifyCallback callback, void *argument)
{
    VsContext *context = handle;
    if (is_context(context)) {
        context->verify_callback = callback;
        context->verify_argument = argument;
    }
}

/* ---- socket BIOs ---- */

/* NID 0xFFE2ED51, Sony 0x81000DFB: BIO_new_socket; close_flag 1 closes the socket with it */
void *sceSslInternalBioNewSocket(int fd, int close_flag)
{
    VsBio *bio = calloc(1, sizeof(*bio));
    if (bio == NULL) {
        vs_note_out_of_memory();
        return NULL;
    }
    bio->magic = BIO_MAGIC;
    bio->fd = fd;
    bio->has_fd = 1;
    bio->close_on_free = close_flag & 1;
    return bio;
}

static void bio_free(VsBio *bio)
{
    if (!is_bio(bio))
        return;
    if (bio->has_fd && bio->close_on_free)
        (void)vs_platform_socket_close(bio->fd);
    bio->magic = 0;
    free(bio);
}

/* NID 0x16D7C7CA, Sony 0x81000A21: BIO_ctrl; -2 for a BIO that has none, as OpenSSL's */
long sceSslInternalBioCtrl(void *handle, int command, long value, void *pointer)
{
    VsBio *bio = handle;
    if (bio == NULL)
        return 0;
    if (!is_bio(bio))
        return -2;
    switch (command) {
    case VS_BIO_CTRL_SET_HOST:
        if (!bio->has_fd)
            return -1;
        bio->host = pointer;
        VITALS_VERBOSE("bio %p host %p %.64s", (void *)bio, pointer, pointer != NULL ? (const char *)pointer : "-");
        return 1;
    case VS_BIO_CTRL_GET_HOST:
        if (pointer == NULL || !bio->has_fd)
            return -1;
        *(const char **)pointer = bio->host;
        return 1;
    case VS_BIO_C_SET_FD:
        if (pointer == NULL)
            return -1;
        bio->fd = *(const int *)pointer;
        bio->has_fd = 1;
        bio->close_on_free = (int)(value & 1);
        return 1;
    case VS_BIO_C_GET_FD:
        if (!bio->has_fd)
            return -1;
        if (pointer != NULL)
            *(int *)pointer = bio->fd;
        return bio->fd;
    case VS_BIO_CTRL_GET_CLOSE:
        return bio->close_on_free;
    case VS_BIO_CTRL_SET_CLOSE:
        bio->close_on_free = (int)(value & 1);
        return 1;
    default:
        VITALS_VERBOSE("bio %p ctrl %d %ld %p ignored", (void *)bio, command, value, pointer);
        return 0;
    }
}

/* ---- connections ---- */

/* NID 0xD28834E6, Sony 0x81019741: SSL_new; NULL when it fails */
void *sceSslInternalNew(void *handle)
{
    VsContext *context = handle;
    if (!is_context(context))
        return NULL;
    VsSsl *ssl = calloc(1, sizeof(*ssl));
    if (ssl == NULL) {
        vs_note_out_of_memory();
        return NULL;
    }
    ssl->magic = SSL_MAGIC;
    vs_lock();
    ++context->references;
    vs_unlock();
    ssl->context = context;
    mbedtls_ssl_init(&ssl->tls);
    mbedtls_ssl_config_init(&ssl->config);
    return ssl;
}

/* SSL_set_bio's and SSL_free's: a BIO used both ways is freed once */
static void free_bios(VsSsl *ssl)
{
    if (ssl->rbio != NULL && ssl->rbio != ssl->wbio)
        bio_free(ssl->rbio);
    bio_free(ssl->wbio);
    ssl->rbio = ssl->wbio = NULL;
}

/* NID 0x19B2BB58, Sony 0x81019397: SSL_free, with its BIOs, as OpenSSL's */
void sceSslInternalFree(void *handle)
{
    VsSsl *ssl = handle;
    if (!is_ssl(ssl))
        return;
    mbedtls_ssl_free(&ssl->tls);
    mbedtls_ssl_config_free(&ssl->config);
    vitals_session_free(ssl->offered);
    vs_session_free(ssl->session);
    if (ssl->client_cert != NULL)
        (void)sceSslInternalCertFree(ssl->client_cert);
    if (ssl->client_key != NULL)
        (void)sceSslInternalKeyFree(ssl->client_key);
    free_bios(ssl);
    context_release(ssl->context);
    mbedtls_platform_zeroize(ssl, sizeof(*ssl));
    free(ssl);
}

/* NID 0x0DB6C206, Sony 0x81019BB1: SSL_set_options, which only adds bits */
uint32_t sceSslInternalSetOptions(void *handle, uint32_t options)
{
    VsSsl *ssl = handle;
    if (!is_ssl(ssl))
        return 0;
    ssl->options |= options;
    return ssl->options;
}

/* NID 0x4A1557A7, Sony 0x81019A15: SSL_set_bio; the BIOs it replaces are freed */
void sceSslInternalSetBio(void *handle, void *read_bio, void *write_bio)
{
    VsSsl *ssl = handle;
    if (!is_ssl(ssl))
        return;
    if (ssl->rbio != read_bio || ssl->wbio != write_bio) {
        if (ssl->rbio != read_bio && ssl->rbio != write_bio && ssl->rbio != ssl->wbio)
            bio_free(ssl->rbio);
        if (ssl->wbio != read_bio && ssl->wbio != write_bio)
            bio_free(ssl->wbio);
    }
    ssl->rbio = read_bio;
    ssl->wbio = write_bio;
}

/* NID 0xF2C9B744, Sony 0x8101B08B: SSL_set_info_callback; called for alerts */
void sceSslInternalSetInfoCallback(void *handle, VsInfoCallback callback)
{
    VsSsl *ssl = handle;
    if (is_ssl(ssl))
        ssl->info_callback = callback;
}

/* NID 0xF71DB06F, Sony 0x8101B097: a callback and its argument, kept (Sony's libhttp gives one
 * that does nothing) */
void sceSslInternalSetCallback(void *handle, void *callback, void *argument)
{
    VsSsl *ssl = handle;
    if (is_ssl(ssl)) {
        ssl->message_callback = callback;
        ssl->message_argument = argument;
    }
}

/* The connection started over, as OpenSSL 0.9.8's SSL_clear: its TLS state and what the last
 * handshake left, the BIOs, the context's settings, the client certificate and the session kept */
static void start_over(VsSsl *ssl)
{
    if (!ssl->ready && !ssl->handshake_done && ssl->failure == VS_FAILED_NOTHING)
        return;
    mbedtls_ssl_free(&ssl->tls);
    mbedtls_ssl_config_free(&ssl->config);
    mbedtls_ssl_init(&ssl->tls);
    mbedtls_ssl_config_init(&ssl->config);
    vitals_session_free(ssl->offered);
    ssl->offered = NULL;
    ssl->has_session_key = 0;
    ssl->ready = ssl->handshake_done = ssl->close_notify = ssl->close_sent = 0;
    ssl->resumed = ssl->refused = ssl->certificate_requested = 0;
    ssl->failure = VS_FAILED_NOTHING;
    ssl->socket_result = ssl->tls_result = ssl->verify_result = 0;
    ssl->ca_names = NULL;
    ssl->ca_name_count = 0;
}

/* NID 0xCEE46B33, Sony 0x8101AE2D: SSL_set_connect_state. On a connection used before (the PSP's
 * DNAS keeps one across requests, a new socket under it each time): started over first */
void sceSslInternalSetConnectState(void *handle)
{
    VsSsl *ssl = handle;
    if (!is_ssl(ssl))
        return;
    start_over(ssl);
    ssl->connecting = 1;
}

/* SSL_clear: started over, as a client again. 1 */
int vs_ssl_clear(void *handle)
{
    VsSsl *ssl = handle;
    if (!is_ssl(ssl))
        return 0;
    start_over(ssl);
    return 1;
}

/* BIO_set_cb_arg and BIO_get_cb_arg (Sony's functions for OpenSSL's macros) */
void vs_bio_set_callback_argument(void *handle, void *argument)
{
    VsBio *bio = handle;
    if (is_bio(bio))
        bio->callback_argument = argument;
}

void *vs_bio_get_callback_argument(void *handle)
{
    VsBio *bio = handle;
    return is_bio(bio) ? bio->callback_argument : NULL;
}

static int is_session(const VsSession *session)
{
    return session != NULL && session->magic == SESSION_MAGIC;
}

/* SSL_get_session: the connection's, no reference taken; one made once a handshake is done, NULL
 * before (and none given with SSL_set_session) */
void *vs_ssl_get_session(void *handle)
{
    VsSsl *ssl = handle;
    if (!is_ssl(ssl))
        return NULL;
    if (ssl->session == NULL && ssl->handshake_done) {
        VsSession *session = calloc(1, sizeof(*session));
        if (session == NULL) {
            vs_note_out_of_memory();
            return NULL;
        }
        session->magic = SESSION_MAGIC;
        session->references = 1;
        ssl->session = session;
    }
    return ssl->session;
}

/* One more reference (Sony's 0x86D0771E, OpenSSL 1.1's SSL_SESSION_up_ref): the new count */
int vs_session_reference(void *handle)
{
    VsSession *session = handle;
    if (!is_session(session))
        return 0;
    vs_lock();
    int count = ++session->references;
    vs_unlock();
    return count;
}

/* SSL_SESSION_free: one reference fewer, freed with the last; NULL is nothing */
void vs_session_free(void *handle)
{
    VsSession *session = handle;
    if (!is_session(session))
        return;
    vs_lock();
    int left = --session->references;
    vs_unlock();
    if (left <= 0) {
        session->magic = 0;
        free(session);
    }
}

/* SSL_set_session: the connection holds the session given (NULL: none). 1, as OpenSSL 0.9.8's */
int vs_ssl_set_session(void *handle, void *session)
{
    VsSsl *ssl = handle;
    if (!is_ssl(ssl))
        return 0;
    if (session != NULL && !is_session(session))
        return 0;
    if (session != ssl->session) {
        if (session != NULL)
            (void)vs_session_reference(session);
        vs_session_free(ssl->session);
        ssl->session = session;
    }
    return 1;
}

/* SSL_session_reused: whether the last handshake resumed a session */
int vs_ssl_session_reused(void *handle)
{
    VsSsl *ssl = handle;
    return is_ssl(ssl) && ssl->handshake_done && ssl->resumed;
}

/* The socket BIO's send and receive, as Sony's: SceNet's errno cleared first, and what the socket
 * returned kept for the caller when it failed */
/* A callback BIO's send or receive: what it moved, or its error as the socket's */
static int transport_result(VsSsl *ssl, int result, int sending)
{
    if (result > 0 || (result == 0 && !sending))
        return result;
    if (result == VITALS_SSL_WOULD_BLOCK) {
        ssl->failure = sending ? VS_FAILED_WANT_WRITE : VS_FAILED_WANT_READ;
        return sending ? MBEDTLS_ERR_SSL_WANT_WRITE : MBEDTLS_ERR_SSL_WANT_READ;
    }
    if (result == 0) {
        ssl->failure = VS_FAILED_SEND_ZERO;
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    ssl->failure = sending ? VS_FAILED_SEND : VS_FAILED_RECEIVE;
    ssl->socket_result = result;
    return sending ? MBEDTLS_ERR_NET_SEND_FAILED : MBEDTLS_ERR_NET_RECV_FAILED;
}

static int tls_send(void *context, const unsigned char *data, size_t size)
{
    VsSsl *ssl = context;
    if (is_bio(ssl->wbio) && ssl->wbio->send != NULL)
        return transport_result(ssl, ssl->wbio->send(ssl->wbio->transport, data, size), 1);
    if (!is_bio(ssl->wbio) || !ssl->wbio->has_fd)
        return MBEDTLS_ERR_NET_INVALID_CONTEXT;
    int result;
    /* A signal is no failure: sent again, as vitals-http's transport does */
    do {
        vs_platform_clear_net_errno();
        result = sceNetSend(ssl->wbio->fd, data, (unsigned int)size, 0);
    } while (result == (int)VS_NET_ERROR_EINTR);
    if (result > 0)
        return result;
    if (result == 0) {
        ssl->failure = VS_FAILED_SEND_ZERO;
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    ssl->failure = VS_FAILED_SEND;
    ssl->socket_result = result;
    return result == (int)VS_NET_ERROR_EAGAIN ? MBEDTLS_ERR_SSL_WANT_WRITE : MBEDTLS_ERR_NET_SEND_FAILED;
}

static int tls_recv(void *context, unsigned char *data, size_t size)
{
    VsSsl *ssl = context;
    if (is_bio(ssl->rbio) && ssl->rbio->receive != NULL)
        return transport_result(ssl, ssl->rbio->receive(ssl->rbio->transport, data, size), 0);
    if (!is_bio(ssl->rbio) || !ssl->rbio->has_fd)
        return MBEDTLS_ERR_NET_INVALID_CONTEXT;
    int result;
    do {
        vs_platform_clear_net_errno();
        result = sceNetRecv(ssl->rbio->fd, data, (unsigned int)size, 0);
    } while (result == (int)VS_NET_ERROR_EINTR);
    if (result >= 0)
        return result;
    ssl->failure = VS_FAILED_RECEIVE;
    ssl->socket_result = result;
    return result == (int)VS_NET_ERROR_EAGAIN ? MBEDTLS_ERR_SSL_WANT_READ : MBEDTLS_ERR_NET_RECV_FAILED;
}

/* Whether the server's certificate names the address (an IP address entry in subjectAltName) */
static int names_address(const mbedtls_x509_crt *certificate, const unsigned char address[4])
{
    for (const mbedtls_x509_sequence *entry = &certificate->subject_alt_names; entry != NULL && entry->buf.p != NULL;
         entry = entry->next) {
        mbedtls_x509_subject_alternative_name name;
        if (mbedtls_x509_parse_subject_alt_name(&entry->buf, &name) != 0)
            continue;
        int same = name.type == MBEDTLS_X509_SAN_IP_ADDRESS && name.san.unstructured_name.len == 4 &&
                   memcmp(name.san.unstructured_name.p, address, 4) == 0;
        mbedtls_x509_free_subject_alt_name(&name);
        if (same)
            return 1;
    }
    return 0;
}

/* As vitals-http: a self-signed server certificate that is itself trusted (in the bundle or the
 * context's store) counts as trusted; its other checks (host name, dates) still apply */
static int verify_certificate(void *context, mbedtls_x509_crt *certificate, int depth, uint32_t *flags)
{
    VsSsl *ssl = context;
    if (depth == 0 && (*flags & MBEDTLS_X509_BADCERT_NOT_TRUSTED) != 0 &&
        vitals_ca_trusts_exact(vs_find_issuers_with_store, ssl, certificate))
        *flags &= ~(uint32_t)MBEDTLS_X509_BADCERT_NOT_TRUSTED;
    if (depth == 0 && ssl->check_address && !names_address(certificate, ssl->address))
        *flags |= MBEDTLS_X509_BADCERT_CN_MISMATCH;
    return 0;
}

/* No roots for Mbed TLS when the verify callback decides: it looks them up itself */
static int no_issuers(void *context, const mbedtls_x509_crt *child, mbedtls_x509_crt **candidates)
{
    (void)context, (void)child;
    *candidates = NULL;
    return 0;
}

/* Mbed TLS's flags for the callback's reason, which pick the alert (Sony's map is in the README) */
static uint32_t refused_flags(int reason)
{
    switch (reason) {
    case 3:
        return MBEDTLS_X509_BADCERT_FUTURE;
    case 4:
        return MBEDTLS_X509_BADCERT_EXPIRED;
    case 8:
        return MBEDTLS_X509_BADCERT_REVOKED;
    default:
        return MBEDTLS_X509_BADCERT_OTHER;
    }
}

#define MAX_CHAIN 16

/* With a verify callback: Mbed TLS's own findings are dropped, and once it has the server's chain
 * (depth 0 is called last) the callback decides, as Sony's calls it, with the certificates as the
 * server sent them */
static int run_verify_callback(VsSsl *ssl, mbedtls_x509_crt *certificate)
{
    VsCert *certs = calloc(MAX_CHAIN, sizeof(*certs));
    void *handles[MAX_CHAIN];
    if (certs == NULL) {
        vs_note_out_of_memory();
        return -1;
    }
    int count = 0;
    for (mbedtls_x509_crt *crt = certificate; crt != NULL && crt->raw.p != NULL && count < MAX_CHAIN; crt = crt->next) {
        vs_cert_borrow(&certs[count], crt);
        handles[count] = &certs[count];
        ++count;
    }
    vs_certificate_lookups_reset();
    ssl->verify_result = 0;
    /* libhttp's argument: the flags, and the host name its check compares */
    const void *argument = ssl->context->verify_argument;
    const void *callback = (const void *)ssl->context->verify_callback;
    const char *checked = vs_platform_verify_host(callback, argument);
    VITALS_VERBOSE("ssl %p verify flags=%08X host %p %.64s", (void *)ssl,
               (unsigned int)vs_platform_verify_flags(callback, argument), (const void *)checked,
               checked != NULL ? checked : "-");
    (void)argument, (void)callback, (void)checked;
    int accepted = ssl->context->verify_callback(ssl, handles, count, ssl->context->verify_argument,
                                                 &ssl->verify_result);
    vs_certificate_lookups_reset();
    for (int i = 0; i < count; ++i)
        vs_cert_return(&certs[i]);
    free(certs);
    VITALS_VERBOSE("ssl %p verify callback %d reason=%d chain=%d", (void *)ssl, accepted, ssl->verify_result, count);
    return accepted != 0;
}

static int verify_with_callback(void *context, mbedtls_x509_crt *certificate, int depth, uint32_t *flags)
{
    VsSsl *ssl = context;
    *flags = 0;
    if (depth > 0)
        return 0;
    int accepted = run_verify_callback(ssl, certificate);
    if (accepted < 0)
        return MBEDTLS_ERR_X509_ALLOC_FAILED;
    if (!accepted)
        *flags = refused_flags(ssl->verify_result);
    return 0;
}

/* The server asked for a certificate: the context's client certificate callback picks one, as
 * Sony's calls it, from the CA names the server gave (each a 2-byte length, then a DER Name);
 * libhttp's gives the certificate sceHttpsLoadCert loaded when one of them is its issuer. Without
 * one Mbed TLS sends none */
static int certificate_request(void *context, mbedtls_ssl_context *tls, const unsigned char *names, size_t length)
{
    VsSsl *ssl = context;
    VsClientCertCallback callback = ssl->context->client_cert_callback;
    ssl->certificate_requested = 1;
    if (callback == NULL)
        return 0;
    int count = 0;
    for (size_t at = 0; at + 2 <= length;) {
        size_t size = ((size_t)names[at] << 8) | names[at + 1];
        if (size > length - at - 2)
            break;
        at += 2 + size;
        ++count;
    }
    void **parsed = count > 0 ? calloc((size_t)count, sizeof(*parsed)) : NULL;
    if (count > 0 && parsed == NULL) {
        vs_note_out_of_memory();
        return MBEDTLS_ERR_SSL_ALLOC_FAILED;
    }
    int kept = 0;
    for (size_t at = 0; kept < count && at + 2 <= length;) {
        size_t size = ((size_t)names[at] << 8) | names[at + 1];
        mbedtls_x509_buf raw = {MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE, size, (unsigned char *)names + at + 2};
        void *name = vs_name_new(&raw);
        if (name != NULL)
            parsed[kept++] = name;
        at += 2 + size;
    }
    ssl->ca_names = parsed;
    ssl->ca_name_count = kept;
    void *cert = NULL, *key = NULL;
    int chosen = callback(ssl, &cert, &key);
    ssl->ca_names = NULL;
    ssl->ca_name_count = 0;
    for (int i = 0; i < kept; ++i)
        vs_name_free(parsed[i]);
    free(parsed);
    const mbedtls_x509_crt *crt = vs_certificate(cert);
    mbedtls_pk_context *pk = vs_key(key);
    VITALS_VERBOSE("ssl %p certificate request names=%d chosen=%d", (void *)ssl, kept, chosen);
    if (chosen != 1 || crt == NULL || pk == NULL) {
        if (cert != NULL)
            (void)sceSslInternalCertFree(cert);
        if (key != NULL)
            (void)sceSslInternalKeyFree(key);
        return 0;
    }
    /* The connection keeps them for the handshake, which uses them until it ends */
    if (ssl->client_cert != NULL)
        (void)sceSslInternalCertFree(ssl->client_cert);
    if (ssl->client_key != NULL)
        (void)sceSslInternalKeyFree(ssl->client_key);
    ssl->client_cert = cert;
    ssl->client_key = key;
    return mbedtls_ssl_set_hs_own_cert(tls, (mbedtls_x509_crt *)crt, pk);
}

/* The key a connection's sessions are kept under (vitals/session_cache.h): the server's name and
 * all its trust in the server rested on, so that a session is only resumed under the same checks:
 * how the certificate is checked, the callback and its argument (libhttp's flags), the context's own
 * CAs (by their digest) and whether the bundle counts, a client identity, the suites and ALPN names
 * offered. 0, or -1 (no resumption for the connection) */
static int make_session_key(VsSsl *ssl, const char *host)
{
    const VsContext *context = ssl->context;
    uintptr_t tags[] = {
        (uintptr_t)ssl->check,
        (uintptr_t)context->verify_callback,
        (uintptr_t)context->verify_argument,
        ssl->check == VS_CHECK_CALLBACK
            ? vs_platform_verify_flags((const void *)context->verify_callback, context->verify_argument)
            : 0,
        (uintptr_t)context->no_bundle,
        (uintptr_t)context->own_certificate,
        (uintptr_t)ssl->check_address,
        (uintptr_t)context->profile,
    };
    unsigned char bytes[32 + sizeof(context->suites) + 256];
    size_t size = 32;
    vs_store_digest(context->store, bytes);
    memcpy(bytes + size, context->suites, sizeof(context->suites));
    size += sizeof(context->suites);
    for (int i = 0; i < 5 && context->alpn[i] != NULL; ++i) {
        size_t length = strlen(context->alpn[i]) + 1;
        if (length > sizeof(bytes) - size)
            return -1;
        memcpy(bytes + size, context->alpn[i], length);
        size += length;
    }
    return vitals_session_key(&ssl->session_key, host, tags, sizeof(tags) / sizeof(tags[0]), bytes, size);
}

/* The heap after a handshake: how much of the pool is in use, and the most it has been, so the
 * room a handshake takes (with the connection's records, certificates and the CA index) shows */
static void log_heap(const VsSsl *ssl)
{
    unsigned int capacity = 0, peak = 0, used = 0;
    vs_platform_heap_stats(&capacity, &peak, &used);
    VITALS_VERBOSE("ssl %p heap: %u in use, at most %u of %u", (const void *)ssl, used, peak, capacity);
    (void)ssl;
    (void)capacity;
    (void)peak;
    (void)used;
}

/* Mbed TLS for one connection, on its first connect: TLS 1.2 to 1.3, the host name the read BIO
 * carries as SNI and for the certificate check; an IPv4 address isn't sent, as Sony's */
static int setup(VsSsl *ssl)
{
    if (ssl->ready)
        return 0;
    int result = mbedtls_ssl_config_defaults(&ssl->config, MBEDTLS_SSL_IS_CLIENT,
                                             MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (result != 0)
        return result;
    /* As vitals-http: SHA-1 signatures stay allowed for Sony's own servers */
    ssl->profile = mbedtls_x509_crt_profile_default;
    ssl->profile.allowed_mds |= MBEDTLS_X509_ID_FLAG(MBEDTLS_MD_SHA1);
    mbedtls_ssl_conf_cert_profile(&ssl->config, &ssl->profile);
    mbedtls_ssl_conf_min_tls_version(&ssl->config, MBEDTLS_SSL_VERSION_TLS1_2);
    mbedtls_ssl_conf_max_tls_version(&ssl->config, MBEDTLS_SSL_VERSION_TLS1_3);
    result = vs_apply_profile(ssl);
    if (result != 0)
        return result;
    if (ssl->context->profile == VITALS_SSL_PROFILE_MODERN && ssl->context->suites[0] != 0) {
        /* Only the versions the suites given are for (TLS 1.3's are 0x13xx) */
        int tls13 = 0, tls12 = 0;
        for (const int *suite = ssl->context->suites; *suite != 0; ++suite) {
            if ((*suite >> 8) == 0x13)
                tls13 = 1;
            else
                tls12 = 1;
        }
        if (!tls13)
            mbedtls_ssl_conf_max_tls_version(&ssl->config, MBEDTLS_SSL_VERSION_TLS1_2);
        if (!tls12)
            mbedtls_ssl_conf_min_tls_version(&ssl->config, MBEDTLS_SSL_VERSION_TLS1_3);
        mbedtls_ssl_conf_ciphersuites(&ssl->config, ssl->context->suites);
    }
    if (ssl->context->alpn[0] != NULL) {
        /* Mbed TLS takes the list without const; it only reads it */
        result = mbedtls_ssl_conf_alpn_protocols(&ssl->config, (const char **)ssl->context->alpn);
        if (result != 0)
            return result;
    }
    int verify = ssl->context->verify_mode & 1;
    /* Deferred: the caller decides from what was found (vitalsSslGetCertificateFlags) */
    int deferred = verify && ssl->context->deferred_verify && ssl->context->verify_callback == NULL;
    mbedtls_ssl_conf_authmode(&ssl->config, !verify ? MBEDTLS_SSL_VERIFY_NONE
                                            : deferred ? MBEDTLS_SSL_VERIFY_OPTIONAL
                                                       : MBEDTLS_SSL_VERIFY_REQUIRED);
    if (deferred) {
        mbedtls_ssl_conf_ca_cb(&ssl->config, vs_find_issuers_with_store, ssl);
        mbedtls_ssl_conf_verify(&ssl->config, verify_certificate, ssl);
    } else if (verify && ssl->context->verify_callback != NULL) {
        mbedtls_ssl_conf_ca_cb(&ssl->config, no_issuers, NULL);
        mbedtls_ssl_conf_verify(&ssl->config, verify_with_callback, ssl);
    } else if (verify) {
        /* The bundle, and the certificates 05F6A292 gave the context */
        mbedtls_ssl_conf_ca_cb(&ssl->config, vs_find_issuers_with_store, ssl);
        mbedtls_ssl_conf_verify(&ssl->config, verify_certificate, ssl);
    }
    ssl->check = !verify                                 ? VS_CHECK_NONE
                 : deferred                              ? VS_CHECK_DEFERRED
                 : ssl->context->verify_callback != NULL ? VS_CHECK_CALLBACK
                                                         : VS_CHECK_MBEDTLS;
    /* Sessions are kept for a server whose certificate is checked, and never with the console's
     * own ClientHello (which asks for no tickets) */
    int resumable = ssl->check != VS_CHECK_NONE && ssl->context->profile != VITALS_SSL_PROFILE_CONSOLE;
    if (resumable)
        vitals_session_configure(&ssl->config);
    mbedtls_ssl_conf_cert_request_cb(&ssl->config, certificate_request, ssl);
    if (ssl->context->own_certificate != NULL && ssl->context->own_key != NULL) {
        result = mbedtls_ssl_conf_own_cert(&ssl->config, ssl->context->own_certificate, ssl->context->own_key);
        if (result != 0)
            return result;
    }
    result = mbedtls_ssl_setup(&ssl->tls, &ssl->config);
    if (result != 0)
        return result;
    const char *host = is_bio(ssl->rbio) ? ssl->rbio->host : NULL;
    /* The firmware's libhttp gives none with BIO_ctrl (the one read for this gives its check's
     * host name, command 100): its verify callback's argument has it */
    if (host == NULL && ssl->context->verify_callback != NULL && ssl->context->verify_argument != NULL) {
        host = vs_platform_verify_host((const void *)ssl->context->verify_callback, ssl->context->verify_argument);
        VITALS_VERBOSE("ssl %p host from the verify argument", (void *)ssl);
    }
    if (host != NULL && (strlen(host) >= 256 || host[0] == '\0'))
        host = NULL;
    ssl->check_address = host != NULL && vs_platform_parse_ipv4(host, ssl->address);
    /* NULL: no SNI, and no name for Mbed TLS to check */
    result = mbedtls_ssl_set_hostname(&ssl->tls, ssl->check_address ? NULL : host);
    if (result != 0)
        return result;
    if (resumable && host != NULL && make_session_key(ssl, host) == 0) {
        ssl->has_session_key = 1;
        ssl->offered = vitals_session_offer(&ssl->session_key, &ssl->tls);
    }
    mbedtls_ssl_set_bio(&ssl->tls, ssl, tls_send, tls_recv, NULL);
    ssl->ready = 1;
    VITALS_VERBOSE("ssl %p host=%s verify=%d", (void *)ssl, host != NULL ? host : "-", verify);
    return 0;
}

static int out_of_memory(int result)
{
    return result == MBEDTLS_ERR_SSL_ALLOC_FAILED || result == MBEDTLS_ERR_X509_ALLOC_FAILED ||
           result == MBEDTLS_ERR_MPI_ALLOC_FAILED || result == MBEDTLS_ERR_PK_ALLOC_FAILED;
}

/* The caller's return for an Mbed TLS failure, with failure set for SSL_get_error */
static int failed(VsSsl *ssl, int result)
{
    if ((ssl->failure == VS_FAILED_RECEIVE || ssl->failure == VS_FAILED_SEND) &&
        (result == MBEDTLS_ERR_NET_RECV_FAILED || result == MBEDTLS_ERR_NET_SEND_FAILED ||
         result == MBEDTLS_ERR_SSL_WANT_READ || result == MBEDTLS_ERR_SSL_WANT_WRITE))
        return ssl->socket_result;
    if (ssl->failure == VS_FAILED_SEND_ZERO && result == MBEDTLS_ERR_SSL_WANT_WRITE)
        return 0;
    /* Waiting on the callback BIO; TLS can also ask for more with nothing tried yet */
    if (result == MBEDTLS_ERR_SSL_WANT_READ || result == MBEDTLS_ERR_SSL_WANT_WRITE) {
        if (ssl->failure == VS_FAILED_NOTHING)
            ssl->failure = result == MBEDTLS_ERR_SSL_WANT_READ ? VS_FAILED_WANT_READ : VS_FAILED_WANT_WRITE;
        if (ssl->failure == VS_FAILED_WANT_READ || ssl->failure == VS_FAILED_WANT_WRITE)
            return -1;
    }
    if (result == MBEDTLS_ERR_SSL_CONN_EOF) {
        ssl->failure = VS_FAILED_EOF;
        return 0;
    }
    if (result == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
        ssl->failure = VS_FAILED_CLOSED;
        ssl->close_notify = 1;
        return 0;
    }
    ssl->failure = VS_FAILED_TLS;
    ssl->tls_result = result;
    if (out_of_memory(result))
        vs_note_out_of_memory();
    /* An alert from the server, for the info callback (libhttp logs its number) */
    if (result == MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE && ssl->info_callback != NULL)
        ssl->info_callback(ssl, VS_CB_ALERT | VS_CB_READ,
                           (2 << 8) | (int)ssl->tls.MBEDTLS_PRIVATE(in_msg)[1]);
    return -1;
}

/* What the connection's check found, for a session kept from it: Mbed TLS's flags for a deferred
 * check (vitalsSslGetVerifyResult), the callback's reason, or 0 */
static uint32_t check_found(const VsSsl *ssl)
{
    if (ssl->resumed)
        return vitals_session_verify(ssl->offered);
    if (ssl->check == VS_CHECK_DEFERRED)
        return mbedtls_ssl_get_verify_result(&ssl->tls);
    return ssl->check == VS_CHECK_CALLBACK ? (uint32_t)ssl->verify_result : 0;
}

/* After a handshake, and after each TLS 1.3 ticket: the session kept for the next connection */
static void keep_session(VsSsl *ssl)
{
    if (!ssl->has_session_key)
        return;
    vitals_session_keep(&ssl->session_key, &ssl->tls, check_found(ssl),
                        ssl->resumed ? NULL : mbedtls_ssl_get_peer_cert(&ssl->tls), ssl->resumed ? ssl->offered : NULL,
                        ssl->certificate_requested);
}

typedef struct Replay {
    VsSsl *ssl;
    int accepted;
} Replay;

/* The callback's check of a resumed session's chain, as the server sent it then */
static void replay(void *argument)
{
    Replay *run = argument;
    VsSsl *ssl = run->ssl;
    mbedtls_x509_crt chain;
    mbedtls_x509_crt_init(&chain);
    run->accepted = 0;
    int count = vitals_session_chain_length(ssl->offered);
    for (int i = 0; i < count; ++i) {
        const unsigned char *der = NULL;
        size_t size = 0;
        if (vitals_session_chain(ssl->offered, i, &der, &size) != 0 ||
            mbedtls_x509_crt_parse_der(&chain, der, size) != 0) {
            mbedtls_x509_crt_free(&chain);
            return;
        }
    }
    run->accepted = count > 0 && run_verify_callback(ssl, &chain) == 1;
    mbedtls_x509_crt_free(&chain);
}

/* The handshake is done. A session offered and not resumed is let go; one resumed is the
 * connection's: its check is replayed with the chain it had (a callback's; a deferred check's
 * flags are given back as they were found, vitalsSslGetVerifyResult), and when the callback
 * refuses now the connection ends as a refused handshake does. Then the session is kept for the
 * next connection (TLS 1.2's now; TLS 1.3's tickets arrive with the data). 0, or -1 when refused */
static int finish_handshake(VsSsl *ssl, int large_stack)
{
    int resumed = mbedtls_ssl_vitals_resumed(&ssl->tls);
    if (resumed == 0 || ssl->offered == NULL) {
        vitals_session_free(ssl->offered);
        ssl->offered = NULL;
        resumed = 0;
    }
    ssl->resumed = resumed != 0;
    /* A new session: SSL_get_session's next one is its own */
    if (!ssl->resumed) {
        vs_session_free(ssl->session);
        ssl->session = NULL;
    }
    if (ssl->resumed && ssl->check == VS_CHECK_CALLBACK) {
        Replay run = {ssl, 0};
        if (!large_stack || vs_platform_run_on_large_stack(replay, &run) != 0)
            replay(&run);
        if (!run.accepted) {
            VITALS_LOG("ssl %p resumed, and the check refused its chain now: reason=%d", (void *)ssl,
                       ssl->verify_result);
            (void)mbedtls_ssl_send_alert_message(&ssl->tls, MBEDTLS_SSL_ALERT_LEVEL_FATAL,
                                                 MBEDTLS_SSL_ALERT_MSG_BAD_CERT);
            ssl->refused = 1;
            ssl->failure = VS_FAILED_TLS;
            ssl->tls_result = MBEDTLS_ERR_X509_CERT_VERIFY_FAILED;
            return -1;
        }
    }
    if (ssl->resumed)
        VITALS_LOG("ssl %p resumed a session%s", (void *)ssl, resumed == 2 ? " without a key exchange" : "");
    keep_session(ssl);
    return 0;
}

typedef struct Handshake {
    VsSsl *ssl;
    int result;
} Handshake;

static void handshake(void *argument)
{
    Handshake *run = argument;
    run->result = mbedtls_ssl_handshake(&run->ssl->tls);
}

static int connect_now(VsSsl *ssl)
{
    ssl->failure = VS_FAILED_NOTHING;
    if (!vs_initialized()) {
        ssl->failure = VS_FAILED_TLS;
        return -1;
    }
    if (ssl->refused) {
        ssl->failure = VS_FAILED_TLS;
        return -1;
    }
    int result = setup(ssl);
    if (result != 0)
        return failed(ssl, result);
    Handshake run = {ssl, 0};
    /* Not run at all: as Mbed TLS's own failure to allocate, which the app sees as out of memory */
    if (vs_platform_run_on_large_stack(handshake, &run) != 0)
        run.result = MBEDTLS_ERR_SSL_ALLOC_FAILED;
    if (run.result != 0) {
        int returned = failed(ssl, run.result);
        if (ssl->failure == VS_FAILED_TLS)
            VITALS_LOG("ssl %p handshake failed %d flags=%08X", (void *)ssl, run.result,
                       (unsigned int)mbedtls_ssl_get_verify_result(&ssl->tls));
        return returned;
    }
    if (finish_handshake(ssl, 1) != 0)
        return -1;
    ssl->handshake_done = 1;
    VITALS_LOG("ssl %p connected %s %s", (void *)ssl, mbedtls_ssl_get_version(&ssl->tls),
               mbedtls_ssl_get_ciphersuite(&ssl->tls));
    log_heap(ssl);
    return 1;
}

/* NID 0x434710F6: one pass of the handshake on the caller's own stack, for a transport that doesn't
 * block (vitals' callback BIO giving VITALS_SSL_WOULD_BLOCK): 1 once connected, else -1, and
 * SSL_get_error says whether it waits to read (2) or write (3) or failed */
int vitalsSslHandshake(void *handle)
{
    VsSsl *ssl = handle;
    if (!is_ssl(ssl))
        return -1;
    ssl->connecting = 1;
    if (ssl->handshake_done)
        return 1;
    ssl->failure = VS_FAILED_NOTHING;
    if (!vs_initialized() || ssl->refused) {
        ssl->failure = VS_FAILED_TLS;
        return -1;
    }
    int result = setup(ssl);
    if (result == 0)
        result = mbedtls_ssl_handshake(&ssl->tls);
    if (result != 0) {
        int returned = failed(ssl, result);
        if (ssl->failure == VS_FAILED_TLS)
            VITALS_LOG("ssl %p handshake failed %d flags=%08X", (void *)ssl, result,
                       (unsigned int)mbedtls_ssl_get_verify_result(&ssl->tls));
        return returned;
    }
    if (finish_handshake(ssl, 0) != 0)
        return -1;
    ssl->handshake_done = 1;
    VITALS_LOG("ssl %p connected %s %s", (void *)ssl, mbedtls_ssl_get_version(&ssl->tls),
               mbedtls_ssl_get_ciphersuite(&ssl->tls));
    log_heap(ssl);
    return 1;
}

/* NID 0x69C630B4: whether TLS holds data not yet read, a record not yet decrypted included */
int vitalsSslCheckPending(void *handle)
{
    VsSsl *ssl = handle;
    return is_ssl(ssl) && ssl->handshake_done && mbedtls_ssl_check_pending(&ssl->tls);
}

/* NID 0xE5EDD91B, Sony 0x8101ADCF: SSL_connect; 1 once connected */
int sceSslInternalConnect(void *handle)
{
    VsSsl *ssl = handle;
    if (!is_ssl(ssl))
        return -1;
    ssl->connecting = 1;
    return ssl->handshake_done ? 1 : connect_now(ssl);
}

/* NID 0x4F781BB6, Sony 0x81019B11: SSL_read; connects first if it hasn't */
int sceSslInternalRead(void *handle, void *buffer, int size)
{
    VsSsl *ssl = handle;
    if (!is_ssl(ssl) || buffer == NULL || size < 0)
        return -1;
    if (!ssl->handshake_done) {
        int connected = connect_now(ssl);
        if (connected <= 0)
            return connected;
    }
    /* As Sony's: once the server's close_notify has come, a read ends at once */
    if (ssl->close_notify) {
        ssl->failure = VS_FAILED_CLOSED;
        return 0;
    }
    if (size == 0)
        return 0;
    for (;;) {
        ssl->failure = VS_FAILED_NOTHING;
        int result = mbedtls_ssl_read(&ssl->tls, buffer, (size_t)size);
        if (result > 0)
            return result;
        if (result == 0)
            result = MBEDTLS_ERR_SSL_CONN_EOF;
        /* TLS 1.3's session tickets, read on the way to the data, which Mbed TLS 4 reports: first as
         * a want-read with the transport untouched (it only took the message in), then as a ticket */
        if (result == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
            keep_session(ssl);
            continue;
        }
        if (result == MBEDTLS_ERR_SSL_WANT_READ && ssl->failure == VS_FAILED_NOTHING)
            continue;
        return failed(ssl, result);
    }
}

/* NID 0xF39A49C6, Sony 0x81019B4B: SSL_write; all of the data, or the failure */
int sceSslInternalWrite(void *handle, const void *buffer, int size)
{
    VsSsl *ssl = handle;
    if (!is_ssl(ssl) || buffer == NULL || size < 0)
        return -1;
    if (!ssl->handshake_done) {
        int connected = connect_now(ssl);
        if (connected <= 0)
            return connected;
    }
    /* As Sony's: after this side's close_notify, writing is a TLS failure (protocol is shut down) */
    if (ssl->close_sent) {
        ssl->failure = VS_FAILED_TLS;
        ssl->tls_result = MBEDTLS_ERR_SSL_BAD_INPUT_DATA;
        return -1;
    }
    int written = 0;
    while (written < size) {
        ssl->failure = VS_FAILED_NOTHING;
        int result = mbedtls_ssl_write(&ssl->tls, (const unsigned char *)buffer + written,
                                       (size_t)(size - written));
        /* A TLS 1.3 session ticket read on the way, which Mbed TLS 4 reports */
        if (result == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
            keep_session(ssl);
            continue;
        }
        if (result <= 0)
            return written > 0 ? written : failed(ssl, result == 0 ? MBEDTLS_ERR_SSL_WANT_WRITE : result);
        written += result;
    }
    return written;
}

/* NID 0xEC9FAF42, Sony 0x81019B81: SSL_shutdown; sends close_notify once, and is 1 when the
 * server's has arrived too. As Sony's (OpenSSL 0.9.8's): 1 for no connection, and -1 while the
 * handshake isn't done, unless option 0x40000 is set */
int sceSslInternalShutdown(void *handle)
{
    VsSsl *ssl = handle;
    if (ssl == NULL)
        return 1;
    if (!is_ssl(ssl) || (!ssl->handshake_done && (ssl->options & VS_OPTION_SHUTDOWN_IN_HANDSHAKE) == 0))
        return -1;
    if (ssl->handshake_done && !ssl->close_sent) {
        ssl->close_sent = 1;
        (void)mbedtls_ssl_close_notify(&ssl->tls);
    }
    return ssl->close_notify ? 1 : 0;
}

/* NID 0x2F0FC3CD, Sony 0x8101ACC1: SSL_get_error, as Sony's: a TLS failure is 1; after a failed
 * receive 2 (any error, as Sony's socket BIO asks for a retry on each), after a send that sent
 * nothing 3; 0 returned after the server's close_notify is 6; anything else 5, a system error,
 * whose SceNet errno the caller reads */
int sceSslInternalGetError(void *handle, int returned)
{
    VsSsl *ssl = handle;
    if (returned > 0)
        return VS_KIND_NONE;
    if (!is_ssl(ssl))
        return VS_KIND_SSL;
    switch (ssl->failure) {
    case VS_FAILED_TLS:
        return VS_KIND_SSL;
    case VS_FAILED_RECEIVE:
        return returned < 0 ? VS_KIND_WANT_READ : VS_KIND_SYSCALL;
    case VS_FAILED_SEND_ZERO:
    case VS_FAILED_WANT_WRITE:
        return VS_KIND_WANT_WRITE;
    case VS_FAILED_WANT_READ:
        return VS_KIND_WANT_READ;
    case VS_FAILED_CLOSED:
        return returned == 0 ? VS_KIND_ZERO_RETURN : VS_KIND_SYSCALL;
    default:
        return VS_KIND_SYSCALL;
    }
}

/* NID 0x24C6257F, Sony 0x81019995: an item of the connection by number: 1, 5 and 6 the Cert-C
 * objects certificate.c's functions take (one here), 2, 3, 4 and 7 what CBEC7D13 set, NULL until it
 * does */
int sceSslInternalGetItem(void *handle, int item, const void **out)
{
    if (!is_ssl(handle) || out == NULL)
        return 10017;
    switch (item) {
    case 1:
    case 5:
    case 6:
        *out = vs_cert_library();
        return 0;
    case 2:
    case 3:
    case 4:
    case 7:
        *out = ((VsSsl *)handle)->items[item];
        return 0;
    default:
        return 10011;
    }
}

/* NID 0xB0E4CB2F, Sony 0x8101AF8F: SSL_set_verify_result */
void sceSslInternalSetVerifyResult(void *handle, int result)
{
    VsSsl *ssl = handle;
    if (is_ssl(ssl))
        ssl->verify_result = result;
}

/* NID 0xA4EA9DE0, Sony 0x810163C5: how many CA names the server's certificate request gave, while
 * the client certificate callback runs; 0 otherwise */
int sceSslInternalGetCaNameCount(void *handle)
{
    VsSsl *ssl = handle;
    return is_ssl(ssl) ? ssl->ca_name_count : 0;
}

/* NID 0x243DE290, Sony 0x810163F7: one of them, as a name object the connection keeps */
int sceSslInternalGetCaName(void *handle, int index, void **name)
{
    VsSsl *ssl = handle;
    if (!is_ssl(ssl) || name == NULL)
        return 10017;
    if (index < 0 || index >= ssl->ca_name_count)
        return 10008;
    *name = ssl->ca_names[index];
    return 0;
}

/* NID 0xD776E2F8, Sony 0x81019A71: SSL_pending, through the method as Sony's (its slot 64 is
 * SSLeay's ssl_pending): how many bytes read can return without reading the socket. The NetCheck
 * dialog's own TLS calls it */
int sceSslInternalPending(void *handle)
{
    VsSsl *ssl = handle;
    if (!is_ssl(ssl) || !ssl->handshake_done)
        return 0;
    return (int)mbedtls_ssl_get_bytes_avail(&ssl->tls);
}

/* ---- the rest of SSL-C's connection interface, which nothing seen calls ---- */

/* NID 0x133ED36D, Sony 0x8100F4E9: TLSv1_client_method; Sony's speaks TLS 1.0 with it, these
 * methods TLS 1.2 to 1.3 */
const void *sceSslInternalClientMethodTls10(void)
{
    return &g_client_method_3;
}

/* NID 0x3EF42454, Sony 0x8101B07F: SSL_version, the negotiated version (0x0303, 0x0304), and before
 * a handshake its method's, as Sony's (SSL_clear copies it from the method's template): 0x0303 for
 * the client method, 0x0300 for the second, 0x0301 for the TLS 1.0 one */
int sceSslInternalVersion(void *handle)
{
    VsSsl *ssl = handle;
    if (!is_ssl(ssl))
        return 0;
    if (ssl->handshake_done)
        return (int)mbedtls_ssl_get_version_number(&ssl->tls);
    const VsMethod *method = ssl->context->method;
    return method == &g_client_method_2 ? 0x0300 : method == &g_client_method_3 ? 0x0301 : 0x0303;
}

/* NID 0x6F3B9809, Sony 0x81018E5B: SSL_state, as OpenSSL numbers it: 3 (SSL_ST_OK) once
 * connected, before that SSL_ST_BEFORE | SSL_ST_CONNECT */
int sceSslInternalState(void *handle)
{
    VsSsl *ssl = handle;
    if (!is_ssl(ssl))
        return 0;
    return ssl->handshake_done ? 0x03 : 0x5000;
}

/* NID 0xD6D32A2F, Sony 0x8101ACBD: SSL_want: 3 (reading) after a failed receive, 2 (writing) after
 * a failed send, 1 (nothing) otherwise */
int sceSslInternalWant(void *handle)
{
    VsSsl *ssl = handle;
    if (!is_ssl(ssl))
        return 1;
    switch (ssl->failure) {
    case VS_FAILED_RECEIVE:
    case VS_FAILED_WANT_READ:
        return 3;
    case VS_FAILED_SEND:
    case VS_FAILED_SEND_ZERO:
    case VS_FAILED_WANT_WRITE:
        return 2;
    default:
        return 1;
    }
}

/* NID 0xB1745DAD, Sony 0x8101B087: SSL_get_quiet_shutdown; nothing exported sets it */
int sceSslInternalGetQuietShutdown(void *handle)
{
    VsSsl *ssl = handle;
    return is_ssl(ssl) ? ssl->quiet_shutdown : 0;
}

/* NID 0x0C693D36, Sony 0x8101AFA9: SSL_get_current_cipher, NULL before the handshake; it lasts as
 * long as the connection */
const void *sceSslInternalGetCurrentCipher(void *handle)
{
    VsSsl *ssl = handle;
    if (!is_ssl(ssl) || !ssl->handshake_done)
        return NULL;
    ssl->cipher.id = 0x03000000u | (uint32_t)mbedtls_ssl_get_ciphersuite_id_from_ssl(&ssl->tls);
    ssl->cipher.name = mbedtls_ssl_get_ciphersuite(&ssl->tls);
    return &ssl->cipher;
}

/* NID 0x2B90012E, Sony 0x8101BCF7: SSL_CIPHER_get_name, "(NONE)" without one */
const char *sceSslInternalCipherGetName(const void *cipher)
{
    const struct { uint32_t id; const char *name; } *chosen = cipher;
    return chosen != NULL && chosen->name != NULL ? chosen->name : "(NONE)";
}

/* NID 0x92560B8D, Sony 0x81019AE3: SSL_connect, the connect state set first when it isn't, as the
 * other (E5EDD91B) */
int sceSslInternalDoConnect(void *handle)
{
    return sceSslInternalConnect(handle);
}

/* NID 0xCBEC7D13, Sony 0x8101A8A9: sets an item of the connection by number (1 to 12), which
 * 24C6257F gives back; only item 7 may be NULL. 1, 5 and 6 are the Cert-C objects here, which stay */
int sceSslInternalSetItem(void *handle, int item, const void *value)
{
    VsSsl *ssl = handle;
    if (!is_ssl(ssl) || (value == NULL && item != 7))
        return 10017;
    if (item < 1 || item > 12)
        return 10011;
    ssl->items[item] = value;
    return 0;
}

/* NID 0xF4007DBE, Sony 0x8101639D: SSL_get_client_CA_list: on a client the CA names of the server's
 * certificate request, while the client certificate callback runs (A4EA9DE0 and 243DE290 read
 * them); NULL otherwise */
const void *sceSslInternalGetClientCaList(void *handle)
{
    VsSsl *ssl = handle;
    return is_ssl(ssl) && ssl->ca_name_count > 0 ? (const void *)ssl->ca_names : NULL;
}

/* NID 0xCB83EA07, Sony 0x81000BCD: BIO_printf: up to 1 KiB of text, written to the BIO; what was
 * written, 0 without a BIO, -1 when it failed */
int sceSslInternalBioPrintf(void *handle, const char *format, ...)
{
    VsBio *bio = handle;
    if (!is_bio(bio) || format == NULL)
        return 0;
    char text[1024];
    va_list arguments;
    va_start(arguments, format);
    int length = vsnprintf(text, sizeof(text), format, arguments);
    va_end(arguments);
    if (length < 0)
        return -1;
    if ((size_t)length >= sizeof(text))
        length = (int)sizeof(text) - 1;
    int written = 0;
    while (written < length) {
        int sent = bio->send != NULL ? bio->send(bio->transport, (const unsigned char *)text + written,
                                                 (size_t)(length - written))
                                     : sceNetSend(bio->fd, text + written, (unsigned int)(length - written), 0);
        if (sent <= 0)
            return written > 0 ? written : -1;
        written += sent;
    }
    return written;
}

/* ---- contexts' certificates ---- */

void vs_context_free_client_cas(VsContext *context)
{
    for (int i = 0; i < context->client_ca_count; ++i)
        vs_name_free(context->client_ca_names[i]);
    free(context->client_ca_names);
    context->client_ca_names = NULL;
    context->client_ca_count = 0;
}

/* NID 0x00ABEBC3, Sony 0x81017843: SSL_CTX_add_client_CA: a copy of the certificate's subject, which
 * a server would list in its certificate request; 1, or 0 */
int sceSslInternalCtxAddClientCa(void *handle, void *cert)
{
    VsContext *context = handle;
    const mbedtls_x509_crt *crt = vs_certificate(cert);
    if (!is_context(context) || crt == NULL)
        return 0;
    void *name = vs_name_new(&crt->subject_raw);
    void **grown = name != NULL ? realloc(context->client_ca_names,
                                          (size_t)(context->client_ca_count + 1) * sizeof(*grown))
                                : NULL;
    if (grown == NULL) {
        vs_name_free(name);
        vs_note_out_of_memory();
        return 0;
    }
    grown[context->client_ca_count++] = name;
    context->client_ca_names = grown;
    return 1;
}

/* NID 0x05F6A292, Sony 0x810164A3: adds a certificate to the context's own trusted ones, with a type
 * (0, 1 or 2; Sony's stores 0, 1 and 9), which its connections then trust besides the bundle: 1,
 * 0 without both, 10018 for another type */
int sceSslInternalCtxAddTrustedCertificate(void *handle, void *cert, int type)
{
    VsContext *context = handle;
    const mbedtls_x509_crt *crt = vs_certificate(cert);
    if (!is_context(context) || crt == NULL)
        return 0;
    if (type < 0 || type > 2)
        return 10018;
    if (context->store == NULL && (context->store = vitalsSslStoreNew()) == NULL)
        return 10005;
    int result = vitalsSslStoreAdd(context->store, crt->raw.p, crt->raw.len);
    if (result != 0)
        return result == MBEDTLS_ERR_X509_ALLOC_FAILED ? 10005 : 10001;
    return 1;
}

/* NID 0xD419451B, Sony 0x81018B9F: SSL_CTX_use_certificate: a copy of it, sent with the key
 * SSL_CTX_use_PrivateKey gives to a server that asks; 1, or 0 */
int sceSslInternalCtxUseCertificate(void *handle, void *cert)
{
    VsContext *context = handle;
    const mbedtls_x509_crt *crt = vs_certificate(cert);
    if (!is_context(context) || crt == NULL)
        return 0;
    mbedtls_x509_crt *copy = calloc(1, sizeof(*copy));
    if (copy == NULL) {
        vs_note_out_of_memory();
        return 0;
    }
    mbedtls_x509_crt_init(copy);
    if (mbedtls_x509_crt_parse_der(copy, crt->raw.p, crt->raw.len) != 0) {
        mbedtls_x509_crt_free(copy);
        free(copy);
        return 0;
    }
    if (context->own_certificate != NULL) {
        mbedtls_x509_crt_free(context->own_certificate);
        free(context->own_certificate);
    }
    context->own_certificate = copy;
    return 1;
}

/* NID 0x26CBEEB6, Sony 0x81018BFB: SSL_CTX_use_PrivateKey: a copy of the key; 1, or 0 */
int sceSslInternalCtxUsePrivateKey(void *handle, void *key_handle)
{
    VsContext *context = handle;
    mbedtls_pk_context *key = vs_key(key_handle);
    if (!is_context(context) || key == NULL)
        return 0;
    unsigned char *der = malloc(4096);
    mbedtls_pk_context *copy = calloc(1, sizeof(*copy));
    int ok = der != NULL && copy != NULL;
    if (ok) {
        mbedtls_pk_init(copy);
        /* Written from the end of the buffer */
        int length = mbedtls_pk_write_key_der(key, der, 4096);
        ok = length > 0 && mbedtls_pk_parse_key(copy, der + 4096 - length, (size_t)length, NULL, 0) == 0;
        mbedtls_platform_zeroize(der, 4096);
    }
    free(der);
    if (!ok) {
        if (copy != NULL)
            mbedtls_pk_free(copy);
        free(copy);
        return 0;
    }
    if (context->own_key != NULL) {
        mbedtls_pk_free(context->own_key);
        free(context->own_key);
    }
    context->own_key = copy;
    return 1;
}

/* NID 0x6046C1F3, Sony 0x81019F35: SSL_CTX_set_cipher_list: OpenSSL's rules for Sony's suites; here
 * Mbed TLS's own suites stay, which are what the servers of now take. 1 with a list, 0 without */
int sceSslInternalCtxSetCipherList(void *handle, const char *rules)
{
    return is_context(handle) && rules != NULL;
}
