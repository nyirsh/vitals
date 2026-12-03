#include "vitals/session_cache.h"

#include <string.h>

#include <mbedtls/platform.h>
#include <mbedtls/platform_time.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

/* A kept session: its key, when it was kept, Mbed TLS's session as mbedtls_ssl_session_save writes
 * it, then the chain, each certificate a 4-byte length and its DER, in one allocation */
struct VitalsSession {
	struct VitalsSession *next;
	VitalsSessionKey key;
	mbedtls_ms_time_t kept;
	uint32_t verify;
	int tls13;
	int extended_ms;
	size_t session_size, chain_size, chain_count, bytes;
	unsigned char data[];
};

static VitalsSession *g_first;
static unsigned g_count;
static size_t g_bytes, g_budget;
static int g_fast, g_started;
static void (*g_lock)(void);
static void (*g_unlock)(void);

static void lock(void)
{
	if (g_lock != NULL)
		g_lock();
}

static void unlock(void)
{
	if (g_unlock != NULL)
		g_unlock();
}

void vitals_session_free(VitalsSession *session)
{
	if (session == NULL)
		return;
	mbedtls_platform_zeroize(session->data, session->session_size);
	mbedtls_free(session);
}

/* Under the lock: taken off the list */
static void unlink_session(VitalsSession **link)
{
	VitalsSession *session = *link;
	*link = session->next;
	--g_count;
	g_bytes -= session->bytes;
	session->next = NULL;
}

static void drop_all(void)
{
	lock();
	VitalsSession *first = g_first;
	g_first = NULL;
	g_count = 0;
	g_bytes = 0;
	unlock();
	while (first != NULL) {
		VitalsSession *next = first->next;
		vitals_session_free(first);
		first = next;
	}
}

void vitals_session_cache_start(size_t budget, int mode, void (*lock_function)(void), void (*unlock_function)(void))
{
	g_lock = lock_function;
	g_unlock = unlock_function;
	g_budget = budget;
	g_fast = mode == VITALS_SESSIONS_FAST;
	g_first = NULL;
	g_count = 0;
	g_bytes = 0;
	g_started = mode != VITALS_SESSIONS_OFF;
}

void vitals_session_cache_stop(void)
{
	drop_all();
	g_started = 0;
	g_lock = g_unlock = NULL;
}

void vitals_session_cache_clear(void)
{
	if (g_started)
		drop_all();
}

int vitals_session_cache_fast(void)
{
	return g_fast;
}

void vitals_session_cache_use(unsigned *count, size_t *bytes)
{
	lock();
	if (count != NULL)
		*count = g_count;
	if (bytes != NULL)
		*bytes = g_bytes;
	unlock();
}

static void put_u32(unsigned char *at, size_t value)
{
	at[0] = (unsigned char)(value >> 24);
	at[1] = (unsigned char)(value >> 16);
	at[2] = (unsigned char)(value >> 8);
	at[3] = (unsigned char)value;
}

static size_t get_u32(const unsigned char *at)
{
	return (size_t)at[0] << 24 | (size_t)at[1] << 16 | (size_t)at[2] << 8 | (size_t)at[3];
}

int vitals_session_key(VitalsSessionKey *key, const char *host, const uintptr_t *tags, size_t tag_count,
                       const void *bytes, size_t size)
{
	unsigned char lengths[12];
	size_t host_length = host != NULL ? strlen(host) : 0;
	put_u32(lengths, host_length);
	put_u32(lengths + 4, tag_count);
	put_u32(lengths + 8, size);
	psa_hash_operation_t hash = PSA_HASH_OPERATION_INIT;
	size_t made = 0;
	int ok = psa_hash_setup(&hash, PSA_ALG_SHA_256) == PSA_SUCCESS &&
	         psa_hash_update(&hash, lengths, sizeof(lengths)) == PSA_SUCCESS &&
	         (host_length == 0 || psa_hash_update(&hash, (const unsigned char *)host, host_length) == PSA_SUCCESS);
	for (size_t i = 0; ok && i < tag_count; ++i) {
		unsigned char tag[8];
		uint64_t value = (uint64_t)tags[i];
		for (int b = 0; b < 8; ++b)
			tag[b] = (unsigned char)(value >> (56 - 8 * b));
		ok = psa_hash_update(&hash, tag, sizeof(tag)) == PSA_SUCCESS;
	}
	ok = ok && (size == 0 || psa_hash_update(&hash, bytes, size) == PSA_SUCCESS) &&
	     psa_hash_finish(&hash, key->digest, sizeof(key->digest), &made) == PSA_SUCCESS && made == sizeof(key->digest);
	if (!ok) {
		psa_hash_abort(&hash);
		return -1;
	}
	return 0;
}

void vitals_session_configure(mbedtls_ssl_config *config)
{
#if defined(MBEDTLS_SSL_PROTO_TLS1_3)
	mbedtls_ssl_conf_tls13_key_exchange_modes(config, g_fast ? MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_ALL
	                                                          : MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL_ALL);
#else
	(void)config;
#endif
}

static int expired(const VitalsSession *session, mbedtls_ms_time_t now)
{
	return now < session->kept || now - session->kept > (mbedtls_ms_time_t)VITALS_SESSION_LIFETIME_MS;
}

VitalsSession *vitals_session_offer(const VitalsSessionKey *key, mbedtls_ssl_context *tls)
{
	if (!g_started || key == NULL)
		return NULL;
	mbedtls_ms_time_t now = mbedtls_ms_time();
	VitalsSession *found = NULL, *stale = NULL;
	lock();
	/* The newest first; the stale and, in Safe, TLS 1.2's go on the way */
	for (VitalsSession **link = &g_first; *link != NULL;) {
		VitalsSession *session = *link;
		if (expired(session, now) || (!g_fast && !session->tls13)) {
			unlink_session(link);
			session->next = stale;
			stale = session;
			continue;
		}
		if (found == NULL && memcmp(session->key.digest, key->digest, sizeof(key->digest)) == 0) {
			unlink_session(link);
			found = session;
			continue;
		}
		link = &session->next;
	}
	unlock();
	while (stale != NULL) {
		VitalsSession *next = stale->next;
		vitals_session_free(stale);
		stale = next;
	}
	if (found == NULL)
		return NULL;
	mbedtls_ssl_session session;
	mbedtls_ssl_session_init(&session);
	int result = mbedtls_ssl_session_load(&session, found->data, found->session_size);
	if (result == 0)
		result = mbedtls_ssl_set_session(tls, &session);
	mbedtls_ssl_session_free(&session);
	if (result != 0) {
		vitals_session_free(found);
		return NULL;
	}
	return found;
}

/* The chain's bytes: from a resumed session's, or the certificates' DER */
static size_t chain_bytes(const mbedtls_x509_crt *chain, const VitalsSession *resumed, size_t *count)
{
	if (resumed != NULL) {
		*count = resumed->chain_count;
		return resumed->chain_size;
	}
	size_t bytes = 0;
	*count = 0;
	for (const mbedtls_x509_crt *crt = chain; crt != NULL && crt->raw.p != NULL; crt = crt->next) {
		bytes += 4 + crt->raw.len;
		++*count;
	}
	return bytes;
}

void vitals_session_keep(const VitalsSessionKey *key, const mbedtls_ssl_context *tls, uint32_t verify,
                         const mbedtls_x509_crt *chain, const VitalsSession *resumed, int certificate_sent)
{
	if (!g_started || key == NULL || certificate_sent)
		return;
	int tls13 = mbedtls_ssl_get_version_number(tls) == MBEDTLS_SSL_VERSION_TLS1_3;
	/* TLS 1.2's only in Fast, and only with the extended master secret (RFC 7627): without it a
	 * resumed session's secret isn't tied to the handshake that made it */
	int extended_ms = tls13 ? 0 : resumed != NULL ? resumed->extended_ms : mbedtls_ssl_vitals_extended_ms(tls);
	if (!tls13 && (!g_fast || !extended_ms || !mbedtls_ssl_vitals_extended_ms(tls)))
		return;
	size_t chain_count = 0, chain_size = chain_bytes(chain, resumed, &chain_count);
	if (chain_count == 0)
		return;
	mbedtls_ssl_session session;
	mbedtls_ssl_session_init(&session);
	size_t session_size = 0;
	VitalsSession *kept = NULL;
	if (mbedtls_ssl_get_session(tls, &session) != 0)
		goto done;
#if defined(MBEDTLS_SSL_SESSION_TICKETS)
	/* TLS 1.3's are tickets: none yet, nothing to resume */
	if (tls13 && session.MBEDTLS_PRIVATE(ticket_len) == 0)
		goto done;
#endif
	if (mbedtls_ssl_session_save(&session, NULL, 0, &session_size) != MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL ||
	    session_size == 0)
		goto done;
	size_t bytes = sizeof(VitalsSession) + session_size + chain_size;
	if (bytes > g_budget)
		goto done;
	kept = mbedtls_calloc(1, bytes);
	if (kept == NULL)
		goto done;
	if (mbedtls_ssl_session_save(&session, kept->data, session_size, &session_size) != 0) {
		vitals_session_free(kept);
		kept = NULL;
		goto done;
	}
	kept->key = *key;
	kept->kept = mbedtls_ms_time();
	kept->verify = verify;
	kept->tls13 = tls13;
	kept->extended_ms = extended_ms;
	kept->session_size = session_size;
	kept->chain_size = chain_size;
	kept->chain_count = chain_count;
	kept->bytes = bytes;
	if (resumed != NULL) {
		memcpy(kept->data + session_size, resumed->data + resumed->session_size, chain_size);
	} else {
		unsigned char *at = kept->data + session_size;
		for (const mbedtls_x509_crt *crt = chain; crt != NULL && crt->raw.p != NULL; crt = crt->next) {
			put_u32(at, crt->raw.len);
			memcpy(at + 4, crt->raw.p, crt->raw.len);
			at += 4 + crt->raw.len;
		}
	}
done:
	mbedtls_ssl_session_free(&session);
	if (kept == NULL)
		return;
	/* In: the newest first, then the oldest let go until the server has VITALS_SESSIONS_PER_SERVER
	 * and all of them fit */
	VitalsSession *gone = NULL;
	lock();
	kept->next = g_first;
	g_first = kept;
	++g_count;
	g_bytes += kept->bytes;
	for (;;) {
		VitalsSession **oldest = NULL, **oldest_same = NULL;
		unsigned same = 0;
		for (VitalsSession **link = &g_first; *link != NULL; link = &(*link)->next) {
			oldest = link;
			if (memcmp((*link)->key.digest, key->digest, sizeof(key->digest)) == 0) {
				++same;
				oldest_same = link;
			}
		}
		VitalsSession **out = same > VITALS_SESSIONS_PER_SERVER ? oldest_same
		                      : g_count > VITALS_SESSIONS_MOST || g_bytes > g_budget ? oldest
		                                                                             : NULL;
		if (out == NULL)
			break;
		VitalsSession *dropped = *out;
		unlink_session(out);
		dropped->next = gone;
		gone = dropped;
	}
	unlock();
	while (gone != NULL) {
		VitalsSession *next = gone->next;
		vitals_session_free(gone);
		gone = next;
	}
}

uint32_t vitals_session_verify(const VitalsSession *session)
{
	return session != NULL ? session->verify : 0;
}

int vitals_session_chain_length(const VitalsSession *session)
{
	return session != NULL ? (int)session->chain_count : 0;
}

int vitals_session_chain(const VitalsSession *session, int index, const unsigned char **der, size_t *size)
{
	if (session == NULL || index < 0 || (size_t)index >= session->chain_count)
		return -1;
	const unsigned char *at = session->data + session->session_size;
	for (;;) {
		size_t length = get_u32(at);
		if (index-- == 0) {
			*der = at + 4;
			*size = length;
			return 0;
		}
		at += 4 + length;
	}
}
