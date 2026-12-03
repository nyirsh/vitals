#ifndef VITALS_SESSION_CACHE_H
#define VITALS_SESSION_CACHE_H

#include <stddef.h>
#include <stdint.h>

/* The TLS sessions both consoles' libssl keep, so that the next connection to the same server
 * resumes one and skips checking the server's certificates and its signature:
 * - Safe (the default): only TLS 1.3's, which still make a fresh key exchange (psk_dhe_ke), as
 *   browsers resume.
 * - Fast (the Options' Resumption: Fast): TLS 1.3's may also resume without a key exchange
 *   (psk_ke, if the server allows it), and TLS 1.2's are kept too, those with the extended master
 *   secret only. A connection resumed that way has no key exchange of its own: whoever later gets
 *   the session's secret (or the server's ticket key) can read it.
 * - Off: nothing kept, every handshake a full one.
 * A session is kept under a key (vitals_session_key) the console makes of the server's name and of
 * everything its trust in the server depended on (the checks asked for, the CAs, the game's
 * callback), so that one made under looser checks is never resumed by a connection asking for
 * stricter ones; a session where the server asked for a client certificate is not kept. With it go
 * the server's chain as sent and what its check found, which the console gives a resumed connection
 * in their place (its callback replays its check on them: vitals/signature_memo.h makes that cheap).
 * Memory only, in the console's TLS memory (mbedtls_calloc), within a budget the console gives;
 * VITALS_SESSION_LIFETIME_MS at most, and each taken out when offered (a TLS 1.3 ticket is meant
 * to be used once; the server sends new ones). Everything here locks with the console's lock */

#define VITALS_SESSION_KEY_SIZE 32
#define VITALS_SESSION_LIFETIME_MS (10u * 60u * 1000u)
#define VITALS_SESSIONS_PER_SERVER 2
#define VITALS_SESSIONS_MOST 8

typedef struct VitalsSessionKey {
	unsigned char digest[VITALS_SESSION_KEY_SIZE];
} VitalsSessionKey;

typedef struct VitalsSession VitalsSession;

struct mbedtls_ssl_context;
struct mbedtls_x509_crt;

/* The Options' Resumption */
#define VITALS_SESSIONS_SAFE 0
#define VITALS_SESSIONS_FAST 1
#define VITALS_SESSIONS_OFF 2

/* From init to end; budget: the bytes all kept sessions may take; mode: VITALS_SESSIONS_*, Off
 * keeping and offering nothing */
void vitals_session_cache_start(size_t budget, int mode, void (*lock)(void), void (*unlock)(void));
void vitals_session_cache_stop(void);
/* Everything kept let go: when the console's TLS memory ran out */
void vitals_session_cache_clear(void);
int vitals_session_cache_fast(void);

/* The key of host (NULL: none) and of tags, values compared as they are, then bytes (may be NULL);
 * 0, or -1 when it can't be made (then nothing is kept or offered) */
int vitals_session_key(VitalsSessionKey *key, const char *host, const uintptr_t *tags, size_t tag_count,
                       const void *bytes, size_t size);

/* Before mbedtls_ssl_setup: the key exchanges the configuration allows a resumed session
 * (psk_dhe_ke, and psk_ke in Fast) */
struct mbedtls_ssl_config;
void vitals_session_configure(struct mbedtls_ssl_config *config);

/* Before a handshake (after mbedtls_ssl_setup): the newest kept session for key, taken out and
 * offered to the server; NULL with none. The console keeps it until the handshake is done */
VitalsSession *vitals_session_offer(const VitalsSessionKey *key, struct mbedtls_ssl_context *tls);

/* After a full handshake (chain: the server's, as mbedtls_ssl_get_peer_cert gives it), after a
 * resumed one (resumed: the session it resumed, whose chain and check carry on), and after each
 * TLS 1.3 ticket: kept when it may be resumed. verify: what the console's check found, which a
 * resumed connection gets back; certificate_sent: the server asked for a client certificate */
void vitals_session_keep(const VitalsSessionKey *key, const struct mbedtls_ssl_context *tls, uint32_t verify,
                         const struct mbedtls_x509_crt *chain, const VitalsSession *resumed, int certificate_sent);

/* A kept session's check and its chain, the server's own certificate first: 0 with *der and *size
 * set (the session's, until it's freed), -1 past the last */
uint32_t vitals_session_verify(const VitalsSession *session);
int vitals_session_chain(const VitalsSession *session, int index, const unsigned char **der, size_t *size);
int vitals_session_chain_length(const VitalsSession *session);
void vitals_session_free(VitalsSession *session);

/* For the tests and the debug log: how many are kept, and their bytes */
void vitals_session_cache_use(unsigned *count, size_t *bytes);

#endif
