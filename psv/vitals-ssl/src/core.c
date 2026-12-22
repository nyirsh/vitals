#include "vs.h"

#include "ca_index.h"
#include "crypto_platform.h"
#include "vitals/log.h"
#include "vitals/session_cache.h"
#include "vitals/signature_memo.h"
#include "vitals/switches.h"

#include <mbedtls/platform_util.h>
#include <psa/crypto.h>

#include <string.h>

/* sceSslInit and sceSslTerm, the memory pool, the library object and the error translator. As
 * Sony's: everything comes from the pool the app gives sceSslInit, and an app's connections share
 * TF-PSA-Crypto's random generator and the CA bundle's index */

static int g_initialized;
/* What 2185BB05 hands out and SSL_CTX_new takes; nothing reads it */
static struct { uint32_t magic; } g_library = {0x4C425356u};
/* Built on the first connection that verifies, from the pool too */
static VitalsCaIndex g_ca_index;
static int g_ca_index_state;
/* Set when an allocation failed, until the error translator reads it (Sony's error queue) */
static int g_out_of_memory;

int vs_initialized(void)
{
    vs_lock();
    int initialized = g_initialized;
    vs_unlock();
    return initialized;
}

void vs_note_out_of_memory(void)
{
    vs_lock();
    g_out_of_memory = 1;
    vs_unlock();
    /* The kept sessions give their memory back to the connections */
    vitals_session_cache_clear();
}

int vs_take_out_of_memory(void)
{
    vs_lock();
    int out_of_memory = g_out_of_memory;
    g_out_of_memory = 0;
    vs_unlock();
    return out_of_memory;
}

/* The CA bundle's index, once, read through the platform (the kernel plugin, on the Vita, in every
 * process alike); a missing bundle leaves nothing trusted */
static int ca_index_ready(void)
{
    vs_lock();
    if (g_ca_index_state == 0) {
        /* In large reads when the pool can spare them (ca_index.h); with no pool of its own
         * (vitalsSslInitShared) the stats are 0, and the reads small */
        unsigned int capacity = 0, peak = 0, used = 0;
        vs_platform_heap_stats(&capacity, &peak, &used);
        g_ca_index_state = vitals_ca_index_build_saved(&g_ca_index, vs_platform_ca_read, NULL,
                                                       vitals_ca_index_read_size(capacity, used),
                                                       vs_platform_ca_saved_read, NULL) == 0 ? 1 : -1;
        VITALS_LOG("roots=%u", g_ca_index_state > 0 ? (unsigned int)g_ca_index.count : 0u);
    }
    int ready = g_ca_index_state > 0;
    vs_unlock();
    return ready;
}

const VitalsCaIndex *vs_ca_index(void)
{
    return ca_index_ready() ? &g_ca_index : NULL;
}

int vs_find_trusted_issuers(void *context, const mbedtls_x509_crt *child, mbedtls_x509_crt **candidates)
{
    (void)context;
    *candidates = NULL;
    return ca_index_ready() ? vitals_ca_index_find(&g_ca_index, child, candidates) : 0;
}

/* As vitals-http: a self-signed server certificate that is itself in the bundle counts as trusted;
 * its other checks (host name, dates) still apply */
int vs_trust_exact_self_signed(void *context, mbedtls_x509_crt *certificate, int depth, uint32_t *flags)
{
    if (depth == 0 && (*flags & MBEDTLS_X509_BADCERT_NOT_TRUSTED) != 0 &&
        vitals_ca_trusts_exact(vs_find_trusted_issuers, context, certificate))
        *flags &= ~(uint32_t)MBEDTLS_X509_BADCERT_NOT_TRUSTED;
    return 0;
}

/* Sets up the library: a pool of pool_size bytes as Sony's (sceSslInit), or none (0), where the
 * caller's allocator serves (vitalsSslInitShared) */
int vs_library_init(unsigned int pool_size)
{
    vs_lock();
    int result = 0;
    if (g_initialized)
        result = VS_ERROR_ALREADY_INITED;
    else if (pool_size > 0)
        result = vs_platform_heap_create(pool_size);
    if (result != 0) {
        vs_unlock();
        VITALS_LOG("init pool=%u rc=%08X", pool_size, (unsigned int)result);
        return result;
    }
    /* PSA's init also seeds its random generator from the kernel's */
    psa_status_t status = vitals_crypto_platform_init() != 0 ? PSA_ERROR_BAD_STATE : psa_crypto_init();
    if (status != PSA_SUCCESS)
        result = status == PSA_ERROR_INSUFFICIENT_MEMORY ? VS_ERROR_OUT_OF_MEMORY : VS_ERROR_INTERNAL;
    if (result != 0) {
        mbedtls_psa_crypto_free();
        vitals_crypto_platform_free();
        if (pool_size > 0)
            vs_platform_heap_destroy();
    } else {
        g_initialized = 1;
        g_out_of_memory = 0;
        g_ca_index_state = 0;
        vitals_signature_memo_start(vs_lock, vs_unlock);
        /* A sixteenth of the pool for kept sessions (a few KB each), the Options' Fast from the
         * kernel plugin */
        int options = vs_platform_tls_options();
        vitals_session_cache_start(pool_size > 0 ? pool_size / 16 : VS_SESSION_BUDGET,
                                   options & VITALS_TLS_OPTION_NO_RESUMPTION     ? VITALS_SESSIONS_OFF
                                   : options & VITALS_TLS_OPTION_FAST_RESUMPTION ? VITALS_SESSIONS_FAST
                                                                                 : VITALS_SESSIONS_SAFE,
                                   vs_lock, vs_unlock);
    }
    vs_unlock();
    VITALS_LOG("init pool=%u rc=%08X", pool_size, (unsigned int)result);
    return result;
}

/* NID 0x3C733316, Sony 0x81047F09: as Sony's, a second init is refused before the size is looked at */
int sceSslInit(unsigned poolSize)
{
    if (vs_initialized())
        return VS_ERROR_ALREADY_INITED;
    return poolSize == 0 ? VS_ERROR_INVALID_VALUE : vs_library_init(poolSize);
}

/* NID 0x03CE6E3A, Sony 0x810480AD */
int sceSslTerm(void)
{
    vs_lock();
    if (!g_initialized) {
        vs_unlock();
        return VS_ERROR_BEFORE_INIT;
    }
    if (g_ca_index_state > 0)
        vitals_ca_index_free(&g_ca_index);
    g_ca_index_state = 0;
    vitals_session_cache_stop();
    vitals_signature_memo_stop();
    mbedtls_psa_crypto_free();
    vitals_crypto_platform_free();
    /* The most of the pool in use since sceSslInit, as libhttp logs its own at sceHttpEnd */
    unsigned int capacity = 0, peak = 0, used = 0;
    vs_platform_heap_stats(&capacity, &peak, &used);
    vs_platform_heap_destroy();
    g_initialized = 0;
    vs_unlock();
    VITALS_LOG("term: the heap's most in use %u of %u (%u still in use)", peak, capacity, used);
    (void)capacity;
    (void)peak;
    (void)used;
    return 0;
}

/* NID 0xBD203262, Sony 0x81048169: reserved is left as the caller had it, as Sony's */
int sceSslGetMemoryPoolStats(SceSslMemoryPoolStats *currentStat)
{
    vs_lock();
    int result = 0;
    if (!g_initialized)
        result = VS_ERROR_BEFORE_INIT;
    else if (currentStat == NULL)
        result = VS_ERROR_INVALID_VALUE;
    else {
        vs_platform_heap_stats(&currentStat->poolSize, &currentStat->maxInuseSize,
                               &currentStat->currentInuseSize);
#if VITALS_DEBUG >= 2
        /* Apps poll this: only changes are logged */
        static unsigned int reported_used = UINT32_MAX;
        if (currentStat->currentInuseSize != reported_used)
            VITALS_VERBOSE("pool stats size=%u used=%u peak=%u", currentStat->poolSize,
                           currentStat->currentInuseSize, currentStat->maxInuseSize);
        reported_used = currentStat->currentInuseSize;
#endif
    }
    vs_unlock();
    return result;
}

/* NID 0x4B4A2307, Sony 0x8104808D */
int sceSslInternalIsInitalized(void)
{
    return vs_initialized() ? 0 : VS_ERROR_BEFORE_INIT;
}

/* NID 0x2185BB05, Sony 0x81048141: the library object SSL_CTX_new takes */
int sceSslInternalGetLibrary(void **library)
{
    if (!vs_initialized())
        return VS_ERROR_BEFORE_INIT;
    if (library == NULL)
        return VS_ERROR_INVALID_VALUE;
    *library = &g_library;
    return 0;
}

int vs_is_library(const void *library)
{
    return library == &g_library;
}

/* NID 0x461C5990, Sony 0x81048205: an internal failure as an SCE error code.
 * kind 0: a reason from the certificate functions (0 is success); 10001 to 10026 but 10005 and
 *         10024, and 10028 to 10037, become 0x80432AF0 + reason, 10005 is out of memory, anything
 *         else unknown
 * kind 1: the code the caller gives, or out of memory when an allocation failed
 * any other kind: invalid */
int sceSslInternalErrorCode(int kind, int reason)
{
    if (kind == 0) {
        if (reason == 0)
            return 0;
        if (reason == 10005)
            return VS_ERROR_OUT_OF_MEMORY;
        if ((reason >= 10001 && reason <= 10023) || reason == 10025 || reason == 10026 ||
            (reason >= 10028 && reason <= 10037))
            return (int)(0x80432AF0u + (unsigned int)reason);
        return VS_ERROR_UNKNOWN_REASON;
    }
    if (kind == 1)
        return vs_take_out_of_memory() ? VS_ERROR_OUT_OF_MEMORY : reason;
    return VS_ERROR_INVALID_VALUE;
}

/* ---- the rest of the library's own calls, which nothing seen calls ---- */

/* NID 0xDEC6DD27, Sony 0x8100AD4D: SSL_library_init, which Sony's runs through its parts' set-ups;
 * sceSslInit does it here. 1 */
int sceSslInternalLibraryInit(void)
{
    return 1;
}

/* NID 0x422DFE70, Sony 0x810481FD: ERR_remove_state: a thread's error queue gone; this library
 * keeps no queue per thread */
void sceSslInternalErrRemoveState(unsigned long thread)
{
    (void)thread;
}

/* NID 0xC1299FB6, Sony 0x8102A13B: the allocator Sony's uses, its three functions given at once
 * (none changes it without all three); here everything comes from sceSslInit's pool, so they are
 * kept unused */
void sceSslInternalSetMemoryFunctions(void *allocate, void *reallocate, void *release)
{
    (void)allocate, (void)reallocate, (void)release;
}
