/* What Mbed TLS 4.2's crypto (TF-PSA-Crypto) needs from the PSP, for vitals-ssl
 * (psv/vitals-ssl/src/crypto_platform.h): entropy, from the PSP's KIRK random numbers through
 * ARK's sctrlKernelRand (a user-callable export of its SystemControl, imports.S); the time, from
 * the RTC; mutexes and condition variables, from semaphores */

#include "crypto_platform.h"

#include <pspkernel.h>
#include <psprtc.h>

#include <mbedtls/platform.h>
#include <mbedtls/platform_time.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/threading.h>
#include <psa/crypto.h>

#include <string.h>
#include <time.h>

/* ARK-5's SystemCtrlForUser, NID 0xB364FBB4: 4 random bytes of KIRK's PRNG a call */
unsigned int sctrlKernelRand(void);

#define UNIX_EPOCH_TICKS UINT64_C(62135596800000000)

static int g_threading_ready;

/* ---- mutexes and conditions ---- */

static int mutex_init(mbedtls_platform_mutex_t *mutex)
{
    mutex->uid = sceKernelCreateSema("vitals crypto", 0, 1, 1, NULL);
    return mutex->uid < 0 ? PSA_ERROR_INSUFFICIENT_MEMORY : 0;
}

static void mutex_free(mbedtls_platform_mutex_t *mutex)
{
    if (mutex->uid >= 0)
        sceKernelDeleteSema(mutex->uid);
    mutex->uid = -1;
}

static int mutex_lock(mbedtls_platform_mutex_t *mutex)
{
    return mutex->uid < 0 || sceKernelWaitSema(mutex->uid, 1, NULL) < 0 ? MBEDTLS_ERR_THREADING_USAGE_ERROR : 0;
}

static int mutex_unlock(mbedtls_platform_mutex_t *mutex)
{
    return mutex->uid < 0 || sceKernelSignalSema(mutex->uid, 1) < 0 ? MBEDTLS_ERR_THREADING_USAGE_ERROR : 0;
}

/* A condition: waiters counted under the mutex, each sleeping on the condition's semaphore */
static int condition_init(mbedtls_platform_condition_variable_t *condition)
{
    condition->waiters = 0;
    condition->uid = sceKernelCreateSema("vitals crypto cond", 0, 0, 0x7fffffff, NULL);
    return condition->uid < 0 ? PSA_ERROR_INSUFFICIENT_MEMORY : 0;
}

static void condition_free(mbedtls_platform_condition_variable_t *condition)
{
    if (condition->uid >= 0)
        sceKernelDeleteSema(condition->uid);
    condition->uid = -1;
}

static int condition_signal(mbedtls_platform_condition_variable_t *condition)
{
    if (condition->waiters > 0) {
        --condition->waiters;
        sceKernelSignalSema(condition->uid, 1);
    }
    return 0;
}

static int condition_broadcast(mbedtls_platform_condition_variable_t *condition)
{
    if (condition->waiters > 0) {
        sceKernelSignalSema(condition->uid, condition->waiters);
        condition->waiters = 0;
    }
    return 0;
}

static int condition_wait(mbedtls_platform_condition_variable_t *condition, mbedtls_platform_mutex_t *mutex)
{
    ++condition->waiters;
    if (mutex_unlock(mutex) != 0)
        return MBEDTLS_ERR_THREADING_USAGE_ERROR;
    int rc = sceKernelWaitSema(condition->uid, 1, NULL);
    if (mutex_lock(mutex) != 0 || rc < 0)
        return MBEDTLS_ERR_THREADING_USAGE_ERROR;
    return 0;
}

/* ---- entropy ---- */

int mbedtls_platform_get_entropy(psa_driver_get_entropy_flags_t flags, size_t *estimate_bits,
                                 unsigned char *output, size_t output_size)
{
    if (estimate_bits == NULL)
        return PSA_ERROR_INVALID_ARGUMENT;
    *estimate_bits = 0;
    if (flags != PSA_DRIVER_GET_ENTROPY_FLAGS_NONE)
        return PSA_ERROR_NOT_SUPPORTED;
    if (output == NULL && output_size != 0)
        return PSA_ERROR_INVALID_ARGUMENT;
    for (size_t at = 0; at < output_size; at += 4) {
        unsigned int random = sctrlKernelRand();
        size_t count = output_size - at < 4 ? output_size - at : 4;
        memcpy(output + at, &random, count);
    }
    *estimate_bits = output_size * 8;
    return 0;
}

/* ---- the time ---- */

int64_t vitals_crypto_time(int64_t *output)
{
    u64 tick = 0;
    int64_t seconds = -1;
    if (sceRtcGetCurrentTick(&tick) >= 0 && tick >= UNIX_EPOCH_TICKS)
        seconds = (int64_t)((tick - UNIX_EPOCH_TICKS) / UINT64_C(1000000));
    if (output != NULL)
        *output = seconds;
    return seconds;
}

mbedtls_ms_time_t mbedtls_ms_time(void)
{
    return (mbedtls_ms_time_t)(sceKernelGetSystemTimeWide() / UINT64_C(1000));
}

/* Days since 1970-01-01 into a civil date (Howard Hinnant's algorithm). In 32 bits, so until 2106,
 * past what the PSP's clock can be set to: Mbed TLS only asks for the current date, and libgcc's
 * 64-bit division would be linked for this alone */
struct tm *mbedtls_platform_gmtime_r(const mbedtls_time_t *seconds, struct tm *result)
{
    if (seconds == NULL || result == NULL || *seconds < 0 || *seconds > UINT32_MAX)
        return NULL;
    uint32_t days = (uint32_t)*seconds / 86400, rest = (uint32_t)*seconds % 86400;
    unsigned z = days + 719468, era = z / 146097;
    unsigned doe = z - era * 146097;
    unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    unsigned year = yoe + era * 400;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    unsigned mp = (5 * doy + 2) / 153;
    unsigned day = doy - (153 * mp + 2) / 5 + 1;
    unsigned month = mp < 10 ? mp + 3 : mp - 9;
    if (month <= 2)
        ++year;
    memset(result, 0, sizeof(*result));
    result->tm_year = (int)year - 1900;
    result->tm_mon = (int)month - 1;
    result->tm_mday = (int)day;
    result->tm_hour = (int)(rest / 3600);
    result->tm_min = (int)(rest / 60 % 60);
    result->tm_sec = (int)(rest % 60);
    result->tm_wday = (int)((days + 4) % 7);
    return result;
}

/* Mbed TLS's mutexes, before its first use; negative without the date, as no certificate could be
 * checked */
int vitals_crypto_platform_init(void)
{
    if (vitals_crypto_time(NULL) < 0)
        return -1;
    if (!g_threading_ready) {
        mbedtls_threading_set_alt(mutex_init, mutex_free, mutex_lock, mutex_unlock, condition_init,
                                  condition_free, condition_signal, condition_broadcast, condition_wait);
        g_threading_ready = 1;
    }
    return 0;
}

/* The mutexes stay set: another thread may still be on its way out of a call */
void vitals_crypto_platform_free(void)
{
}
