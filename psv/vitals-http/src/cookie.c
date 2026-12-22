#include "vh.h"

#include "vitals/cookie_jar.h"
#include "vitals/log.h"

#include <string.h>

/* The cookie jar (shared with the PSP's: shared/src/cookie_jar.c), in the pool. Every use of it is with
 * the lock held */
static VitalsCookieJar g_jar = {
    .alloc = vh_alloc,
    .release = vh_free,
    .now = vh_platform_time,
    .max_num = 300,
    .max_per_domain = 50,
    .max_size = 4096,
    .total_max_size = 0x100000,
};

void vh_cookie_clear(void)
{
    vitals_cookie_jar_clear(&g_jar);
}

char *vh_cookie_header(const char *host, const char *path, int https)
{
    return vitals_cookie_jar_header(&g_jar, host, path, https);
}

void vh_cookie_store(const char *host, const char *path, const char *text, size_t length)
{
    vitals_cookie_jar_store(&g_jar, host, path, text, length);
}

/* ---- the API ---- */

/* The host and path of a URL, NUL-terminated, into host and path */
static int split_url(const char *url, char *host, char **path)
{
    VhUrl parts;
    int result = vh_parse_url(url, &parts);
    if (result < 0)
        return result;
    memcpy(host, parts.host, parts.host_length);
    host[parts.host_length] = '\0';
    *path = vh_strdup(parts.path_length != 0 ? parts.path : "/", parts.path_length != 0 ? parts.path_length : 1);
    return *path == NULL ? (int)SCE_HTTP_ERROR_OUT_OF_MEMORY : parts.https;
}

int sceHttpGetCookie(const char *url, char *cookie, unsigned int *cookieLength, unsigned int prepare, int secure)
{
    VH_TRACE();
    VH_REQUIRE_INIT();
    char host[VH_HOST_MAX];
    char *path;
    if (url == NULL || cookieLength == NULL)
        return (int)SCE_HTTP_ERROR_INVALID_VALUE;
    vh_lock();
    int result = vh_initialized();
    if (result == 0 && (result = split_url(url, host, &path)) >= 0) {
        char *header = vh_cookie_header(host, path, secure != 0);
        size_t length = header != NULL ? strlen(header) : 0;
        *cookieLength = (unsigned int)length;
        result = 0;
        if (cookie != NULL) {
            if (prepare < length + 1)
                result = (int)SCE_HTTP_ERROR_OUT_OF_SIZE;
            else {
                if (length != 0)
                    memcpy(cookie, header, length);
                cookie[length] = '\0';
            }
        }
        vh_free(header);
        vh_free(path);
    }
    vh_unlock();
    return result;
}

int sceHttpAddCookie(const char *url, const char *cookie, unsigned int cookieLength)
{
    VH_TRACE();
    VH_REQUIRE_INIT();
    char host[VH_HOST_MAX];
    char *path;
    if (url == NULL || cookie == NULL)
        return (int)SCE_HTTP_ERROR_INVALID_VALUE;
    vh_lock();
    int result = vh_initialized();
    if (result == 0 && (result = split_url(url, host, &path)) >= 0) {
        vh_cookie_store(host, path, cookie, cookieLength != 0 ? cookieLength : strlen(cookie));
        vh_free(path);
        result = 0;
    }
    vh_unlock();
    return result;
}

int sceHttpCookieFlush(void)
{
    VH_TRACE();
    vh_lock();
    int result = vh_initialized();
    if (result == 0)
        vh_cookie_clear();
    vh_unlock();
    return result;
}

/* One line per cookie: domain, host-only, path, secure, expiry, name and value, between tabs */
static size_t export_cookie(const VitalsCookie *cookie, char *out)
{
    char number[24];
    size_t length = 0, at = 0;
    unsigned long long expires = (unsigned long long)cookie->expires;
    do
        number[length++] = (char)('0' + expires % 10u);
    while ((expires /= 10u) != 0);
    const char *fields[] = {cookie->domain, cookie->host_only ? "1" : "0", cookie->path,
                            cookie->secure ? "1" : "0", NULL, cookie->name, cookie->value};
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
        if (fields[i] == NULL) {
            for (size_t j = 0; j < length; ++j)
                if (out != NULL)
                    out[at + j] = number[length - 1 - j];
            at += length;
        } else {
            size_t field_length = strlen(fields[i]);
            if (out != NULL)
                memcpy(out + at, fields[i], field_length);
            at += field_length;
        }
        if (out != NULL)
            out[at] = i + 1 < sizeof(fields) / sizeof(fields[0]) ? '\t' : '\n';
        ++at;
    }
    return at;
}

int sceHttpCookieExport(void *buffer, unsigned int bufferSize, unsigned int *exportSize)
{
    VH_TRACE();
    VH_REQUIRE_INIT();
    if (exportSize == NULL)
        return (int)SCE_HTTP_ERROR_INVALID_VALUE;
    vh_lock();
    int result = vh_initialized();
    if (result == 0) {
        size_t size = 0;
        for (const VitalsCookie *cookie = g_jar.first; cookie != NULL; cookie = cookie->next)
            size += export_cookie(cookie, NULL);
        *exportSize = (unsigned int)size;
        if (buffer != NULL && bufferSize < size)
            result = (int)SCE_HTTP_ERROR_OUT_OF_SIZE;
        else if (buffer != NULL) {
            size_t at = 0;
            for (const VitalsCookie *cookie = g_jar.first; cookie != NULL; cookie = cookie->next)
                at += export_cookie(cookie, (char *)buffer + at);
        }
    }
    vh_unlock();
    return result;
}

int sceHttpCookieImport(const void *buffer, unsigned int bufferSize)
{
    VH_TRACE();
    VH_REQUIRE_INIT();
    if (buffer == NULL)
        return (int)SCE_HTTP_ERROR_INVALID_VALUE;
    vh_lock();
    int result = vh_initialized();
    const char *text = buffer, *end = text + bufferSize;
    while (result == 0 && text < end) {
        const char *line_end = memchr(text, '\n', (size_t)(end - text));
        if (line_end == NULL)
            line_end = end;
        const char *fields[7];
        size_t lengths[7], count = 0;
        for (const char *at = text; count < 7 && at <= line_end;) {
            const char *stop = at;
            while (stop < line_end && *stop != '\t')
                ++stop;
            fields[count] = at;
            lengths[count++] = (size_t)(stop - at);
            at = stop + 1;
        }
        if (count == 7 && lengths[0] != 0 && lengths[2] != 0 && lengths[5] != 0) {
            VitalsCookie *cookie = vitals_cookie_new(&g_jar, fields[5], lengths[5], fields[6], lengths[6]);
            if (cookie == NULL)
                result = (int)SCE_HTTP_ERROR_OUT_OF_MEMORY;
            else {
                cookie->domain = vh_strdup(fields[0], lengths[0]);
                cookie->path = vh_strdup(fields[2], lengths[2]);
                cookie->host_only = lengths[1] == 1 && fields[1][0] == '1';
                cookie->secure = lengths[3] == 1 && fields[3][0] == '1';
                for (size_t i = 0; i < lengths[4] && fields[4][i] >= '0' && fields[4][i] <= '9'; ++i)
                    cookie->expires = cookie->expires * 10 + (fields[4][i] - '0');
                if (cookie->domain == NULL || cookie->path == NULL) {
                    vitals_cookie_free(&g_jar, cookie);
                    result = (int)SCE_HTTP_ERROR_OUT_OF_MEMORY;
                } else
                    vitals_cookie_jar_insert(&g_jar, cookie);
            }
        }
        text = line_end + 1;
    }
    vh_unlock();
    return result;
}

int sceHttpGetCookieStats(void *stats)
{
    VH_TRACE();
    VH_REQUIRE_INIT();
    (void)stats;
    return VH_ERROR_UNSUPPORTED;
}

static int set_limit(unsigned int *limit, unsigned int value)
{
    if (value == 0)
        return (int)SCE_HTTP_ERROR_INVALID_VALUE;
    vh_lock();
    *limit = value;
    vh_unlock();
    return 0;
}

int sceHttpSetCookieMaxNum(unsigned int num)
{
    VH_TRACE();
    VH_REQUIRE_INIT();
    return set_limit(&g_jar.max_num, num);
}

int sceHttpSetCookieMaxNumPerDomain(unsigned int num)
{
    VH_TRACE();
    VH_REQUIRE_INIT();
    return set_limit(&g_jar.max_per_domain, num);
}

int sceHttpSetCookieMaxSize(unsigned int size)
{
    VH_TRACE();
    VH_REQUIRE_INIT();
    return set_limit(&g_jar.max_size, size);
}

int sceHttpSetCookieTotalMaxSize(unsigned int size)
{
    VH_TRACE();
    VH_REQUIRE_INIT();
    return set_limit(&g_jar.total_max_size, size);
}
