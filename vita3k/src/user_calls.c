/* The kernel plugin's five system calls (psv/vitals-boot/redirects.c and log_file.c), made in the
 * module itself for Vita3K, which runs no kernel plugin: there a game's process can open
 * ux0:data/vitals, so libssl and libhttp read vitals' files as the plugin would for them. Built into
 * both modules in place of the plugin's stub (VITALS_USER_CALLS in their CMakeLists.txt). Each call
 * opens the files again, so an edit or a certificate update applies to the next request */

#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>

#include <stddef.h>
#include <string.h>

#include "vitals/ca_store.h"
#include "vitals/log_write.h"
#include "vitals/redirects.h"
#include "vitals/switches.h"
#include "vitals/useragent.h"

/* SCE_ERROR_ERRNO_EINVAL, and ENOENT, as the plugin answers */
#define USER_CALLS_INVALID ((int)0x80010016)
#define USER_CALLS_NOT_FOUND ((int)0x80010002)
#define LOGS_DIRECTORY "ux0:data/vitals/logs"
#define LOG_PATH LOGS_DIRECTORY "/vitals.log"

static int read_file(const char *path, unsigned int offset, void *buffer, unsigned int size)
{
    if (buffer == NULL || size == 0)
        return USER_CALLS_INVALID;
    if (size > VITALS_REDIRECTS_CHUNK)
        size = VITALS_REDIRECTS_CHUNK;
    SceUID fd = sceIoOpen(path, SCE_O_RDONLY, 0);
    if (fd < 0)
        return fd;
    int result = sceIoPread(fd, buffer, size, (SceOff)offset);
    sceIoClose(fd);
    return result;
}

/* The redirect list, as missing while the Options' redirects.off is there */
int vitals_redirects_read(unsigned int offset, void *buffer, unsigned int size)
{
    SceIoStat status;
    if (sceIoGetstat(VITALS_REDIRECTS_OFF, &status) >= 0)
        return USER_CALLS_NOT_FOUND;
    return read_file(VITALS_REDIRECTS_PATH, offset, buffer, size);
}

/* The TLS switches for libssl (vitals/switches.h) */
int vitals_tls_options(void)
{
    SceIoStat status;
    int options = sceIoGetstat(VITALS_RESUMPTION_FAST, &status) >= 0 ? VITALS_TLS_OPTION_FAST_RESUMPTION : 0;
    if (sceIoGetstat(VITALS_RESUMPTION_OFF, &status) >= 0)
        options |= VITALS_TLS_OPTION_NO_RESUMPTION;
    return options;
}

int vitals_useragent_read(void *buffer, unsigned int size)
{
    return read_file(VITALS_USERAGENT_PATH, 0, buffer, size);
}

/* The certificate store's three files as one, each followed by a line break (vitals/ca_store.h):
 * Sony's must be there, the others add nothing when missing or empty */
static const char *const ca_parts[] = {VITALS_CA_SONY_PATH, VITALS_CA_MOZILLA_PATH, VITALS_CUSTOM_CERTIFICATES_PATH};
#define CA_PARTS (sizeof(ca_parts) / sizeof(ca_parts[0]))

int vitals_ca_read(unsigned int offset, void *buffer, unsigned int size)
{
    unsigned int lengths[CA_PARTS];
    if (buffer == NULL || size == 0)
        return USER_CALLS_INVALID;
    if (size > VITALS_CA_READ_MAX)
        size = VITALS_CA_READ_MAX;
    for (size_t i = 0; i < CA_PARTS; ++i)
    {
        SceIoStat status;
        lengths[i] = 0;
        int result = sceIoGetstat(ca_parts[i], &status);
        if (result < 0)
        {
            if (i == 0)
                return result;
        }
        else if (status.st_size < 0 || status.st_size >= 0x40000000)
        {
            return USER_CALLS_INVALID;
        }
        else
        {
            lengths[i] = (unsigned int)status.st_size;
        }
    }
    char *out = buffer;
    unsigned int copied = 0, start = 0;
    for (size_t i = 0; i < CA_PARTS && copied < size; ++i)
    {
        /* The part, then its line break */
        unsigned int length = lengths[i];
        unsigned int end = length == 0 ? start : start + length + 1u;
        if (offset + copied < end && offset + copied - start < length)
        {
            unsigned int position = offset + copied - start;
            unsigned int want = length - position;
            if (want > size - copied)
                want = size - copied;
            SceUID fd = sceIoOpen(ca_parts[i], SCE_O_RDONLY, 0);
            if (fd < 0)
                return fd;
            int count = sceIoPread(fd, out + copied, want, (SceOff)position);
            sceIoClose(fd);
            if (count < 0)
                return count;
            copied += (unsigned int)count;
            /* Shorter than its size said (rewritten meanwhile): the store ends here */
            if ((unsigned int)count < want)
                return (int)copied;
        }
        if (copied < size && offset + copied < end && offset + copied - start == length && length != 0)
            out[copied++] = '\n';
        start = end;
    }
    return (int)copied;
}

/* 1 when the store's parts are still as the saved index's header saw them, as the plugin checks
 * (psv/vitals-boot/ca_saved.c): a missing user file was saved as size 0 and an all-zero time */
static int saved_parts_match(const VitalsCaSavedHeader *header)
{
    for (size_t i = 0; i < CA_PARTS; ++i)
    {
        SceIoStat status;
        memset(&status, 0, sizeof(status));
        if (sceIoGetstat(ca_parts[i], &status) < 0)
        {
            if (i < 2)
                return 0;
            memset(&status, 0, sizeof(status));
        }
        if (status.st_size != (SceOff)header->sizes[i] ||
            memcmp(&status.st_mtime, header->mtimes[i], sizeof(header->mtimes[i])) != 0)
            return 0;
    }
    return 1;
}

/* The saved index, only while it matches the store (vitals/ca_store.h) */
int vitals_ca_saved_read(unsigned int offset, void *buffer, unsigned int size)
{
    VitalsCaSavedHeader header;
    if (buffer == NULL || size == 0)
        return USER_CALLS_INVALID;
    if (size > VITALS_CA_READ_MAX)
        size = VITALS_CA_READ_MAX;
    SceUID fd = sceIoOpen(VITALS_CA_SAVED_PATH, SCE_O_RDONLY, 0);
    if (fd < 0)
        return fd;
    int result = sceIoPread(fd, &header, sizeof(header), 0);
    if (result >= 0)
    {
        if ((size_t)result != sizeof(header) || memcmp(header.magic, VITALS_CA_SAVED_MAGIC, sizeof(header.magic)) != 0 ||
            header.version != VITALS_CA_SAVED_VERSION || !saved_parts_match(&header))
            result = VITALS_CA_SAVED_STALE;
        else
            result = sceIoPread(fd, buffer, size, (SceOff)offset);
    }
    sceIoClose(fd);
    return result;
}

/* A debug line into the log file while the Options' Logs is File (flags/log.file); else 0, and the
 * module prints it, which Vita3K shows in its own log */
int vitals_log_write(const char *text, unsigned int length)
{
    SceIoStat status;
    if (text == NULL || length == 0 || sceIoGetstat(VITALS_LOG_TO_FILE, &status) < 0)
        return 0;
    sceIoMkdir(LOGS_DIRECTORY, 0777);
    SceUID fd = sceIoOpen(LOG_PATH, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_APPEND, 0666);
    if (fd < 0)
        return 0;
    int written = sceIoWrite(fd, text, length);
    sceIoClose(fd);
    return written == (int)length ? 1 : 0;
}
