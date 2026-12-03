#include <vitasdkkern.h>

#include <stddef.h>
#include <string.h>

#include "vitals/ca_store.h"
#include "vitals/redirects.h"

/* SCE_ERROR_ERRNO_EINVAL */
#define CA_SAVED_INVALID ((int)0x80010016)

_Static_assert(sizeof(SceDateTime) == sizeof(((VitalsCaSavedHeader *)0)->mtimes[0]), "a part's time is a SceDateTime");

/* 1 when the store's parts are still as the header saw them: a missing part was saved as size 0
 * and an all-zero time, so the user's file added or taken away is a change too (Sony's and Mozilla's
 * are never missing once installed) */
static int parts_match(const VitalsCaSavedHeader *header) {
    static const char *const parts[VITALS_CA_SAVED_PARTS] = {VITALS_CA_SONY_PATH, VITALS_CA_MOZILLA_PATH,
                                                             VITALS_CUSTOM_CERTIFICATES_PATH};
    for (int i = 0; i < VITALS_CA_SAVED_PARTS; ++i) {
        SceIoStat status;
        memset(&status, 0, sizeof(status));
        if (ksceIoGetstat(parts[i], &status) < 0) {
            if (i < 2) return 0;
            memset(&status, 0, sizeof(status));
        }
        if (status.st_size != (SceOff)header->sizes[i] ||
            memcmp(&status.st_mtime, header->mtimes[i], sizeof(header->mtimes[i])) != 0)
            return 0;
    }
    return 1;
}

/* The saved index (vitals/ca_store.h), for vitals-ssl in every process: the file is opened, its
 * header checked against the parts and the piece copied, a chunk at a time through the kernel stack,
 * all in one call, so an update that rewrites the parts meanwhile is seen at the next one */
int vitals_ca_saved_read(unsigned int offset, void *buffer, unsigned int size) {
    char data[VITALS_REDIRECTS_CHUNK];
    VitalsCaSavedHeader header;
    int state, result = 0;
    unsigned int copied = 0;

    if (buffer == NULL || size == 0) {
        return CA_SAVED_INVALID;
    }
    if (size > VITALS_CA_READ_MAX) {
        size = VITALS_CA_READ_MAX;
    }
    ENTER_SYSCALL(state);
    SceUID fd = ksceIoOpen(VITALS_CA_SAVED_PATH, SCE_O_RDONLY, 0);
    if (fd < 0) {
        result = fd;
    } else {
        int count = ksceIoPread(fd, &header, sizeof(header), 0);
        if (count < 0) {
            result = count;
        } else if ((size_t)count != sizeof(header) || memcmp(header.magic, VITALS_CA_SAVED_MAGIC, sizeof(header.magic)) != 0 ||
                   header.version != VITALS_CA_SAVED_VERSION || !parts_match(&header)) {
            result = VITALS_CA_SAVED_STALE;
        }
        while (result == 0 && copied < size) {
            unsigned int want = size - copied;
            if (want > sizeof(data)) want = sizeof(data);
            count = ksceIoPread(fd, data, want, (SceOff)offset + copied);
            if (count <= 0) {
                result = count;
                break;
            }
            /* The copy fails rather than writing outside the caller's memory */
            if (ksceKernelCopyToUser((char *)buffer + copied, data, (SceSize)count) < 0) {
                result = CA_SAVED_INVALID;
                break;
            }
            copied += (unsigned int)count;
        }
        (void)ksceIoClose(fd);
    }
    EXIT_SYSCALL(state);
    return result < 0 ? result : (int)copied;
}
