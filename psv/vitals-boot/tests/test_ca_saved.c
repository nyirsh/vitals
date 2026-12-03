/* The saved index's system call (../ca_saved.c): its bytes while its header matches the store's
 * three parts, VITALS_CA_SAVED_STALE when it doesn't, the file system's error without one */
#include "vitals/ca_store.h"
#include "vitals/redirects.h"
#include <kernel_mock.h>
#include <assert.h>
#include <stdio.h>

#define FD 41
#define NOT_FOUND ((int)0x80010002)
#define INVALID ((int)0x80010016)

int syscall_depth;

/* The saved file, and the parts' sizes and times as Getstat gives them (-1 for a missing part) */
static unsigned char saved[4096];
static size_t saved_length;
static int saved_missing, read_error, copy_error, opens, closes;
static long part_size[3];
static SceDateTime part_time[3];

int ksceIoGetstat(const char *path, SceIoStat *status) {
    int part = strcmp(path, VITALS_CA_SONY_PATH) == 0 ? 0 : strcmp(path, VITALS_CA_MOZILLA_PATH) == 0 ? 1
             : strcmp(path, VITALS_CUSTOM_CERTIFICATES_PATH) == 0 ? 2 : -1;
    assert(part >= 0 && syscall_depth == 1);
    if (part_size[part] < 0) return NOT_FOUND;
    memset(status, 0, sizeof(*status));
    status->st_size = part_size[part];
    status->st_mtime = part_time[part];
    return 0;
}

int ksceIoOpen(const char *path, int flags, int mode) {
    assert(strcmp(path, VITALS_CA_SAVED_PATH) == 0 && flags == SCE_O_RDONLY && mode == 0 && syscall_depth == 1);
    if (saved_missing) return NOT_FOUND;
    ++opens;
    return FD;
}

int ksceIoPread(SceUID fd, void *data, SceSize size, SceOff offset) {
    assert(fd == FD && offset >= 0 && syscall_depth == 1);
    if (read_error) return read_error;
    if ((size_t)offset >= saved_length) return 0;
    size_t count = saved_length - (size_t)offset;
    if (count > size) count = size;
    memcpy(data, saved + offset, count);
    return (int)count;
}

int ksceIoClose(int fd) {
    assert(fd == FD);
    ++closes;
    return 0;
}

int ksceKernelCopyToUser(void *destination, const void *source, SceSize size) {
    assert(syscall_depth == 1);
    if (copy_error) return copy_error;
    memcpy(destination, source, size);
    return 0;
}

/* A saved index of count entries (entry i: hash i + 1, offset 100 * i, length 50) for the parts as
 * they are now */
static void save(uint32_t count) {
    VitalsCaSavedHeader header;
    memset(&header, 0, sizeof(header));
    memcpy(header.magic, VITALS_CA_SAVED_MAGIC, sizeof(header.magic));
    header.version = VITALS_CA_SAVED_VERSION;
    header.count = count;
    for (int i = 0; i < 3; ++i) {
        /* A missing part as the app saves it: 0 and an all-zero time */
        if (part_size[i] < 0) continue;
        header.sizes[i] = (uint32_t)part_size[i];
        memcpy(header.mtimes[i], &part_time[i], sizeof(header.mtimes[i]));
    }
    memcpy(saved, &header, sizeof(header));
    saved_length = sizeof(header);
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t entry[3] = {i + 1, 100 * i, 50};
        memcpy(saved + saved_length, entry, sizeof(entry));
        saved_length += sizeof(entry);
    }
}

static void fresh(void) {
    saved_missing = read_error = copy_error = opens = closes = 0;
    part_size[0] = 3000;
    part_size[1] = 150000;
    part_size[2] = 1200;
    memset(part_time, 0, sizeof(part_time));
    part_time[0] = (SceDateTime){2026, 12, 3, 18, 0, 0, 0};
    part_time[1] = (SceDateTime){2026, 12, 3, 18, 47, 12, 500};
    part_time[2] = (SceDateTime){2026, 12, 2, 9, 30, 0, 0};
    save(200);
}

int main(void) {
    unsigned char buffer[4096];

    /* The whole file in one call, through chunks of the kernel stack */
    fresh();
    assert(vitals_ca_saved_read(0, buffer, sizeof(buffer)) == (int)saved_length);
    assert(memcmp(buffer, saved, saved_length) == 0 && opens == 1 && closes == 1 && syscall_depth == 0);
    /* From an offset, and a piece of it */
    assert(vitals_ca_saved_read(100, buffer, 10) == 10 && memcmp(buffer, saved + 100, 10) == 0);
    assert(vitals_ca_saved_read((unsigned int)saved_length, buffer, 10) == 0);
    assert(vitals_ca_saved_store_length((const VitalsCaSavedHeader *)saved) == 3001u + 150001u + 1201u);

    /* No user's file, when saved and now: a match; one added or taken away since: stale */
    fresh();
    part_size[2] = -1;
    save(200);
    assert(vitals_ca_saved_read(0, buffer, sizeof(buffer)) == (int)saved_length);
    assert(vitals_ca_saved_store_length((const VitalsCaSavedHeader *)saved) == 3001u + 150001u);
    part_size[2] = 1200;
    assert(vitals_ca_saved_read(0, buffer, sizeof(buffer)) == VITALS_CA_SAVED_STALE);
    fresh();
    part_size[2] = -1;
    assert(vitals_ca_saved_read(0, buffer, sizeof(buffer)) == VITALS_CA_SAVED_STALE);

    /* Stale: either part's size or time changed, a part gone, another magic or version, a short header */
    fresh();
    part_size[1] = 150001;
    assert(vitals_ca_saved_read(0, buffer, sizeof(buffer)) == VITALS_CA_SAVED_STALE && closes == 1);
    fresh();
    part_time[0].second = 1;
    assert(vitals_ca_saved_read(0, buffer, sizeof(buffer)) == VITALS_CA_SAVED_STALE);
    fresh();
    part_time[1].microsecond = 501;
    assert(vitals_ca_saved_read(0, buffer, sizeof(buffer)) == VITALS_CA_SAVED_STALE);
    fresh();
    part_size[1] = -1;
    assert(vitals_ca_saved_read(0, buffer, sizeof(buffer)) == VITALS_CA_SAVED_STALE);
    /* The user's file edited: another time, or another size */
    fresh();
    part_time[2].minute = 31;
    assert(vitals_ca_saved_read(0, buffer, sizeof(buffer)) == VITALS_CA_SAVED_STALE);
    fresh();
    part_size[2] = 1300;
    assert(vitals_ca_saved_read(0, buffer, sizeof(buffer)) == VITALS_CA_SAVED_STALE);
    fresh();
    saved[0] = 'V';
    assert(vitals_ca_saved_read(0, buffer, sizeof(buffer)) == VITALS_CA_SAVED_STALE);
    fresh();
    ((VitalsCaSavedHeader *)saved)->version = 2;
    assert(vitals_ca_saved_read(0, buffer, sizeof(buffer)) == VITALS_CA_SAVED_STALE);
    fresh();
    saved_length = sizeof(VitalsCaSavedHeader) - 1;
    assert(vitals_ca_saved_read(0, buffer, sizeof(buffer)) == VITALS_CA_SAVED_STALE);

    /* No saved index, a read or copy that fails, nothing to copy into */
    fresh();
    saved_missing = 1;
    assert(vitals_ca_saved_read(0, buffer, sizeof(buffer)) == NOT_FOUND && opens == 0 && syscall_depth == 0);
    fresh();
    read_error = (int)0x80010005;
    assert(vitals_ca_saved_read(0, buffer, sizeof(buffer)) == (int)0x80010005 && closes == 1);
    fresh();
    copy_error = -1;
    assert(vitals_ca_saved_read(0, buffer, sizeof(buffer)) == INVALID && closes == 1);
    fresh();
    assert(vitals_ca_saved_read(0, NULL, 10) == INVALID && vitals_ca_saved_read(0, buffer, 0) == INVALID && opens == 0);
    assert(syscall_depth == 0);

    puts("vitals_ca_saved: ok");
    return 0;
}
