#ifndef VITALS_CA_STORE_H
#define VITALS_CA_STORE_H

#include "vitals/path.h"

#include <stdint.h>

/* The certificate store vitals-ssl trusts, in every process, is three files read as one, in this
 * order, each followed by a line break:
 * - Sony's list from firmware 3.74, as Sony ships it (the app's sony-certs.pem);
 * - the Mozilla certificates Sony's list lacks, which a certificate update rewrites;
 * - the user's own, ux0:data/vitals/custom-certs.pem, as the user writes it (optional; what isn't a
 *   certificate in it is skipped by the store's index).
 * The first two are vitals' own, in ux0:data/vitals/system: the system's vs0 CA_LIST.cer is left as
 * it was. Games may not open ux0:data themselves, so the kernel plugin reads the store through
 * vitals_ca_read */
#define VITALS_CA_SONY_PATH VITALS_SYSTEM_DIRECTORY "/sony-certs.pem"
#define VITALS_CA_MOZILLA_PATH VITALS_SYSTEM_DIRECTORY "/mozilla-certs.pem"
#define VITALS_CUSTOM_CERTIFICATES_PATH "ux0:data/vitals/custom-certs.pem"
/* Where earlier builds kept the three in one file, which an install takes out */
#define VITALS_CA_COMBINED_PATH VITALS_SYSTEM_DIRECTORY "/CA_LIST.cer"

/* The largest piece one call copies */
#define VITALS_CA_READ_MAX 65536u

/* A system call exported by the kernel plugin: copies up to size bytes of the store from offset
 * (at most VITALS_CA_READ_MAX) into buffer in the caller's memory; returns the number of bytes
 * copied (0 past its end), or a negative error (the file system's own when Sony's file is missing or
 * a part is unreadable) */
int vitals_ca_read(unsigned int offset, void *buffer, unsigned int size);

/* The store's index as the app saves it when it installs or updates the certificates, so that a
 * process needn't read and scan the store (some 250 ms on the console) for its first https
 * connection: a header, then count entries of three uint32_t each (the subject's hash, the block's
 * offset in the store and its length, as vitals-ssl's VitalsCaEntry), for all three parts. The header
 * has each part's size and modification time when it was saved (a missing part: 0 and all zero): it's
 * only read while they're all still the same. A user who edits custom-certs.pem updates the
 * certificates in the app to save it again; until then each process scans the whole store */
#define VITALS_CA_SAVED_PATH VITALS_SYSTEM_DIRECTORY "/ca-index.bin"
#define VITALS_CA_SAVED_MAGIC "vitalsCA"
#define VITALS_CA_SAVED_VERSION 1u
#define VITALS_CA_SAVED_PARTS 3
/* The most entries a saved index has, as vitals-ssl's index */
#define VITALS_CA_SAVED_MAX_ENTRIES 512u

typedef struct VitalsCaSavedHeader {
    char magic[8];
    uint32_t version;
    uint32_t count;
    /* Sony's part, Mozilla's and the user's: SceIoStat's st_size and st_mtime (a SceDateTime) */
    uint32_t sizes[VITALS_CA_SAVED_PARTS];
    unsigned char mtimes[VITALS_CA_SAVED_PARTS][16];
} VitalsCaSavedHeader;

/* The store's length as the kernel reads it: the parts, each with its line break (a missing or
 * empty part adds nothing) */
static inline uint32_t vitals_ca_saved_store_length(const VitalsCaSavedHeader *header) {
    uint32_t length = 0;
    for (int i = 0; i < VITALS_CA_SAVED_PARTS; ++i)
        if (header->sizes[i] > 0) length += header->sizes[i] + 1u;
    return length;
}

/* A system call exported by the kernel plugin: copies up to size bytes of the saved index (header
 * included) from offset into buffer, as vitals_ca_read does, but only while its header matches
 * the three parts as they are now; VITALS_CA_SAVED_STALE when it doesn't (or it's not a
 * saved index), the file system's error when there's none */
/* vitals' own error, which no file system call here returns */
#define VITALS_CA_SAVED_STALE ((int)0x8001FF01)
int vitals_ca_saved_read(unsigned int offset, void *buffer, unsigned int size);

#endif
