#ifndef VITALS_APP_FILE_DIGESTS_H
#define VITALS_APP_FILE_DIGESTS_H

#include <stddef.h>

/* The app's own files as its build made them: each one's SHA-256, listed when the package is made
 * (a generated table), so files an install of the package left wrong are refused before they're
 * copied into place */

typedef struct VitalsFileDigest {
	const char *name; /* as the app reads it from its own folder: "libssl.sprx" */
	unsigned char sha256[32];
} VitalsFileDigest;

#define VITALS_DIGEST_MATCH 0
#define VITALS_DIGEST_DIFFERENT (-1) /* not the file the build made */
#define VITALS_DIGEST_UNLISTED (-2)  /* name isn't in the list */
#define VITALS_DIGEST_ERROR (-3)     /* the digest couldn't be worked out */

/* Whether data is name's file as the build made it: one of VITALS_DIGEST_*. The console's crypto is
 * started here (console_crypto_start, psa_crypto_init) */
int vitals_file_digest_check(const VitalsFileDigest *list, size_t count, const char *name, const void *data,
                             size_t length);

#endif
