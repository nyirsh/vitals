/* The app's check of its own files against the build's SHA-256 list (file_digests.c) */
#include "file_digests.h"

#include <stdio.h>
#include <string.h>

#ifdef VITALS_TEST_CRYPTO_PLATFORM
#include "crypto_platform.h"
#endif

/* The console's: on the PS3's tests the host's mutexes for its Mbed TLS (tests/host), else nothing */
int console_crypto_start(void)
{
#ifdef VITALS_TEST_CRYPTO_PLATFORM
	static int ready;
	if (!ready && vitals_crypto_platform_init() == 0)
		ready = 1;
	return ready ? 0 : -1;
#else
	return 0;
#endif
}

static int failed;
#define CHECK(condition)                                                                       \
	do {                                                                                       \
		if (!(condition)) {                                                                    \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition);                        \
			failed = 1;                                                                        \
		}                                                                                      \
	} while (0)

/* FIPS 180-2's "abc", and the empty file's */
static const VitalsFileDigest list[] = {
	{"libssl.sprx", {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
	                 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad}},
	{"licenses/empty.txt", {0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
	                        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55}},
};
#define COUNT (sizeof(list) / sizeof(list[0]))

int main(void)
{
	/* The build's file */
	CHECK(vitals_file_digest_check(list, COUNT, "libssl.sprx", "abc", 3) == VITALS_DIGEST_MATCH);
	CHECK(vitals_file_digest_check(list, COUNT, "licenses/empty.txt", "", 0) == VITALS_DIGEST_MATCH);
	/* One byte different, one short, one long: as a damaged install leaves it */
	CHECK(vitals_file_digest_check(list, COUNT, "libssl.sprx", "abd", 3) == VITALS_DIGEST_DIFFERENT);
	CHECK(vitals_file_digest_check(list, COUNT, "libssl.sprx", "ab", 2) == VITALS_DIGEST_DIFFERENT);
	CHECK(vitals_file_digest_check(list, COUNT, "libssl.sprx", "abcd", 4) == VITALS_DIGEST_DIFFERENT);
	/* Another file's contents under this name */
	CHECK(vitals_file_digest_check(list, COUNT, "licenses/empty.txt", "abc", 3) == VITALS_DIGEST_DIFFERENT);
	/* Not in the list, by its whole name only */
	CHECK(vitals_file_digest_check(list, COUNT, "libhttp.sprx", "abc", 3) == VITALS_DIGEST_UNLISTED);
	CHECK(vitals_file_digest_check(list, COUNT, "libssl.sprx.new", "abc", 3) == VITALS_DIGEST_UNLISTED);
	CHECK(vitals_file_digest_check(list, COUNT, "empty.txt", "", 0) == VITALS_DIGEST_UNLISTED);
	CHECK(vitals_file_digest_check(list, 0, "libssl.sprx", "abc", 3) == VITALS_DIGEST_UNLISTED);
	puts(failed ? "file digest tests FAILED" : "file digest tests passed");
	return failed;
}
