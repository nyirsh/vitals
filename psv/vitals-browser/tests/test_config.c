#define _GNU_SOURCE
#include "vitals/browser_abi.h"
#include "vitals/sony_abi.h"

#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

static void expect_diagnostic(size_t offset, int32_t value) { (void)offset; (void)value; }
static void expect_diagnostic_quiet(void) {}

static void expect_legacy(size_t offset, int32_t value) { expect_diagnostic(offset, value); }
static void expect_callback_policy(int32_t value) { (void)value; }
static void expect_quiet(void) { expect_diagnostic_quiet(); }

static const void *accepted_callback;
static const void *accepted_userdata;
static unsigned int validator_calls;

static int validate_default_callback(const void *callback, const void *userdata) {
    ++validator_calls;
    return callback == accepted_callback && userdata == accepted_userdata;
}

/* Only 0 turns a check off, wherever in the setting's 32 bits the rest is, and each is its own */
static void test_verify_settings(const unsigned char *connection, unsigned char *easy, const char *host) {
    const size_t offsets[] = {564, 568};
    const uint32_t on[] = {1, 2, 256, UINT32_C(0x01000000), UINT32_MAX};
    VitalsBrowserOptions options;

    for (size_t i = 0; i < 2; ++i) {
        for (size_t j = 0; j < sizeof(on) / sizeof(on[0]); ++j) {
            vitals_write_u32(easy, offsets[i], on[j]);
            assert(vitals_browser_read_options(connection, 0, NULL, NULL, &options) == 0);
            assert(options.verify_peer == 1 && options.verify_host == 1);
            assert(vitals_browser_unverified_host(connection) == NULL);
        }
        vitals_write_u32(easy, offsets[i], 0);
        assert(vitals_browser_read_options(connection, 0, NULL, NULL, &options) == 0);
        assert(options.verify_peer == (i != 0) && options.verify_host == (i != 1));
        assert(vitals_browser_unverified_host(connection) == host);
        vitals_write_u32(easy, offsets[i], 1);
    }
}

int main(void) {
    unsigned char *arena = mmap((void *)(uintptr_t)0x23000000, 65536,
        PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    unsigned char *connection = arena;
    unsigned char *easy = arena + 4096;
    char *host = (char *)arena + 49152;
    char *cipher = host + 1024;
    char *ca_file = cipher + 2048;
    VitalsBrowserOptions options;
    /* Client certificate and type, its key and type, CA folder, CRL, issuer */
    const size_t legacy_offsets[] = {744, 748, 784, 792, 824, 848, 852};
    /* Cookies to send and the cookie jar, which change nothing in the TLS */
    const size_t cookie_offsets[] = {752, 756};
    size_t i;

    assert(arena != MAP_FAILED);
    strcpy(host, "example.test");
    strcpy(cipher, "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384");
    vitals_write_u32(connection, 0, (uint32_t)(uintptr_t)easy);
    vitals_write_u32(connection, 128, (uint32_t)(uintptr_t)host);
    vitals_write_u32(connection, 304, 99);
    vitals_write_u32(connection, 308, 101);
    vitals_write_u32(easy, 556, 1);
    easy[564] = 1;
    easy[568] = 1;
    assert(vitals_browser_read_options(connection, 0, "known default",
        validate_default_callback, &options) == 0);
    assert(options.easy == easy && options.socket == 99 && options.hostname == host);
    assert(options.verify_peer && options.verify_host && options.tls12_suites == 15);
    assert(validator_calls == 0);
    assert(vitals_browser_read_options(connection, 1, "known default",
        validate_default_callback, &options) == 0);
    assert(options.socket == 101);
    assert(vitals_browser_read_options(connection, 2, "known default",
        validate_default_callback, &options) < 0);
    assert(vitals_browser_read_options(NULL, 0, "known default",
        validate_default_callback, &options) < 0);
    test_verify_settings(connection, easy, host);
    expect_quiet();
    for (i = 0; i < sizeof(legacy_offsets)/sizeof(legacy_offsets[0]); ++i) {
        vitals_write_u32(easy, legacy_offsets[i], UINT32_C(0xdeadbeef));
        assert(vitals_browser_read_options(connection, 0, "known default",
            validate_default_callback, &options) == 1);
        expect_legacy(legacy_offsets[i], 1);
        assert(vitals_read_u32(easy, legacy_offsets[i]) == UINT32_C(0xdeadbeef));
        vitals_write_u32(easy, legacy_offsets[i], 0);
    }
    for (i = 0; i < sizeof(cookie_offsets)/sizeof(cookie_offsets[0]); ++i) {
        vitals_write_u32(easy, cookie_offsets[i], UINT32_C(0xdeadbeef));
        assert(vitals_browser_read_options(connection, 0, "known default",
            validate_default_callback, &options) == 0);
        vitals_write_u32(easy, cookie_offsets[i], 0);
    }
    easy[613] = 1;
    assert(vitals_browser_read_options(connection, 0, "known default",
        validate_default_callback, &options) == 1);
    expect_legacy(613, 1);
    easy[613] = 0;
    vitals_write_u32(easy, 556, 6);
    assert(vitals_browser_read_options(connection, 0, "known default",
        validate_default_callback, &options) == 1);
    expect_legacy(556, 6);
    vitals_write_u32(easy, 556, UINT32_MAX);
    vitals_write_u32(easy, 604, 1);
    assert(vitals_browser_read_options(connection, 0, "known default",
        validate_default_callback, &options) == 1);
    expect_legacy(556, -1);
    vitals_write_u32(easy, 604, 0);
    vitals_write_u32(easy, 556, 1);
    accepted_callback = easy + 2048;
    accepted_userdata = easy + 3072;
    vitals_write_u32(easy, VITALS_CURL_CTX_CALLBACK_OFFSET,
        (uint32_t)(uintptr_t)accepted_callback);
    vitals_write_u32(easy, VITALS_CURL_CTX_CALLBACK_DATA_OFFSET,
        (uint32_t)(uintptr_t)accepted_userdata);
    assert(vitals_browser_read_options(connection, 0, "known default",
        validate_default_callback, &options) == 0);
    assert(validator_calls == 1);
    easy[VITALS_CURL_VERIFY_PEER_OFFSET] = 0;
    assert(vitals_browser_read_options(connection, 0, "known default",
        validate_default_callback, &options) == 1);
    expect_legacy(VITALS_CURL_CTX_CALLBACK_OFFSET, 1);
    expect_callback_policy(4);
    easy[VITALS_CURL_VERIFY_PEER_OFFSET] = 1;
    easy[VITALS_CURL_VERIFY_HOST_OFFSET] = 0;
    assert(vitals_browser_read_options(connection, 0, "known default",
        validate_default_callback, &options) == 1);
    expect_legacy(VITALS_CURL_CTX_CALLBACK_OFFSET, 1);
    expect_callback_policy(8);
    easy[VITALS_CURL_VERIFY_HOST_OFFSET] = 1;
    strcpy(ca_file, "/custom/ca.pem");
    vitals_write_u32(easy, VITALS_CURL_CAFILE_OFFSET, (uint32_t)(uintptr_t)ca_file);
    assert(vitals_browser_read_options(connection, 0, "known default",
        validate_default_callback, &options) == 1);
    expect_legacy(VITALS_CURL_CTX_CALLBACK_OFFSET, 1);
    expect_callback_policy(16);
    vitals_write_u32(easy, VITALS_CURL_CAFILE_OFFSET, 0);
    vitals_write_u32(easy, VITALS_CURL_CTX_CALLBACK_DATA_OFFSET, 0);
    assert(vitals_browser_read_options(connection, 0, "known default",
        validate_default_callback, &options) == 1);
    expect_legacy(VITALS_CURL_CTX_CALLBACK_OFFSET, 1);
    expect_callback_policy(1);
    assert(validator_calls == 1);
    vitals_write_u32(easy, VITALS_CURL_CTX_CALLBACK_DATA_OFFSET,
        (uint32_t)(uintptr_t)accepted_userdata);
    vitals_write_u32(easy, VITALS_CURL_CTX_CALLBACK_OFFSET,
        (uint32_t)(uintptr_t)accepted_callback + 2);
    assert(vitals_browser_read_options(connection, 0, "known default",
        validate_default_callback, &options) == 1);
    expect_legacy(VITALS_CURL_CTX_CALLBACK_OFFSET, 1);
    assert(validator_calls == 2);
    vitals_write_u32(easy, VITALS_CURL_CTX_CALLBACK_OFFSET,
        (uint32_t)(uintptr_t)accepted_callback);
    assert(vitals_browser_read_options(connection, 0, "known default", NULL, &options) == 1);
    expect_legacy(VITALS_CURL_CTX_CALLBACK_OFFSET, 1);
    expect_callback_policy(2);
    assert(validator_calls == 2);
    vitals_write_u32(easy, VITALS_CURL_CTX_CALLBACK_OFFSET, 0);
    assert(vitals_browser_read_options(connection, 0, "known default",
        validate_default_callback, &options) == 1);
    expect_legacy(VITALS_CURL_CTX_CALLBACK_DATA_OFFSET, 1);
    assert(validator_calls == 2);
    vitals_write_u32(easy, VITALS_CURL_CTX_CALLBACK_DATA_OFFSET, 0);
    vitals_write_u32(easy, 832, (uint32_t)(uintptr_t)cipher);
    assert(vitals_browser_read_options(connection, 0, "known default",
        validate_default_callback, &options) == 0);
    assert(options.tls12_suites == (VITALS_BROWSER_RSA_GCM128 | VITALS_BROWSER_ECDSA_GCM256));
    strcpy(cipher, "known default");
    assert(vitals_browser_read_options(connection, 0, "known default",
        validate_default_callback, &options) == 0);
    assert(options.tls12_suites == (VITALS_BROWSER_RSA_GCM128 | VITALS_BROWSER_ECDSA_GCM128));
    expect_quiet();
    strcpy(cipher, "ECDHE-RSA-AES128-GCM-SHA256:!ECDHE-RSA");
    assert(vitals_browser_read_options(connection, 0, "known default",
        validate_default_callback, &options) == 1);
    expect_legacy(832, 1);
    memset(cipher, 'x', 1024);
    assert(vitals_browser_read_options(connection, 0, "known default",
        validate_default_callback, &options) < 0);
    expect_quiet();
    assert(munmap(arena, 65536) == 0);
    puts("browser configuration contract: PASS");
    return 0;
}
