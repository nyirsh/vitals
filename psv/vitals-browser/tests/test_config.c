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

/* Where each layout has things, written out here to check the header's */
typedef struct Expected {
    VitalsCurlLayout layout;
    size_t host, socket, version, peer, verify_host, callback, callback_data, certinfo, cafile, ciphers;
    /* Client certificate and type, its key and type, CA folder, CRL, issuer */
    size_t legacy[7];
    /* Cookies to send and the cookie jar, which change nothing in the TLS */
    size_t cookies[2];
} Expected;
static const Expected layouts[] = {
    {VITALS_CURL_LAYOUT_360, 128, 304, 556, 564, 568, 604, 608, 613, 828, 832,
     {744, 748, 784, 792, 824, 848, 852}, {752, 756}},
    {VITALS_CURL_LAYOUT_367, 136, 320, 636, 644, 645, 680, 684, 689, 900, 904,
     {816, 820, 856, 864, 896, 920, 924}, {824, 828}},
};
static const Expected *expected;

/* A verify setting as this layout keeps it: 32 bits, or a byte with another setting after it */
static void write_verify(unsigned char *easy, size_t offset, uint32_t value) {
    if (expected->layout.verify_size == 1) easy[offset] = (unsigned char)value;
    else vitals_write_u32(easy, offset, value);
}

/* Only 0 turns a check off, wherever in the setting the rest is, and each is its own */
static void test_verify_settings(const unsigned char *connection, unsigned char *easy, const char *host) {
    const size_t offsets[] = {expected->peer, expected->verify_host};
    const uint32_t numbers[] = {1, 2, 256, UINT32_C(0x01000000), UINT32_MAX}, bytes[] = {1, 2, 16, 128, 255};
    const uint32_t *on = expected->layout.verify_size == 1 ? bytes : numbers;
    VitalsBrowserOptions options;

    for (size_t i = 0; i < 2; ++i) {
        for (size_t j = 0; j < sizeof(numbers) / sizeof(numbers[0]); ++j) {
            write_verify(easy, offsets[i], on[j]);
            assert(vitals_browser_read_options(connection, 0, NULL, NULL, &options) == 0);
            assert(options.verify_peer == 1 && options.verify_host == 1);
            assert(vitals_browser_unverified_host(connection) == NULL);
        }
        write_verify(easy, offsets[i], 0);
        assert(vitals_browser_read_options(connection, 0, NULL, NULL, &options) == 0);
        assert(options.verify_peer == (i != 0) && options.verify_host == (i != 1));
        assert(vitals_browser_unverified_host(connection) == host);
        write_verify(easy, offsets[i], 1);
    }
}

static void test_layout(void) {
    unsigned char *arena = mmap((void *)(uintptr_t)0x23000000, 65536,
        PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    unsigned char *connection = arena;
    unsigned char *easy = arena + 4096;
    char *host = (char *)arena + 49152;
    char *cipher = host + 1024;
    char *ca_file = cipher + 2048;
    VitalsBrowserOptions options;
    const size_t *legacy_offsets = expected->legacy, *cookie_offsets = expected->cookies;
    size_t i;

    assert(arena != MAP_FAILED);
    validator_calls = 0;
    assert(VITALS_CURL_CTX_CALLBACK_OFFSET == expected->callback);
    assert(VITALS_CURL_CTX_CALLBACK_DATA_OFFSET == expected->callback_data);
    assert(VITALS_CURL_CAFILE_OFFSET == expected->cafile);
    strcpy(host, "example.test");
    strcpy(cipher, "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384");
    vitals_write_u32(connection, 0, (uint32_t)(uintptr_t)easy);
    vitals_write_u32(connection, expected->host, (uint32_t)(uintptr_t)host);
    vitals_write_u32(connection, expected->socket, 99);
    vitals_write_u32(connection, expected->socket + 4, 101);
    vitals_write_u32(easy, expected->version, 1);
    easy[expected->peer] = 1;
    easy[expected->verify_host] = 1;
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
    for (i = 0; i < sizeof(expected->legacy)/sizeof(expected->legacy[0]); ++i) {
        vitals_write_u32(easy, legacy_offsets[i], UINT32_C(0xdeadbeef));
        assert(vitals_browser_read_options(connection, 0, "known default",
            validate_default_callback, &options) == 1);
        expect_legacy(legacy_offsets[i], 1);
        assert(vitals_read_u32(easy, legacy_offsets[i]) == UINT32_C(0xdeadbeef));
        vitals_write_u32(easy, legacy_offsets[i], 0);
    }
    for (i = 0; i < sizeof(expected->cookies)/sizeof(expected->cookies[0]); ++i) {
        vitals_write_u32(easy, cookie_offsets[i], UINT32_C(0xdeadbeef));
        assert(vitals_browser_read_options(connection, 0, "known default",
            validate_default_callback, &options) == 0);
        vitals_write_u32(easy, cookie_offsets[i], 0);
    }
    easy[expected->certinfo] = 1;
    assert(vitals_browser_read_options(connection, 0, "known default",
        validate_default_callback, &options) == 1);
    expect_legacy(expected->certinfo, 1);
    easy[expected->certinfo] = 0;
    vitals_write_u32(easy, expected->version, 6);
    assert(vitals_browser_read_options(connection, 0, "known default",
        validate_default_callback, &options) == 1);
    expect_legacy(expected->version, 6);
    vitals_write_u32(easy, expected->version, UINT32_MAX);
    vitals_write_u32(easy, expected->callback, 1);
    assert(vitals_browser_read_options(connection, 0, "known default",
        validate_default_callback, &options) == 1);
    expect_legacy(expected->version, -1);
    vitals_write_u32(easy, expected->callback, 0);
    vitals_write_u32(easy, expected->version, 1);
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
    vitals_write_u32(easy, expected->ciphers, (uint32_t)(uintptr_t)cipher);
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
    expect_legacy(expected->ciphers, 1);
    memset(cipher, 'x', 1024);
    assert(vitals_browser_read_options(connection, 0, "known default",
        validate_default_callback, &options) < 0);
    expect_quiet();
    assert(munmap(arena, 65536) == 0);
}

int main(void) {
    /* 3.60's until the provider knows which engine it is in */
    assert(memcmp(vitals_curl, &layouts[0].layout, sizeof(*vitals_curl)) == 0);
    for (size_t i = 0; i < sizeof(layouts) / sizeof(layouts[0]); ++i) {
        expected = &layouts[i];
        vitals_curl = &expected->layout;
        test_layout();
    }
    puts("browser configuration contract: PASS");
    return 0;
}
