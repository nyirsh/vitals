/* Host test of the firmware identities: each supported firmware's SceKernelModulemgr and SceWebKit
 * are recognised, with the right code family and browser callback, and nothing else is */
#include "vitals/firmware_profiles.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A module image of size bytes whose identity record (at offset) names name and nid */
static unsigned char *image(size_t size, size_t offset, const char *name, uint32_t nid) {
    unsigned char *text = calloc(1, size);
    assert(text != NULL);
    strcpy((char *)text + offset + 4, name);
    text[offset + 31] = 6;
    memcpy(text + offset + 0x34, &nid, sizeof(nid));
    return text;
}

static void test_kernel(void) {
    static const struct {
        uint32_t nid;
        size_t size, offset;
        unsigned int family;
    } supported[] = {
        {UINT32_C(0x726c6635), 0xef84, 0xb9d0, VITALS_KERNEL_FAMILY_360}, /* 3.60 */
        {UINT32_C(0xa5a80af8), 0xef84, 0xb9d0, VITALS_KERNEL_FAMILY_360}, /* 3.61 */
        {UINT32_C(0xb87084f7), 0xf034, 0xba80, VITALS_KERNEL_FAMILY_365}, /* 3.63 */
        {UINT32_C(0x781c6f50), 0xf034, 0xba80, VITALS_KERNEL_FAMILY_365}, /* 3.65 */
        {UINT32_C(0x352000c9), 0xf034, 0xba80, VITALS_KERNEL_FAMILY_365}, /* 3.67 */
        {UINT32_C(0xd9c169a6), 0xf034, 0xba80, VITALS_KERNEL_FAMILY_365}, /* 3.68 */
        {UINT32_C(0x626a6c37), 0xf034, 0xba80, VITALS_KERNEL_FAMILY_365}, /* 3.69 */
        {UINT32_C(0x7d7448ce), 0xf034, 0xba80, VITALS_KERNEL_FAMILY_365}, /* 3.70 */
        {UINT32_C(0x5e2d8132), 0xf034, 0xba80, VITALS_KERNEL_FAMILY_365}, /* 3.71 */
        {UINT32_C(0xce41f3d9), 0xf034, 0xba80, VITALS_KERNEL_FAMILY_365}, /* 3.72 */
        {UINT32_C(0xf280f289), 0xf034, 0xba80, VITALS_KERNEL_FAMILY_365}, /* 3.73 */
        {UINT32_C(0x8f483354), 0xf034, 0xba80, VITALS_KERNEL_FAMILY_365}, /* 3.74 */
    };
    for (size_t i = 0; i < sizeof(supported) / sizeof(supported[0]); ++i) {
        unsigned char *text = image(supported[i].size, supported[i].offset, "SceKernelModulemgr", supported[i].nid);
        const VitalsKernelProfile *profile = vitals_select_kernel_profile(text, supported[i].size);
        assert(profile != NULL && profile->family == supported[i].family);
        /* Another size, name or NID is not that firmware */
        assert(vitals_select_kernel_profile(text, supported[i].size - 4) == NULL);
        text[supported[i].offset + 4] = 'X';
        assert(vitals_select_kernel_profile(text, supported[i].size) == NULL);
        free(text);
    }
    /* Another module ID, in a known layout, is not a firmware vitals knows */
    unsigned char *text = image(0xf034, 0xba80, "SceKernelModulemgr", UINT32_C(0x8f483355));
    assert(vitals_select_kernel_profile(text, 0xf034) == NULL);
    free(text);
}

static void test_webkit(void) {
    /* SceWebKit's four layouts */
    static const struct {
        size_t text, offset, data_filesz, data_memsz, callback;
        const unsigned char *signature;
    } layouts[] = {
        {0xaf2ebc, 0x85fb04, 0xce34, 0x115c0, 0x16c7b6, vitals_webkit_callback_360},
        {0xaf2e9c, 0x85fae4, 0xce34, 0x115c0, 0x16c7ba, vitals_webkit_callback_365},
        {0xaf2eb4, 0x85fafc, 0xce34, 0x115c0, 0x16c7d6, vitals_webkit_callback_367},
        {0xafada4, 0x8671a8, 0xdb54, 0x122e8, 0x16cb0e, vitals_webkit_callback_368},
    };
    static const struct {
        uint32_t nid;
        unsigned int layout;
    } supported[] = {
        {UINT32_C(0x20163df2), 0}, {UINT32_C(0x87f5a440), 0}, {UINT32_C(0x1a29ef0d), 0}, /* 3.60 */
        {UINT32_C(0x95a02949), 1}, {UINT32_C(0xb1fe1b01), 1}, /* 3.61 and 3.63 */
        {UINT32_C(0xa33a93f7), 1}, {UINT32_C(0xe32c493d), 1}, {UINT32_C(0x8deccd66), 1}, /* 3.65 */
        {UINT32_C(0xe87b919e), 2}, /* 3.67 */
        {UINT32_C(0x0c92976b), 3}, {UINT32_C(0x829a7082), 3}, {UINT32_C(0x4492e657), 3}, /* 3.68 to 3.70 */
        {UINT32_C(0xc417b585), 3}, {UINT32_C(0x5143d9cf), 3}, /* 3.71 and 3.72 */
        {UINT32_C(0xf82ddf69), 3}, {UINT32_C(0x52fe25c9), 3}, /* 3.73 and 3.74 */
    };
    for (size_t i = 0; i < sizeof(supported) / sizeof(supported[0]); ++i) {
        for (size_t j = 0; j < sizeof(layouts) / sizeof(layouts[0]); ++j) {
            size_t size = layouts[j].text;
            unsigned char *text = image(size, layouts[j].offset, "SceWebKit", supported[i].nid);
            const VitalsWebKitProfile *profile = vitals_select_webkit_profile(text, size, size,
                layouts[j].data_filesz, layouts[j].data_memsz);
            /* Each is known in its own layout only */
            assert((profile != NULL) == (supported[i].layout == j));
            if (profile != NULL) {
                assert(profile->module_nid == supported[i].nid);
                assert(profile->callback_signature == layouts[j].signature);
                assert(profile->callback_offset == layouts[j].callback);
                assert(vitals_select_webkit_profile(text, size, size, layouts[j].data_filesz + 4,
                    layouts[j].data_memsz) == NULL);
            }
            free(text);
        }
    }
    /* Another module ID, in a known layout, is not one vitals knows */
    unsigned char *text = image(0xafada4, 0x8671a8, "SceWebKit", UINT32_C(0x52fe25ca));
    assert(vitals_select_webkit_profile(text, 0xafada4, 0xafada4, 0xdb54, 0x122e8) == NULL);
    free(text);
}

int main(void) {
    test_kernel();
    test_webkit();
    puts("firmware profiles: 3.60 to 3.74 kernels and WebKit, other firmware rejected PASS");
    return 0;
}
