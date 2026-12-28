#ifndef VITALS_FIRMWARE_PROFILES_H
#define VITALS_FIRMWARE_PROFILES_H

#include <stddef.h>
#include <stdint.h>

/* SceKernelModulemgr exists in two forms: 3.60 and 3.61 (family 0), and 3.63 and later
 * (family 1); they differ in a few instructions and in the library that exports its functions */
enum {
    VITALS_KERNEL_FAMILY_360,
    VITALS_KERNEL_FAMILY_365,
    VITALS_KERNEL_FAMILY_COUNT
};

typedef struct VitalsKernelProfile {
    uint32_t module_nid;
    size_t text_size, metadata_offset;
    unsigned int family;
} VitalsKernelProfile;

typedef struct VitalsWebKitProfile {
    uint32_t module_nid;
    size_t text_size, data_filesz, data_memsz, metadata_offset;
    size_t callback_offset, vtable_offset;
    const unsigned char *callback_signature;
} VitalsWebKitProfile;

/* vitals supports retail firmware 3.60 to 3.74 (the installer refuses others)
 * These identify their SceKernelModulemgr, ScePsp2Compat and SceWebKit; other firmware is left alone
 * The values were read from each firmware's modules (docs/browser-sony-module.md); SceWebKit's on
 * testkits and devkits come from tls_fixer */
static const VitalsKernelProfile vitals_kernel_profiles[] = {
    {0x726c6635, 0xef84, 0xb9d0, VITALS_KERNEL_FAMILY_360}, /* 3.60 */
    {0xa5a80af8, 0xef84, 0xb9d0, VITALS_KERNEL_FAMILY_360}, /* 3.61 */
    {0xb87084f7, 0xf034, 0xba80, VITALS_KERNEL_FAMILY_365}, /* 3.63 */
    {0x781c6f50, 0xf034, 0xba80, VITALS_KERNEL_FAMILY_365}, /* 3.65 */
    {0x352000c9, 0xf034, 0xba80, VITALS_KERNEL_FAMILY_365}, /* 3.67 */
    {0xd9c169a6, 0xf034, 0xba80, VITALS_KERNEL_FAMILY_365}, /* 3.68 */
    {0x626a6c37, 0xf034, 0xba80, VITALS_KERNEL_FAMILY_365}, /* 3.69 */
    {0x7d7448ce, 0xf034, 0xba80, VITALS_KERNEL_FAMILY_365}, /* 3.70 */
    {0x5e2d8132, 0xf034, 0xba80, VITALS_KERNEL_FAMILY_365}, /* 3.71 */
    {0xce41f3d9, 0xf034, 0xba80, VITALS_KERNEL_FAMILY_365}, /* 3.72 */
    {0xf280f289, 0xf034, 0xba80, VITALS_KERNEL_FAMILY_365}, /* 3.73 */
    {0x8f483354, 0xf034, 0xba80, VITALS_KERNEL_FAMILY_365}, /* 3.74 */
};

/* Sony's ScePsp2Compat, the browser's network library. The provider checks its sizes and its code at
 * every place it uses before it hooks anything (vitals-browser/module_descriptor.h) */
static const uint32_t vitals_compat_nids[] = {
    0xb7a91a44, /* 3.60 */
    0x19d2f500, /* 3.61 */
    0xc8cbf52f, /* 3.63 */
    0xc69549bb, /* 3.65 */
    0xca79380c, /* 3.67 */
    0x80cece95, /* 3.68 */
    0x23185978, /* 3.69 */
    0xc0dc2aa2, /* 3.70 */
    0x9d3d43ac, /* 3.71 */
    0x81fec64e, /* 3.72 */
    0xf59f30f3, /* 3.73 */
    0x37567865, /* 3.74 */
};

static const unsigned char vitals_webkit_callback_360[] = {
    0x10,0xb5,0x08,0x1c,0x11,0x1c,0xf1,0xf2,0xba,0xe5,0x00,0x20,0x10,0xbd
};
static const unsigned char vitals_webkit_callback_365[] = {
    0x10,0xb5,0x08,0x1c,0x11,0x1c,0xf1,0xf2,0xa8,0xe5,0x00,0x20,0x10,0xbd
};
static const unsigned char vitals_webkit_callback_367[] = {
    0x10,0xb5,0x08,0x1c,0x11,0x1c,0xf1,0xf2,0xa6,0xe5,0x00,0x20,0x10,0xbd
};
static const unsigned char vitals_webkit_callback_368[] = {
    0x10,0xb5,0x08,0x1c,0x11,0x1c,0xf8,0xf2,0x60,0xe7,0x00,0x20,0x10,0xbd
};

static const VitalsWebKitProfile vitals_webkit_profiles[] = {
    {0x20163df2,0xaf2ebc,0xce34,0x115c0,0x85fb04,0x16c7b6,0xa98084,vitals_webkit_callback_360}, /* retail 3.60 */
    {0x87f5a440,0xaf2ebc,0xce34,0x115c0,0x85fb04,0x16c7b6,0xa98084,vitals_webkit_callback_360}, /* testkit 3.60 */
    {0x1a29ef0d,0xaf2ebc,0xce34,0x115c0,0x85fb04,0x16c7b6,0xa98084,vitals_webkit_callback_360}, /* devkit 3.60 */
    {0x95a02949,0xaf2e9c,0xce34,0x115c0,0x85fae4,0x16c7ba,0xa98064,vitals_webkit_callback_365}, /* retail 3.61 */
    {0xb1fe1b01,0xaf2e9c,0xce34,0x115c0,0x85fae4,0x16c7ba,0xa98064,vitals_webkit_callback_365}, /* retail 3.63 */
    {0xa33a93f7,0xaf2e9c,0xce34,0x115c0,0x85fae4,0x16c7ba,0xa98064,vitals_webkit_callback_365}, /* retail 3.65 */
    {0xe32c493d,0xaf2e9c,0xce34,0x115c0,0x85fae4,0x16c7ba,0xa98064,vitals_webkit_callback_365}, /* testkit 3.65 */
    {0x8deccd66,0xaf2e9c,0xce34,0x115c0,0x85fae4,0x16c7ba,0xa98064,vitals_webkit_callback_365}, /* devkit 3.65 */
    {0xe87b919e,0xaf2eb4,0xce34,0x115c0,0x85fafc,0x16c7d6,0xa9807c,vitals_webkit_callback_367}, /* retail 3.67 */
    {0x0c92976b,0xafada4,0xdb54,0x122e8,0x8671a8,0x16cb0e,0xa9ff6c,vitals_webkit_callback_368}, /* retail 3.68 */
    {0x829a7082,0xafada4,0xdb54,0x122e8,0x8671a8,0x16cb0e,0xa9ff6c,vitals_webkit_callback_368}, /* retail 3.69 */
    {0x4492e657,0xafada4,0xdb54,0x122e8,0x8671a8,0x16cb0e,0xa9ff6c,vitals_webkit_callback_368}, /* retail 3.70 */
    {0xc417b585,0xafada4,0xdb54,0x122e8,0x8671a8,0x16cb0e,0xa9ff6c,vitals_webkit_callback_368}, /* retail 3.71 */
    {0x5143d9cf,0xafada4,0xdb54,0x122e8,0x8671a8,0x16cb0e,0xa9ff6c,vitals_webkit_callback_368}, /* retail 3.72 */
    {0xf82ddf69,0xafada4,0xdb54,0x122e8,0x8671a8,0x16cb0e,0xa9ff6c,vitals_webkit_callback_368}, /* retail 3.73 */
    {0x52fe25c9,0xafada4,0xdb54,0x122e8,0x8671a8,0x16cb0e,0xa9ff6c,vitals_webkit_callback_368}, /* retail 3.74 */
};

static inline uint32_t vitals_profile_u32(const unsigned char *bytes) {
    return (uint32_t)bytes[0] | (uint32_t)bytes[1] << 8 |
        (uint32_t)bytes[2] << 16 | (uint32_t)bytes[3] << 24;
}

/* The mapped module-info record remains in RX on hardware
 * Read only inside the native-reported segment; do not add startup module queries */
static inline int vitals_profile_metadata_matches(const unsigned char *text,
    size_t size, size_t offset, const char *name, uint32_t nid) {
    if (text == NULL || offset > size || 0x38u > size - offset) return 0;
    const unsigned char *info = text + offset;
    if (info[31] != 6 || vitals_profile_u32(info + 0x34) != nid) return 0;
    for (size_t i = 0; i < 27; ++i) {
        if (info[4 + i] != (unsigned char)name[i]) return 0;
        if (name[i] == '\0') return 1;
    }
    return 0;
}

static inline const VitalsKernelProfile *vitals_select_kernel_profile(
    const unsigned char *text, size_t size) {
    for (size_t i = 0; i < sizeof(vitals_kernel_profiles) / sizeof(vitals_kernel_profiles[0]); ++i) {
        const VitalsKernelProfile *profile = &vitals_kernel_profiles[i];
        if (size == profile->text_size && vitals_profile_metadata_matches(text, size,
                profile->metadata_offset, "SceKernelModulemgr", profile->module_nid)) return profile;
    }
    return NULL;
}

static inline const VitalsWebKitProfile *vitals_select_webkit_profile(
    const unsigned char *text, size_t filesz, size_t memsz, size_t data_filesz, size_t data_memsz) {
    for (size_t i = 0; i < sizeof(vitals_webkit_profiles) / sizeof(vitals_webkit_profiles[0]); ++i) {
        const VitalsWebKitProfile *profile = &vitals_webkit_profiles[i];
        if (filesz == profile->text_size && memsz == filesz && data_filesz == profile->data_filesz &&
            data_memsz == profile->data_memsz && vitals_profile_metadata_matches(text, filesz,
                profile->metadata_offset, "SceWebKit", profile->module_nid)) return profile;
    }
    return NULL;
}

#endif
