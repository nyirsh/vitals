/*
    Original installer code by SKGleba
    All Rights Reserved
*/

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#include <psp2/kernel/processmgr.h>
#include <psp2/power.h>
#include <psp2/vshbridge.h>

#include <stdarg.h>

#include "ca_index.h"
#include "ca_update.h"
#include "app_log.h"
#include "console.h"
#include "installed.h"
#include "module_memory.h"
/* The build's: static const VitalsModuleMemory app_module_memory[] */
#include "module_memory_table.h"
#include "config_edit.h"
#include "install.h"
#include "module_version.h"
#include "vitals_paths.h"
#include "vitals/ca_store.h"
#include "vitals/path.h"

/* Progress messages go to the app's screen through install_note (see vitals_install_apply) */
#define printf install_note
static VitalsNote g_note;
/* The apply is Update certificates alone: then curl's bundle must be downloaded, or nothing changes */
static int g_updating_certificates;
static void install_note(const char *format, ...) __attribute__((format(__printf__, 1, 2)));
static void install_note(const char *format, ...)
{
    char line[160];
    va_list args;
    va_start(args, format);
    vsnprintf(line, sizeof(line), format, args);
    va_end(args);
    size_t length = strlen(line);
    while (length > 0 && (line[length - 1] == '\n' || line[length - 1] == ' '))
        line[--length] = '\0';
    if (g_note != NULL && length > 0)
        g_note(line);
}

#define COPY_BUFFER_SIZE 0x4000
#define CONFIG_MAX_SIZE 0x100000

static const char vitals_config_block[] =
    "# VITALS\n*KERNEL\nur0:tai/vitals.skprx\n\n";
/* The plugin as config.txt lists it, under a *KERNEL section: in vitals' own block, or wherever
 * the user moved it */
static const char vitals_plugin_path[] = "ur0:tai/vitals.skprx";
static const char vitals_plugin_name[] = "vitals.skprx";
static const char redirect_list[] = "ux0:data/vitals/redirects.txt";
static const char dns_list[] = "ux0:data/vitals/dns.txt";

enum
{
    MODULE_LIBHTTP,
    MODULE_LIBSSL,
    MODULE_OLD_HTTP_PROVIDER,
    MODULE_BROWSER_PROVIDER,
    MODULE_OLD_REAUTH,
};

/* vitals' modules, all in ux0:data/vitals/system (vitals/path.h) */
static const char *const new_modules[] = {
    /* vitals-http, which does its own TLS */
    [MODULE_LIBHTTP] = VITALS_LIBHTTP_PATH,
    [MODULE_LIBSSL] = VITALS_LIBSSL_PATH,
    /* The HTTP provider earlier versions injected into Sony's libhttp; vitals-http replaces both */
    [MODULE_OLD_HTTP_PROVIDER] = "vs0:/data/external/vitals/native/vitals_http.suprx",
    [MODULE_BROWSER_PROVIDER] = VITALS_BROWSER_PROVIDER_BOOT_PATH,
    /* The PSN redirect earlier versions injected; vitals-http applies redirects.txt itself */
    [MODULE_OLD_REAUTH] = "vs0:/data/external/vitals/native/vitals-reauth.suprx",
};

/* Where earlier versions kept the modules that are in ux0:data/vitals/system now: libhttp, libssl and
 * the browser engine on vs0, and the browser provider twice, the kernel plugin's copy in ur0:tai and a
 * second on vs0. And the browser engine in ux0:data/vitals/system, a newer build than Sony's own, which
 * vitals uses now. Every install and uninstall takes them out, and their folders when empty */
static const char *const old_layout[] = {
    "vs0:/data/external/vitals/libhttp.suprx",
    "vs0:/data/external/vitals/libssl.suprx",
    "vs0:/data/external/vitals/ScePsp2Compat.suprx",
    "vs0:/data/external/vitals/native/vitals.suprx",
    "ur0:tai/vitals-native/vitals.suprx",
    VITALS_SYSTEM_DIRECTORY "/ScePsp2Compat.suprx",
};
static const char *const old_layout_folders[] = {
    "vs0:/data/external/vitals/native",
    "vs0:/data/external/vitals",
    "ur0:tai/vitals-native",
};

static int path_exists(const char *path)
{
    SceIoStat status;

    return path != NULL && sceIoGetstat(path, &status) >= 0;
}

static int remove_if_exists(const char *path)
{
    if (!path_exists(path))
    {
        return 0;
    }
    return sceIoRemove(path);
}

static int remove_old_layout(void)
{
    int result = 0;
    for (size_t i = 0; i < sizeof(old_layout) / sizeof(old_layout[0]) && result >= 0; ++i)
        result = remove_if_exists(old_layout[i]);
    for (size_t i = 0; i < sizeof(old_layout_folders) / sizeof(old_layout_folders[0]); ++i)
        if (path_exists(old_layout_folders[i]))
            (void)sceIoRmdir(old_layout_folders[i]);
    return result;
}

/* ux0:data/vitals/system, and ux0:data/vitals above it */
static int make_system_directory(void)
{
    if (path_exists(VITALS_SYSTEM_DIRECTORY))
        return 0;
    (void)sceIoMkdir("ux0:data/vitals", 0777);
    return sceIoMkdir(VITALS_SYSTEM_DIRECTORY, 0777);
}

static int write_all(SceUID descriptor, const void *data, SceSize size)
{
    const uint8_t *cursor = data;
    SceSize remaining = size;

    while (remaining != 0)
    {
        SceSSize written = sceIoWrite(descriptor, cursor, remaining);
        if (written < 0)
        {
            return (int)written;
        }
        if (written == 0)
        {
            return -1;
        }
        cursor += (SceSize)written;
        remaining -= (SceSize)written;
    }
    return 0;
}

static int copy_file(const char *source, const char *destination)
{
    uint8_t *buffer = NULL;
    SceUID source_fd = -1;
    SceUID destination_fd = -1;
    int result = 0;

    source_fd = sceIoOpen(source, SCE_O_RDONLY, 0);
    if (source_fd < 0)
    {
        return source_fd;
    }
    destination_fd = sceIoOpen(
        destination,
        SCE_O_WRONLY | SCE_O_TRUNC | SCE_O_CREAT,
        0777);
    if (destination_fd < 0)
    {
        result = destination_fd;
        goto cleanup;
    }

    buffer = malloc(COPY_BUFFER_SIZE);
    if (buffer == NULL)
    {
        result = -1;
        goto cleanup;
    }

    for (;;)
    {
        SceSSize read_size = sceIoRead(source_fd, buffer, COPY_BUFFER_SIZE);
        if (read_size < 0)
        {
            result = (int)read_size;
            break;
        }
        if (read_size == 0)
        {
            break;
        }
        result = write_all(destination_fd, buffer, (SceSize)read_size);
        if (result < 0)
        {
            break;
        }
    }

cleanup:
    free(buffer);
    if (destination_fd >= 0)
    {
        int close_result = sceIoClose(destination_fd);
        if (result >= 0 && close_result < 0)
        {
            result = close_result;
        }
    }
    if (source_fd >= 0)
    {
        int close_result = sceIoClose(source_fd);
        if (result >= 0 && close_result < 0)
        {
            result = close_result;
        }
    }
    if (result < 0)
    {
        (void)remove_if_exists(destination);
    }
    return result;
}

static int replace_file(const char *source, const char *destination)
{
    char temporary[256];
    char previous[256];
    int temporary_length;
    int previous_length;
    int had_previous;
    int result;

    temporary_length = snprintf(temporary, sizeof(temporary), "%s.tmp", destination);
    previous_length = snprintf(previous, sizeof(previous), "%s.vitals-old", destination);
    if (temporary_length < 0 || (size_t)temporary_length >= sizeof(temporary) ||
        previous_length < 0 || (size_t)previous_length >= sizeof(previous))
    {
        return -1;
    }

    (void)remove_if_exists(temporary);
    (void)remove_if_exists(previous);
    result = copy_file(source, temporary);
    if (result < 0)
    {
        return result;
    }

    had_previous = path_exists(destination);
    if (had_previous)
    {
        result = sceIoRename(destination, previous);
        if (result < 0)
        {
            (void)remove_if_exists(temporary);
            return result;
        }
    }

    result = sceIoRename(temporary, destination);
    if (result < 0)
    {
        if (had_previous)
        {
            (void)sceIoRename(previous, destination);
        }
        (void)remove_if_exists(temporary);
        return result;
    }

    if (had_previous)
    {
        result = remove_if_exists(previous);
    }
    return result;
}

static int read_file(const char *path, char **data, SceSize *size)
{
    SceUID descriptor;
    SceOff file_size;
    char *buffer;
    SceSize total = 0;
    int result = 0;

    if (data == NULL || size == NULL)
    {
        return -1;
    }
    *data = NULL;
    *size = 0;

    descriptor = sceIoOpen(path, SCE_O_RDONLY, 0);
    if (descriptor < 0)
    {
        return descriptor;
    }
    file_size = sceIoLseek(descriptor, 0, SCE_SEEK_END);
    if (file_size < 0 || file_size > CONFIG_MAX_SIZE ||
        sceIoLseek(descriptor, 0, SCE_SEEK_SET) < 0)
    {
        result = file_size < 0 ? (int)file_size : -1;
        (void)sceIoClose(descriptor);
        return result;
    }

    buffer = malloc((size_t)file_size + 1);
    if (buffer == NULL)
    {
        (void)sceIoClose(descriptor);
        return -1;
    }

    while (total < (SceSize)file_size)
    {
        SceSSize read_size = sceIoRead(
            descriptor,
            buffer + total,
            (SceSize)file_size - total);
        if (read_size < 0)
        {
            result = (int)read_size;
            break;
        }
        if (read_size == 0)
        {
            result = -1;
            break;
        }
        total += (SceSize)read_size;
    }

    if (sceIoClose(descriptor) < 0 && result >= 0)
    {
        result = -1;
    }
    if (result < 0)
    {
        free(buffer);
        return result;
    }

    buffer[total] = '\0';
    *data = buffer;
    *size = total;
    return 0;
}

static int plugin_configured(void)
{
    char *config = NULL;
    SceSize config_size = 0;
    int configured = 0;

    if (read_file("ur0:tai/config.txt", &config, &config_size) >= 0)
    {
        configured = vitals_config_has_plugin(config, config_size, "*KERNEL", vitals_plugin_path);
    }
    free(config);
    return configured;
}

static VitalsPlacement install_placement = VITALS_PLACEMENT_KEEP;
/* The libssl build an install puts in place; the defaults (Lite, classic) until set */
static VitalsCrypto install_crypto;

void vitals_install_set_crypto(VitalsCrypto crypto)
{
    install_crypto = crypto;
}

/* The app's copy of libssl for that debug level and crypto: app0:libssl<suffix>.suprx for the
 * release level, app0:debug/<level>/libssl<suffix>.suprx for the others */
static void libssl_source(int level, VitalsCrypto crypto, char *path, size_t size)
{
    if (level == 0)
        (void)snprintf(path, size, "app0:libssl%s.suprx", vitals_crypto_suffix(crypto));
    else
        (void)snprintf(path, size, "app0:debug/%d/libssl%s.suprx", level, vitals_crypto_suffix(crypto));
}

void vitals_install_set_placement(VitalsPlacement placement)
{
    install_placement = placement;
}

/* The placement a config's place stands for; negative when it doesn't list the plugin */
static int placement_of(VitalsConfigPlace place)
{
    switch (place)
    {
    case VITALS_CONFIG_BLOCK:
        return VITALS_PLACEMENT_BLOCK;
    case VITALS_CONFIG_FIRST:
        return VITALS_PLACEMENT_FIRST;
    case VITALS_CONFIG_LAST:
        return VITALS_PLACEMENT_LAST;
    case VITALS_CONFIG_ELSEWHERE:
        return VITALS_PLACEMENT_KEEP;
    case VITALS_CONFIG_NOT_LISTED:
        break;
    }
    return -1;
}

static VitalsConfigPlace config_place(const char *config, SceSize size)
{
    return vitals_config_plugin_place(config, size, vitals_config_block, "*KERNEL", vitals_plugin_path);
}

int vitals_install_placement(void)
{
    char *config = NULL;
    SceSize config_size = 0;
    int result = read_file("ur0:tai/config.txt", &config, &config_size);
    if (result >= 0)
        result = placement_of(config_place(config, config_size));
    free(config);
    return result;
}

/* config without vitals' entries: its block, then its line wherever it is; *bare is allocated,
 * and NUL-terminated */
static int without_vitals(const char *config, SceSize size, char **bare, size_t *bare_size)
{
    char *rest = malloc((size_t)size + 1), *kept = malloc((size_t)size + 1);
    if (rest == NULL || kept == NULL)
    {
        free(rest);
        free(kept);
        return -1;
    }
    const char *match = strstr(config, vitals_config_block);
    size_t rest_size = 0;
    for (size_t i = 0; i < size; ++i)
    {
        if (match != NULL && config + i == match)
            i += sizeof(vitals_config_block) - 2;
        else
            rest[rest_size++] = config[i];
    }
    rest[rest_size] = '\0';
    (void)vitals_config_remove_plugin(rest, rest_size, vitals_plugin_name, kept, bare_size, NULL, NULL);
    free(rest);
    *bare = kept;
    return 0;
}

static int install_plugin_config(void)
{
    static const char config_path[] = "ur0:tai/config.txt";
    static const char backup_path[] = "ur0:tai/config_previtals.txt";
    static const char temporary_path[] = "ur0:tai/config_vitals.tmp";
    char *config = NULL, *bare = NULL, *placed = NULL;
    SceSize config_size = 0;
    size_t bare_size = 0, placed_size = 0;
    SceUID descriptor;
    int result;

    result = read_file(config_path, &config, &config_size);
    if (result < 0)
    {
        return result;
    }
    /* Already where it was asked for, or listed and to be left where it is: nothing to change */
    VitalsConfigPlace place = config_place(config, config_size);
    VitalsPlacement wanted = install_placement;
    if (place != VITALS_CONFIG_NOT_LISTED &&
        (wanted == VITALS_PLACEMENT_KEEP || placement_of(place) == (int)wanted))
    {
        free(config);
        return 0;
    }
    /* Otherwise the plugin goes to its new place, from wherever it was */
    if (without_vitals(config, config_size, &bare, &bare_size) < 0)
    {
        free(config);
        return -1;
    }
    free(config);
    const char *first = vitals_config_block, *second = bare;
    SceSize first_size = (SceSize)(sizeof(vitals_config_block) - 1), second_size = (SceSize)bare_size;
    if (wanted == VITALS_PLACEMENT_FIRST || wanted == VITALS_PLACEMENT_LAST)
    {
        placed = malloc(bare_size + sizeof(vitals_plugin_path) + 5);
        if (placed == NULL)
        {
            free(bare);
            return -1;
        }
        if (vitals_config_insert_plugin(bare, bare_size, "*KERNEL", vitals_plugin_path,
                                        wanted == VITALS_PLACEMENT_LAST, placed, &placed_size) == 0)
        {
            printf(wanted == VITALS_PLACEMENT_FIRST ? "Listing vitals first among the kernel plugins... \n"
                                                     : "Listing vitals last among the kernel plugins... \n");
            first = placed;
            first_size = (SceSize)placed_size;
            second = "";
            second_size = 0;
        }
        else
            printf("config.txt has no *KERNEL section to add vitals to, so it gets its own block.\n");
    }

    (void)remove_if_exists(temporary_path);
    descriptor = sceIoOpen(
        temporary_path,
        SCE_O_WRONLY | SCE_O_TRUNC | SCE_O_CREAT,
        0777);
    if (descriptor < 0)
    {
        free(bare);
        free(placed);
        return descriptor;
    }

    result = write_all(descriptor, first, first_size);
    if (result >= 0)
    {
        result = write_all(descriptor, second, second_size);
    }
    if (sceIoClose(descriptor) < 0 && result >= 0)
    {
        result = -1;
    }
    free(bare);
    free(placed);
    if (result < 0)
    {
        (void)remove_if_exists(temporary_path);
        return result;
    }

    result = remove_if_exists(backup_path);
    if (result < 0)
    {
        (void)remove_if_exists(temporary_path);
        return result;
    }
    result = sceIoRename(config_path, backup_path);
    if (result < 0)
    {
        (void)remove_if_exists(temporary_path);
        return result;
    }
    result = sceIoRename(temporary_path, config_path);
    if (result < 0)
    {
        (void)sceIoRename(backup_path, config_path);
        (void)remove_if_exists(temporary_path);
    }
    return result;
}

/* Replaces ur0:tai/config.txt with first followed by second, through a temporary file and a
 * rollback copy, so an interrupted write never leaves a broken config behind */
static int write_config(const char *first, SceSize first_size, const char *second, SceSize second_size)
{
    static const char config_path[] = "ur0:tai/config.txt";
    static const char temporary_path[] = "ur0:tai/config_vitals.tmp";
    static const char rollback_path[] = "ur0:tai/config_vitals-remove.old";
    SceUID descriptor;
    int result;

    (void)remove_if_exists(temporary_path);
    (void)remove_if_exists(rollback_path);
    descriptor = sceIoOpen(
        temporary_path,
        SCE_O_WRONLY | SCE_O_TRUNC | SCE_O_CREAT,
        0777);
    if (descriptor < 0)
    {
        return descriptor;
    }

    result = write_all(descriptor, first, first_size);
    if (result >= 0)
    {
        result = write_all(descriptor, second, second_size);
    }
    if (sceIoClose(descriptor) < 0 && result >= 0)
    {
        result = -1;
    }
    if (result < 0)
    {
        (void)remove_if_exists(temporary_path);
        return result;
    }

    result = sceIoRename(config_path, rollback_path);
    if (result < 0)
    {
        (void)remove_if_exists(temporary_path);
        return result;
    }
    result = sceIoRename(temporary_path, config_path);
    if (result < 0)
    {
        (void)sceIoRename(rollback_path, config_path);
        (void)remove_if_exists(temporary_path);
        return result;
    }
    return remove_if_exists(rollback_path);
}

static int remove_config_block(const char *block, SceSize block_size)
{
    static const char config_path[] = "ur0:tai/config.txt";
    char *config = NULL;
    char *match;
    SceSize config_size = 0;
    SceSize before_size;
    SceSize after_offset;
    int result;

    if (!path_exists(config_path))
    {
        return 0;
    }
    result = read_file(config_path, &config, &config_size);
    if (result < 0)
    {
        return result;
    }
    match = strstr(config, block);
    if (match == NULL)
    {
        free(config);
        return 0;
    }

    before_size = (SceSize)(match - config);
    after_offset = before_size + block_size;
    result = write_config(config, before_size, config + after_offset, config_size - after_offset);
    free(config);
    return result;
}

static int uninstall_plugin_config(void)
{
    static const char config_path[] = "ur0:tai/config.txt";
    char *config = NULL, *kept = NULL;
    SceSize config_size = 0;
    size_t kept_size = 0;

    /* vitals' own block goes whole, comment included */
    int result = remove_config_block(vitals_config_block, (SceSize)(sizeof(vitals_config_block) - 1));
    if (result < 0 || !path_exists(config_path))
        return result;
    /* Then the plugin's line wherever the user moved it, keeping the sections around it */
    result = read_file(config_path, &config, &config_size);
    if (result < 0)
        return result;
    kept = malloc((size_t)config_size + 1);
    if (kept == NULL)
    {
        free(config);
        return -1;
    }
    if (vitals_config_remove_plugin(config, config_size, vitals_plugin_name, kept, &kept_size, NULL, NULL) > 0)
        result = write_config(kept, (SceSize)kept_size, "", 0);
    free(kept);
    free(config);
    return result;
}

/* The project was called tls_fixer before; its plugin must not load next to vitals */
static const char legacy_config_block[] =
    "# TLS_FIXER\n*KERNEL\nur0:tai/tls_fixer.skprx\n\n";
static const char *const legacy_files[] = {
    "ur0:tai/tls_fixer.skprx",
    "ur0:tai/tls_fixer-native/tls_fixer.suprx",
    "vs0:/data/external/tls_fixer/ScePsp2Compat.suprx",
    "vs0:/data/external/tls_fixer/libhttp.suprx",
    "vs0:/data/external/tls_fixer/libssl.suprx",
    "vs0:/data/external/tls_fixer/old_dns_fix.suprx",
    "vs0:/data/external/tls_fixer/np_commerce2.suprx",
    "vs0:/data/external/tls_fixer/native/tls_fixer_http.suprx",
    "vs0:/data/external/tls_fixer/native/tls_fixer.suprx",
};
static const char *const legacy_directories[] = {
    "ur0:tai/tls_fixer-native",
    "vs0:/data/external/tls_fixer/native",
    "vs0:/data/external/tls_fixer",
};

static int legacy_install_present(void)
{
    if (path_exists(legacy_files[0]))
        return 1;
    for (unsigned i = 0; i < sizeof(legacy_directories) / sizeof(legacy_directories[0]); ++i)
        if (path_exists(legacy_directories[i]))
            return 1;
    return 0;
}

static int remove_legacy_install(void)
{
    int result;

    if (!legacy_install_present())
        return 0;
    printf("Removing the old tls_fixer installation... \n");
    /* The boot entry goes first, so a partial cleanup never leaves it pointing at nothing */
    result = remove_config_block(legacy_config_block, (SceSize)(sizeof(legacy_config_block) - 1));
    for (unsigned i = 0; result >= 0 && i < sizeof(legacy_files) / sizeof(legacy_files[0]); ++i)
        result = remove_if_exists(legacy_files[i]);
    /* Best effort: an emptied old directory is harmless if something else still lives there */
    for (unsigned i = 0; result >= 0 && i < sizeof(legacy_directories) / sizeof(legacy_directories[0]); ++i)
        if (path_exists(legacy_directories[i]))
            (void)sceIoRmdir(legacy_directories[i]);
    return result;
}

/* vitals supports 3.60 to 3.74; its kernel plugin and browser provider recognise exactly these
 * firmware versions' modules (../common/include/vitals/firmware_profiles.h) */
static const uint32_t supported_firmware[] = {
    UINT32_C(0x03600000), UINT32_C(0x03610000), UINT32_C(0x03630000), UINT32_C(0x03650000),
    UINT32_C(0x03670000), UINT32_C(0x03680000), UINT32_C(0x03690000), UINT32_C(0x03700000),
    UINT32_C(0x03710000), UINT32_C(0x03720000), UINT32_C(0x03730000), UINT32_C(0x03740000),
};

/* Returns 1 on one of those; otherwise 0, with the detected firmware (or that it couldn't be
 * read) in description */
int vitals_install_firmware_supported(char *description, size_t size)
{
    SceKernelFwInfo firmware;

    memset(&firmware, 0, sizeof(firmware));
    firmware.size = sizeof(firmware);
    if (_vshSblGetSystemSwVersion(&firmware) < 0)
    {
        snprintf(description, size, "unknown (it could not be read)");
        return 0;
    }
    snprintf(description, size, "%.*s", (int)sizeof(firmware.versionString), firmware.versionString);
    for (size_t i = 0; i < sizeof(supported_firmware) / sizeof(supported_firmware[0]); ++i)
    {
        if ((firmware.version & UINT32_C(0xffff0000)) == supported_firmware[i])
            return 1;
    }
    return 0;
}

/* SKGleba's iTLS-Enso, which vitals grew out of
 * Its certificate backup (CA_LIST.cer_old) is kept: it holds what the system had before, which the
 * install puts back */
static const char itls_config_block[] = "# ITLS\n*KERNEL\nur0:tai/itls.skprx\n\n";
#define ITLS_PLUGIN "itls.skprx"
static const char *const itls_files[] = {
    "ur0:tai/itls.skprx",
    "ur0:tai/itls.suprx",
    "vs0:/data/external/itls/ScePsp2Compat.suprx",
    "vs0:/data/external/itls/libhttp.suprx",
    "vs0:/data/external/itls/libssl.suprx",
    "vs0:/data/external/itls/old_dns_fix.suprx",
    "vs0:/data/external/itls/np_commerce2.suprx",
};

static int itls_install_present(void)
{
    for (unsigned i = 0; i < sizeof(itls_files) / sizeof(itls_files[0]); ++i)
        if (path_exists(itls_files[i]))
            return 1;
    return path_exists("vs0:/data/external/itls");
}

static int remove_itls_install(void)
{
    char *config = NULL, *kept = NULL;
    SceSize config_size = 0;
    size_t kept_size = 0, removed = 0;
    int result = 0;

    /* Its own block goes whole, comment included; then its plugin's line wherever else it is,
     * the section around it kept: users often list their other kernel plugins in its block, and
     * a line an earlier install left behind, its files gone, still counts */
    if (path_exists("ur0:tai/config.txt"))
    {
        result = read_file("ur0:tai/config.txt", &config, &config_size);
        if (result < 0)
            return result;
        char *block = strstr(config, itls_config_block);
        if (block != NULL)
        {
            const size_t block_size = sizeof(itls_config_block) - 1;
            memmove(block, block + block_size, config_size - (SceSize)(block - config) - block_size + 1);
            config_size -= (SceSize)block_size;
            removed = 1;
        }
        kept = malloc((size_t)config_size + 1);
        if (kept == NULL)
        {
            free(config);
            return -1;
        }
        if (vitals_config_remove_plugin(config, config_size, ITLS_PLUGIN, kept, &kept_size, NULL, NULL) != 0)
            removed = 1;
        free(config);
    }
    if (removed == 0 && !itls_install_present())
    {
        free(kept);
        return 0;
    }
    printf("Removing iTLS-Enso, which cannot run alongside vitals... \n");
    /* The boot entry goes first, so a partial cleanup never leaves it pointing at nothing */
    if (removed != 0)
        result = write_config(kept, (SceSize)kept_size, "", 0);
    free(kept);
    for (unsigned i = 0; result >= 0 && i < sizeof(itls_files) / sizeof(itls_files[0]); ++i)
        result = remove_if_exists(itls_files[i]);
    /* Best effort: an emptied directory is harmless if something else still lives there */
    if (result >= 0 && path_exists("vs0:/data/external/itls"))
        (void)sceIoRmdir("vs0:/data/external/itls");
    return result;
}

/* Reiko Asakura's reAuth, which also hooks the module loader for libhttp
 * It has no installer: its kernel plugin is listed by hand in config.txt, under any path */
#define REAUTH_PLUGIN "reAuth.skprx"
#define REAUTH_MAX_PATHS 4
static const char *const reauth_files[] = {
    "ur0:data/reAuth/reAuth.suprx",
    "ur0:data/reAuth/libhttp.suprx",
    "ur0:data/reAuth/libssl.suprx",
};

typedef struct ReauthPaths
{
    char paths[REAUTH_MAX_PATHS][256];
    unsigned count;
} ReauthPaths;

static void remember_reauth_path(void *context, const char *path, size_t length)
{
    ReauthPaths *found = context;
    if (found->count < REAUTH_MAX_PATHS && length < sizeof(found->paths[0]))
    {
        memcpy(found->paths[found->count], path, length);
        found->paths[found->count][length] = '\0';
        ++found->count;
    }
}

static int remove_reauth_install(void)
{
    char *config = NULL, *kept = NULL;
    SceSize config_size = 0;
    size_t kept_size = 0;
    ReauthPaths found = {0};
    int result = 0;

    if (path_exists("ur0:tai/config.txt"))
    {
        result = read_file("ur0:tai/config.txt", &config, &config_size);
        if (result < 0)
            return result;
        kept = malloc((size_t)config_size + 1);
        if (kept == NULL)
        {
            free(config);
            return -1;
        }
        if (vitals_config_remove_plugin(config, config_size, REAUTH_PLUGIN, kept, &kept_size,
                                        remember_reauth_path, &found) == 0)
        {
            free(kept);
            kept = NULL;
        }
        free(config);
    }
    if (kept == NULL && !path_exists("ur0:data/reAuth") && !path_exists("ur0:tai/" REAUTH_PLUGIN))
        return 0;

    printf("Removing reAuth... \n");
    /* The boot entry goes first, so a partial cleanup never leaves it pointing at nothing */
    if (kept != NULL)
    {
        result = write_config(kept, (SceSize)kept_size, "", 0);
        free(kept);
    }
    for (unsigned i = 0; result >= 0 && i < found.count; ++i)
        result = remove_if_exists(found.paths[i]);
    if (result >= 0)
        result = remove_if_exists("ur0:tai/" REAUTH_PLUGIN);
    for (unsigned i = 0; result >= 0 && i < sizeof(reauth_files) / sizeof(reauth_files[0]); ++i)
        result = remove_if_exists(reauth_files[i]);
    /* Best effort: an emptied directory is harmless if something else still lives there */
    if (result >= 0 && path_exists("ur0:data/reAuth"))
        (void)sceIoRmdir("ur0:data/reAuth");
    return result;
}

static int install_plugin(int requested_state)
{
    int result;
    int had_previous = path_exists("ur0:tai/vitals.skprx");
    int removing = requested_state == 1;

    if (removing)
    {
        printf("Removing the vitals plugin... \n");
        result = uninstall_plugin_config();
        if (result < 0)
        {
            return result;
        }
        return remove_if_exists("ur0:tai/vitals.skprx");
    }

    printf("Installing the vitals plugin... \n");
    result = replace_file("app0:vitals.skprx", "ur0:tai/vitals.skprx");
    if (result < 0)
    {
        return result;
    }
    (void)remove_if_exists("ux0:tai/config_previtals.txt");
    result = install_plugin_config();
    if (result < 0 && !had_previous)
    {
        (void)remove_if_exists("ur0:tai/vitals.skprx");
    }
    return result;
}

static int install_browser_provider(int requested_state)
{
    int result = remove_if_exists("vs0:/data/external/webcore/ScePsp2Compat.supr0");
    int removing = requested_state == 1;

    if (result < 0)
        return result;
    if (removing)
    {
        printf("Removing the browser's TLS 1.3 module... \n");
        return remove_if_exists(new_modules[MODULE_BROWSER_PROVIDER]);
    }

    printf("Installing the browser's TLS 1.3 module... \n");
    result = make_system_directory();
    if (result >= 0)
        result = replace_file("app0:vitals.suprx", new_modules[MODULE_BROWSER_PROVIDER]);
    return result;
}

static int install_http_modules(int requested_state)
{
    int result;
    int removing = requested_state == 1;

    result = remove_if_exists("vs0:sys/external/libhttp.supr0");
    if (result < 0)
    {
        return result;
    }
    if (removing)
    {
        printf("Removing the vitals HTTP, SSL, and TLS 1.3 modules... \n");
        /* What the install recorded goes with the modules, so system/ can go too */
        result = remove_if_exists(VITALS_INSTALLED);
        if (result >= 0)
            result = remove_if_exists(new_modules[MODULE_OLD_HTTP_PROVIDER]);
        if (result >= 0)
        {
            result = remove_if_exists(new_modules[MODULE_OLD_REAUTH]);
        }
        if (result >= 0)
        {
            result = remove_if_exists(new_modules[MODULE_LIBHTTP]);
        }
        if (result >= 0)
        {
            result = remove_if_exists(new_modules[MODULE_LIBSSL]);
        }
        if (result >= 0)
            result = remove_old_layout();
        if (result >= 0 && path_exists(VITALS_SYSTEM_DIRECTORY))
            (void)sceIoRmdir(VITALS_SYSTEM_DIRECTORY);
        /* The app's log, as the PS3's uninstall; its folder goes only when empty */
        if (result >= 0)
            (void)remove_if_exists(VITALS_APP_LOG);
        if (result >= 0 && path_exists(VITALS_LOGS_DIRECTORY))
            (void)sceIoRmdir(VITALS_LOGS_DIRECTORY);
        /* The reports are the user's: their folder goes only when empty */
        if (result >= 0 && path_exists(VITALS_REPORTS_DIRECTORY))
            (void)sceIoRmdir(VITALS_REPORTS_DIRECTORY);
    }
    else
    {
        printf("Installing the vitals HTTP, SSL, and TLS 1.3 modules... \n");
        /* Earlier versions' provider and PSN redirect, which vitals-http replaces, and the modules
         * where earlier versions kept them */
        result = remove_if_exists(new_modules[MODULE_OLD_HTTP_PROVIDER]);
        if (result >= 0)
            result = remove_if_exists(new_modules[MODULE_OLD_REAUTH]);
        if (result >= 0)
            result = remove_old_layout();
        if (result >= 0)
            result = make_system_directory();
        if (result >= 0)
            vitals_move_earlier_reports(g_note);
        if (result >= 0)
        {
            result = replace_file("app0:libhttp.suprx", new_modules[MODULE_LIBHTTP]);
        }
        if (result >= 0)
        {
            char source[64];
            libssl_source(0, install_crypto, source, sizeof(source));
            result = replace_file(source, new_modules[MODULE_LIBSSL]);
        }
        /* A starter host redirect list; an existing one is the user's and is never replaced */
        if (result >= 0 && !path_exists(redirect_list))
        {
            (void)sceIoMkdir("ux0:data/vitals", 0777);
            if (copy_file("app0:redirects.txt", redirect_list) < 0)
                printf("Could not create %s; host redirects stay off.\n", redirect_list);
        }
        /* The same for the DNS rules, which apply to every lookup, not only the HTTP library's */
        if (result >= 0 && !path_exists(dns_list))
        {
            (void)sceIoMkdir("ux0:data/vitals", 0777);
            if (copy_file("app0:dns.txt", dns_list) < 0)
                printf("Could not create %s; DNS rules stay off.\n", dns_list);
        }
    }
    return result;
}

/* The system's own store. Earlier versions wrote vitals' bundle over it, keeping what was there before
 * as CA_LIST.cer_old (as iTLS-Enso did); vitals' store is its own now, and the system's is never
 * written again */
#define SYSTEM_CERTIFICATE_STORE "vs0:/data/external/cert/CA_LIST.cer"
#define SYSTEM_CERTIFICATE_BACKUP SYSTEM_CERTIFICATE_STORE "_old"

/* What was on the system before is put back from CA_LIST.cer_old, as it is (Sony's or the user's
 * own), on every install, update and uninstall: 0 when there is no backup or it is back */
static int restore_system_certificates(void)
{
    static const char rollback_path[] = SYSTEM_CERTIFICATE_STORE ".vitals-remove";
    int had_current;
    int result;

    /* What earlier versions left half written */
    (void)remove_if_exists(SYSTEM_CERTIFICATE_STORE ".prepared");
    if (!path_exists(SYSTEM_CERTIFICATE_BACKUP))
        return 0;
    printf("Restoring the system's own CA certs... \n");
    result = remove_if_exists(rollback_path);
    if (result < 0)
        return result;
    had_current = path_exists(SYSTEM_CERTIFICATE_STORE);
    if (had_current)
    {
        result = sceIoRename(SYSTEM_CERTIFICATE_STORE, rollback_path);
        if (result < 0)
            return result;
    }
    result = sceIoRename(SYSTEM_CERTIFICATE_BACKUP, SYSTEM_CERTIFICATE_STORE);
    if (result < 0)
    {
        if (had_current)
            (void)sceIoRename(rollback_path, SYSTEM_CERTIFICATE_STORE);
        return result;
    }
    return had_current ? remove_if_exists(rollback_path) : 0;
}

/* The memory the index is built over: the store's parts, each with its line break, as the kernel
 * plugin reads the store (a part that's missing or empty adds nothing) */
typedef struct
{
    char *parts[VITALS_CA_SAVED_PARTS];
    SceSize sizes[VITALS_CA_SAVED_PARTS];
} StoreParts;

static int store_parts_read(void *context, uint32_t offset, void *buffer, uint32_t size)
{
    const StoreParts *store = context;
    uint32_t copied = 0, start = 0;
    for (int i = 0; i < VITALS_CA_SAVED_PARTS && copied < size; ++i)
    {
        if (store->sizes[i] == 0)
            continue;
        uint32_t end = start + store->sizes[i] + 1u;
        while (copied < size && offset + copied < end)
        {
            uint32_t position = offset + copied - start;
            if (position < store->sizes[i])
            {
                uint32_t want = store->sizes[i] - position;
                if (want > size - copied)
                    want = size - copied;
                memcpy((char *)buffer + copied, store->parts[i] + position, want);
                copied += want;
            }
            else
            {
                ((char *)buffer)[copied++] = '\n';
            }
        }
        start = end;
    }
    return (int)copied;
}

/* The store's index (vitals/ca_store.h), saved for vitals-ssl in every process: made from the three
 * parts as they are on the memory card now (the user's custom-certs.pem may be missing), with their
 * sizes and times, which are taken before and after they're read so that a file changed meanwhile
 * isn't saved. A failure only means each process scans the whole store, as without one */
static void save_store_index(void)
{
    static const char temporary_path[] = VITALS_CA_SAVED_PATH ".prepared";
    static const char *const paths[VITALS_CA_SAVED_PARTS] = {VITALS_CA_SONY_PATH, VITALS_CA_MOZILLA_PATH,
                                                             VITALS_CUSTOM_CERTIFICATES_PATH};
    StoreParts store;
    VitalsCaSavedHeader header;
    VitalsCaIndex index;
    int result = 0;

    printf("Rebuilding the certificates index\n");
    memset(&store, 0, sizeof(store));
    memset(&header, 0, sizeof(header));
    memcpy(header.magic, VITALS_CA_SAVED_MAGIC, sizeof(header.magic));
    header.version = VITALS_CA_SAVED_VERSION;
    for (int i = 0; i < VITALS_CA_SAVED_PARTS && result >= 0; ++i)
    {
        SceIoStat before, after;
        memset(&before, 0, sizeof(before));
        memset(&after, 0, sizeof(after));
        int missing = sceIoGetstat(paths[i], &before) < 0;
        /* Only the user's file may be missing */
        if (missing && i < 2)
            result = -1;
        if (!missing && result >= 0)
            result = read_file(paths[i], &store.parts[i], &store.sizes[i]);
        if (!missing && result >= 0 &&
            (sceIoGetstat(paths[i], &after) < 0 || (uint64_t)before.st_size != store.sizes[i] ||
             (uint64_t)after.st_size != store.sizes[i] ||
             memcmp(&before.st_mtime, &after.st_mtime, sizeof(before.st_mtime)) != 0))
            result = -1;
        if (result < 0)
        {
            printf("The certificates' index wasn't saved: %s can't be read (0x%08X)\n", paths[i],
                   (unsigned int)result);
            break;
        }
        header.sizes[i] = (uint32_t)store.sizes[i];
        if (!missing)
            memcpy(header.mtimes[i], &before.st_mtime, sizeof(header.mtimes[i]));
    }
    if (result >= 0)
    {
        result = vitals_ca_index_build(&index, store_parts_read, &store);
        if (result != 0)
            printf("The certificates' index wasn't saved: 0x%08X\n", (unsigned int)result);
    }
    for (int i = 0; i < VITALS_CA_SAVED_PARTS; ++i)
        free(store.parts[i]);
    if (result != 0)
        return;
    header.count = (uint32_t)index.count;
    (void)remove_if_exists(temporary_path);
    SceUID descriptor = sceIoOpen(temporary_path, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0777);
    result = descriptor < 0 ? descriptor : write_all(descriptor, &header, sizeof(header));
    if (result >= 0)
        result = write_all(descriptor, index.entries, (SceSize)(index.count * sizeof(*index.entries)));
    if (descriptor >= 0)
    {
        int close_result = sceIoClose(descriptor);
        if (result >= 0 && close_result < 0)
            result = close_result;
    }
    vitals_ca_index_free(&index);
    if (result >= 0)
        result = replace_file(temporary_path, VITALS_CA_SAVED_PATH);
    (void)remove_if_exists(temporary_path);
    if (result < 0)
        printf("The certificates' index wasn't saved (0x%08X)\n", (unsigned int)result);
}

/* vitals' certificate store (vitals/ca_store.h): Sony's list as the app carries it, then Mozilla's
 * certificates it lacks, which a certificate update rewrites; the kernel reads the user's
 * custom-certs.pem after them as it is, so it's never written here, but it's in the index saved
 * after them, which the update saves again even when it can't download Mozilla's */
static int install_certificates(int requested_state)
{
    static const char temporary_path[] = VITALS_CA_MOZILLA_PATH ".prepared";
    int result;
    int removing = requested_state == 1;

    result = restore_system_certificates();
    if (result < 0)
        return result;
    /* The saved index is left as it is until the parts are written: one that no longer matches them
     * isn't read (vitals_ca_saved_read) */
    (void)remove_if_exists(VITALS_CA_SAVED_PATH ".prepared");
    /* Where an earlier build kept the store in one file */
    (void)remove_if_exists(VITALS_CA_COMBINED_PATH ".prepared");
    result = remove_if_exists(VITALS_CA_COMBINED_PATH);
    if (result < 0)
        return result;
    if (removing)
    {
        printf("Removing vitals CA certs... \n");
        (void)remove_if_exists(temporary_path);
        (void)remove_if_exists(VITALS_CA_SAVED_PATH);
        result = remove_if_exists(VITALS_CA_MOZILLA_PATH);
        if (result >= 0)
            result = remove_if_exists(VITALS_CA_SONY_PATH);
        /* The modules went first, so the folder is empty now */
        if (result >= 0 && path_exists(VITALS_SYSTEM_DIRECTORY))
            (void)sceIoRmdir(VITALS_SYSTEM_DIRECTORY);
        return result;
    }

    /* Sony's list and Mozilla's bundle as the app carries them */
    char *sony = NULL, *mozilla = NULL;
    SceSize sony_size = 0, mozilla_size = 0;
    result = read_file("app0:sony-certs.pem", &sony, &sony_size);
    if (result >= 0)
        result = read_file("app0:mozilla-certs.pem", &mozilla, &mozilla_size);
    if (result < 0)
    {
        printf("Can't read the certificates the app carries (0x%08X)\n", (unsigned int)result);
        free(sony);
        free(mozilla);
        return result;
    }
    /* curl's bundle when the network is there, checked and without Sony's (ca_update.h); an update
     * that can't have it changes nothing, while an install takes the bundle the app carries */
    VitalsCaBundle bundle;
    int prepared = -1;
    if (vitals_install_network_ready())
        prepared = vitals_ca_download(mozilla, mozilla_size, "vitals/" VITALS_VERSION " (PS Vita)", app_log_download, sony,
                                      sony_size, &bundle, g_note);
    else
        printf("No network connection\n");
    if (prepared < 0 && g_updating_certificates)
    {
        printf("The certificates weren't changed\n");
        free(sony);
        free(mozilla);
        /* The index is saved again all the same, for an edited custom-certs.pem */
        save_store_index();
        return -1;
    }
    if (prepared < 0)
    {
        printf("Using the certificates the app carries\n");
        prepared = vitals_ca_prepare(mozilla, mozilla_size, sony, sony_size, &bundle, g_note);
    }
    free(mozilla);
    if (prepared < 0)
    {
        free(sony);
        return -1;
    }
    result = make_system_directory();
    /* Sony's, as the app carries it */
    if (result >= 0)
        result = replace_file("app0:sony-certs.pem", VITALS_CA_SONY_PATH);
    SceUID descriptor = -1;
    if (result >= 0)
    {
        (void)remove_if_exists(temporary_path);
        descriptor = sceIoOpen(temporary_path, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0777);
        result = descriptor < 0 ? descriptor : write_all(descriptor, bundle.data, (SceSize)bundle.size);
    }
    if (descriptor >= 0)
    {
        int close_result = sceIoClose(descriptor);
        if (result >= 0 && close_result < 0)
            result = close_result;
    }
    /* Mozilla's is replaced whole: the old one stays until the new one is complete */
    if (result >= 0)
        result = replace_file(temporary_path, VITALS_CA_MOZILLA_PATH);
    (void)remove_if_exists(temporary_path);
    vitals_ca_free(&bundle);
    free(sony);
    if (result >= 0)
        save_store_index();
    return result;
}

static int apply_component(void *context, unsigned component, int removing)
{
    (void)context;
    switch (component)
    {
    case VITALS_COMPONENT_COORDINATOR:
        return install_plugin(removing);
    case VITALS_COMPONENT_BROWSER:
        return install_browser_provider(removing);
    case VITALS_COMPONENT_SYSTEM:
        return install_http_modules(removing);
    case VITALS_COMPONENT_CERTIFICATES:
        return install_certificates(removing);
    default:
        return -1;
    }
}

int vitals_install_old_layout(void)
{
    for (size_t i = 0; i < sizeof(old_layout) / sizeof(old_layout[0]); ++i)
        if (path_exists(old_layout[i]))
            return 1;
    /* The system's certificate store still vitals' bundle, its own kept aside; or vitals' store in
     * one file, as an earlier build kept it */
    return path_exists(SYSTEM_CERTIFICATE_BACKUP) || path_exists(VITALS_CA_COMBINED_PATH);
}

int vitals_install_complete(void)
{
    /* vitals counts as installed when its plugin, every module and the certificates are in place */
    return !path_exists("vs0:sys/external/libhttp.supr0") &&
           !path_exists("vs0:/data/external/webcore/ScePsp2Compat.supr0") &&
           path_exists("ur0:tai/vitals.skprx") && plugin_configured() &&
           path_exists(new_modules[MODULE_BROWSER_PROVIDER]) &&
           path_exists(new_modules[MODULE_LIBHTTP]) && !vitals_install_old_layout() &&
           path_exists(new_modules[MODULE_LIBSSL]) && !path_exists(new_modules[MODULE_OLD_HTTP_PROVIDER]) &&
           !path_exists(new_modules[MODULE_OLD_REAUTH]) && path_exists(VITALS_CA_SONY_PATH) &&
           path_exists(VITALS_CA_MOZILLA_PATH);
}

/* 1 when the two files hold the same bytes, 0 when they differ, negative when either cannot be
 * read */
static int same_contents(const char *first_path, const char *second_path)
{
    char *first = NULL, *second = NULL;
    SceSize first_size = 0, second_size = 0;
    int result = read_file(first_path, &first, &first_size);

    if (result >= 0)
    {
        result = read_file(second_path, &second, &second_size);
    }
    if (result >= 0)
    {
        result = first_size == second_size && memcmp(first, second, first_size) == 0;
    }
    free(first);
    free(second);
    return result;
}

/* The modules each debug level is built into; the app carries the release ones at the top of
 * app0: and the others in app0:debug/<level>/ (libssl's, one per crypto: libssl_source) */
enum
{
    DEBUG_LIBHTTP,
    DEBUG_BROWSER_PROVIDER,
    DEBUG_PLUGIN,
    DEBUG_MODULE_COUNT
};
static const char *const debug_files[DEBUG_MODULE_COUNT] = {
    [DEBUG_LIBHTTP] = "libhttp.suprx",
    [DEBUG_BROWSER_PROVIDER] = "vitals.suprx",
    [DEBUG_PLUGIN] = "vitals.skprx",
};

static void debug_source(int level, unsigned module, char *path, size_t size)
{
    if (level == 0)
        (void)snprintf(path, size, "app0:%s", debug_files[module]);
    else
        (void)snprintf(path, size, "app0:debug/%d/%s", level, debug_files[module]);
}

int vitals_install_plugin_current(void)
{
    char source[64];

    /* The plugin and the modules are always installed together, so the kernel plugin alone
     * tells whether the installed vitals is the one this app carries, at whichever debug level */
    for (int level = 0; level < VITALS_DEBUG_LEVEL_COUNT; ++level)
    {
        debug_source(level, DEBUG_PLUGIN, source, sizeof(source));
        int same = same_contents(vitals_plugin_path, source);
        /* An unreadable installed plugin (or the app's release copy) is an error, as before */
        if (same == 1 || (same < 0 && level == 0))
            return same;
    }
    return 0;
}

int vitals_install_debug_level(void)
{
    /* As on the PS3: the marker the install, or the last debug output change, wrote in flags/ */
    return vitals_debug_read();
}

int vitals_install_debug_modules(int level, VitalsCrypto crypto, VitalsNote note)
{
    char source[64];
    int result;

    if (level < 0 || level >= VITALS_DEBUG_LEVEL_COUNT)
        return -1;
    g_note = note;
    /* Every build switched is in ux0:data/vitals/system or ur0:tai: vs0 isn't touched */
    printf("Installing the %s modules... \n", level == 0 ? "release" : "debug");
    debug_source(level, DEBUG_LIBHTTP, source, sizeof(source));
    result = replace_file(source, new_modules[MODULE_LIBHTTP]);
    if (result >= 0)
    {
        libssl_source(level, crypto, source, sizeof(source));
        result = replace_file(source, new_modules[MODULE_LIBSSL]);
    }
    if (result >= 0)
    {
        debug_source(level, DEBUG_BROWSER_PROVIDER, source, sizeof(source));
        result = replace_file(source, new_modules[MODULE_BROWSER_PROVIDER]);
    }
    /* The kernel plugin's own debug output (every DNS query); it is loaded at boot, so this one
     * applies after a reboot */
    if (result >= 0)
    {
        debug_source(level, DEBUG_PLUGIN, source, sizeof(source));
        result = replace_file(source, vitals_plugin_path);
    }
    if (result >= 0)
        result = vitals_debug_write(level);
    if (result >= 0)
        result = vitals_crypto_write(crypto);
    g_note = NULL;
    return result;
}

int vitals_install_plugin_version(char *version, size_t size)
{
    unsigned major, minor;
    int result = vitals_module_version("ur0:tai/vitals.skprx", &major, &minor);

    if (result >= 0)
    {
        (void)snprintf(version, size, "%u.%u", major, minor);
    }
    return result;
}

int vitals_install_apply(enum VitalsOption option, int removing, VitalsNote note)
{
    uint8_t mount_data[0x100] = {0};
    VitalsInstallPlan plan;
    int result;

    g_note = note;
    g_updating_certificates = option == VITALS_OPTION_CERTIFICATES && !removing;
    (void)vshIoUmount(0x300, 0, 0, 0);
    (void)vshIoUmount(0x300, 1, 0, 0);
    result = _vshIoMount(0x300, 0, 2, mount_data);
    if (result >= 0)
        result = remove_legacy_install();
    /* iTLS-Enso hooks the same module loader, so it must not stay installed next to vitals */
    if (result >= 0 && option == VITALS_OPTION_FULL && !removing)
        result = remove_itls_install();
    /* reAuth's redirect is built into vitals, and both would take over the same libhttp loads */
    if (result >= 0 && option == VITALS_OPTION_FULL && !removing)
        result = remove_reauth_install();
    if (result >= 0)
        result = vitals_plan_option(option, removing, &plan);
    if (result >= 0)
        result = vitals_execute_plan(&plan, apply_component, NULL);
    /* An install puts the release modules in place, with libssl of the chosen crypto:
     * installed.txt records the release, the level's marker in flags/ goes and the crypto's are
     * written, as on the PS3; an uninstall takes the markers away too */
    if (result >= 0 && option == VITALS_OPTION_FULL && !removing)
        result = vitals_installed_write() < 0 || vitals_debug_write(0) < 0 ? -1 : vitals_crypto_write(install_crypto);
    if (result >= 0 && option == VITALS_OPTION_FULL && removing)
    {
        (void)vitals_debug_write(0);
        (void)vitals_crypto_write((VitalsCrypto){0, 0});
    }
    g_note = NULL;
    g_updating_certificates = 0;
    return result;
}

long vitals_install_module_memory(VitalsModule module, int debug_level, VitalsCrypto crypto)
{
    char path[64];

    if (debug_level < 0 || debug_level >= VITALS_DEBUG_LEVEL_COUNT)
        return -1;
    if (module == VITALS_MODULE_LIBSSL)
        libssl_source(debug_level, crypto, path, sizeof(path));
    else
        debug_source(debug_level, DEBUG_LIBHTTP, path, sizeof(path));
    /* The table names the builds as app0: has them, without "app0:" */
    return vitals_module_memory_find(app_module_memory, sizeof(app_module_memory) / sizeof(app_module_memory[0]),
                                     path + strlen("app0:"));
}

long vitals_install_sony_module_memory(VitalsModule module)
{
    /* vs0:sys/external's libssl.suprx and libhttp.suprx, the same on every firmware vitals supports,
     * as the app measured them on a Vita (to the KB) */
    return module == VITALS_MODULE_LIBSSL ? 418L * 1024 : 118L * 1024;
}
