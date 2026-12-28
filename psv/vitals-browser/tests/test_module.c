#define _GNU_SOURCE
#include "backend.h"
#include "module_descriptor.h"
#include "webkit_callback.h"
#include <psp2/kernel/sysmem.h>
#include <psp2common/kernel/modulemgr.h>
#include <taihen.h>

#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

int module_start(SceSize, const void *);
int module_stop(SceSize, const void *);

static SceKernelModuleInfo mapped;
/* The build of the engine under test, and where its functions are */
static const BrowserEngine *engine;
const VitalsCurlLayout *vitals_curl;
static size_t function_offset(unsigned int function) { return engine->text.signatures[function].offset; }
static SceKernelModuleInfo webkit_mapped;
static SceKernelMemBlockInfo webkit_userdata_info;
static unsigned char *webkit_text, *webkit_userdata;
static SceUID webkit_lookup_result = 99;
static int webkit_info_result, webkit_userdata_info_result;
static void *webkit_lookup_address;
static int fail_hook = -1, hook_calls, installed, initialized, enabled, destroyed;
static int init_error;
static struct _tai_hook_user references[4];
static size_t offsets[4];

static void expect_callback_rejected(VitalsBrowserContextCallbackValidator validator,
    const void *callback, const void *userdata, unsigned int reason) {
    (void)reason;
    assert(!validator(callback, userdata));
}

int sceKernelGetModuleInfo(SceUID modid, SceKernelModuleInfo *info) {
    assert(info->size == sizeof(*info));
    if (modid == 88) {
        *info = mapped;
        return 0;
    }
    if (modid == 99) {
        *info = webkit_mapped;
        return webkit_info_result;
    }
    return -1;
}

SceUID sceKernelGetModuleIdByAddr(void *address) {
    webkit_lookup_address = address;
    return webkit_lookup_result;
}

int sceKernelGetMemBlockInfoByAddr(void *base, SceKernelMemBlockInfo *info) {
    assert(info->size == sizeof(*info));
    if (base != webkit_userdata) return -1;
    *info = webkit_userdata_info;
    return webkit_userdata_info_result;
}

static void setup_webkit_fixture(void) {
    webkit_text = mmap((void *)(uintptr_t)0x26000000, 0xb00000, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    webkit_userdata = mmap((void *)(uintptr_t)0x27000000, 0x1000, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    assert(webkit_text != MAP_FAILED && webkit_userdata != MAP_FAILED);

    webkit_mapped.size = sizeof(webkit_mapped);
    strcpy(webkit_mapped.module_name, VITALS_WEBKIT_MODULE_NAME);
    webkit_mapped.segments[0] = (SceKernelSegmentInfo){.vaddr = webkit_text,
        .filesz = VITALS_WEBKIT_TEXT_FILESZ, .memsz = VITALS_WEBKIT_TEXT_MEMSZ};
    webkit_mapped.segments[1] = (SceKernelSegmentInfo){.vaddr = webkit_text + 0x1000,
        /* Original filesz from native module info, not the memory dump */
        .filesz = 52788, .memsz = VITALS_WEBKIT_DATA_MEMSZ};
    /* Original module identity is distinct from memory-dump geometry */
    strcpy((char *)webkit_text + 0x85fae8, "SceWebKit");
    webkit_text[0x85fb03] = 6;
    uint32_t webkit_nid = UINT32_C(0xa33a93f7); /* retail 3.65 */
    memcpy(webkit_text + 0x85fb18, &webkit_nid, sizeof(webkit_nid));
    memcpy(webkit_text + VITALS_WEBKIT_CTX_CALLBACK_OFFSET,
        vitals_webkit_ctx_callback_signature, sizeof(vitals_webkit_ctx_callback_signature));
    *(uint32_t *)webkit_userdata = (uint32_t)(uintptr_t)
        (webkit_text + VITALS_WEBKIT_REQUEST_VTABLE_OFFSET);
    webkit_userdata_info = (SceKernelMemBlockInfo){
        .size = sizeof(webkit_userdata_info),
        .mappedBase = webkit_userdata,
        .mappedSize = 0x1000,
        .access = SCE_KERNEL_MEMORY_ACCESS_R | SCE_KERNEL_MEMORY_ACCESS_W
    };
}

static void teardown_webkit_fixture(void) {
    assert(munmap(webkit_text, 0xb00000) == 0);
    assert(munmap(webkit_userdata, 0x1000) == 0);
    webkit_text = NULL;
    webkit_userdata = NULL;
}

static int original_close(void *connection, int index) { assert(connection == NULL && index == 1); return 17; }
static int original_pending(void *connection, int index) { assert(connection == NULL && index == 1); return 23; }
static int original_check(void *connection) { assert(connection == NULL); return 31; }
static int original_connect(void *connection, int index, unsigned char nonblocking, unsigned char *done) {
    assert(connection == NULL && index == 1 && nonblocking == 1);
    *done = 1;
    return 29;
}

int taiHookFunctionOffset(tai_hook_ref_t *reference, int modid, int segment,
    size_t offset, int thumb, const void *function) {
    int attempt = hook_calls++;
    assert(modid == 88 && segment == 0 && thumb == 1 && attempt < 4);
    if (attempt == fail_hook) return -1234;
    references[attempt].func = (void *)function;
    references[attempt].old = offset == function_offset(BROWSER_CLOSE) ? (void *)original_close :
        offset == function_offset(BROWSER_PENDING) ? (void *)original_pending :
        offset == function_offset(BROWSER_CHECK) ? (void *)original_check : (void *)original_connect;
    offsets[attempt] = offset;
    *reference = (uintptr_t)&references[attempt];
    ++installed;
    return attempt + 1;
}

int vitals_browser_init(const VitalsBrowserOps *ops) {
    const void *callback = webkit_text + VITALS_WEBKIT_CTX_CALLBACK_OFFSET + 1;
    uint32_t saved_vtable = *(const uint32_t *)webkit_userdata;
    SceSize saved_size = webkit_userdata_info.mappedSize;
    uint32_t saved_access = webkit_userdata_info.access;
    unsigned char saved_signature = webkit_text[VITALS_WEBKIT_CTX_CALLBACK_OFFSET];
    char saved_name = webkit_mapped.module_name[0];

    assert(ops->timeleft == (void *)((uintptr_t)mapped.segments[0].vaddr + function_offset(BROWSER_TIMELEFT) + 1));
    assert(ops->socket_wait == (void *)((uintptr_t)mapped.segments[0].vaddr + function_offset(BROWSER_SOCKET_WAIT) + 1));
    assert(ops->d2i_x509 == (void *)((uintptr_t)mapped.segments[0].vaddr + function_offset(BROWSER_D2I_X509) + 1));
    assert(ops->x509_free == (void *)((uintptr_t)mapped.segments[0].vaddr + function_offset(BROWSER_X509_FREE) + 1));
    /* libcurl's layout is this build's before the TLS starts */
    assert(vitals_curl != NULL && memcmp(vitals_curl, engine->curl, sizeof(*vitals_curl)) == 0);
    assert(ops->is_default_ctx_callback != NULL);
    assert(strcmp(ops->default_ciphers, VITALS_BROWSER_DEFAULT_CIPHERS) == 0);
    assert(ops->is_default_ctx_callback(callback, webkit_userdata));
    webkit_mapped.segments[1].filesz = 71104;
    expect_callback_rejected(ops->is_default_ctx_callback, callback, webkit_userdata, 6);
    webkit_mapped.segments[1].filesz = 52788;
    assert(webkit_lookup_address == webkit_text + VITALS_WEBKIT_CTX_CALLBACK_OFFSET);
    expect_callback_rejected(ops->is_default_ctx_callback,
        (const unsigned char *)callback + 2, webkit_userdata, 7);
    expect_callback_rejected(ops->is_default_ctx_callback, callback, NULL, 1);
    expect_callback_rejected(ops->is_default_ctx_callback, callback, webkit_userdata + 1, 1);
    webkit_lookup_result = -1;
    expect_callback_rejected(ops->is_default_ctx_callback, callback, webkit_userdata, 2);
    webkit_lookup_result = 99;
    webkit_info_result = -1;
    expect_callback_rejected(ops->is_default_ctx_callback, callback, webkit_userdata, 3);
    webkit_info_result = 0;
    webkit_mapped.module_name[0] ^= 1;
    expect_callback_rejected(ops->is_default_ctx_callback, callback, webkit_userdata, 4);
    webkit_mapped.module_name[0] = saved_name;
    webkit_mapped.segments[1].vaddr = NULL;
    expect_callback_rejected(ops->is_default_ctx_callback, callback, webkit_userdata, 5);
    webkit_mapped.segments[1].vaddr = webkit_text + 0x1000;
    --webkit_mapped.segments[0].filesz;
    expect_callback_rejected(ops->is_default_ctx_callback, callback, webkit_userdata, 6);
    ++webkit_mapped.segments[0].filesz;
    webkit_text[VITALS_WEBKIT_CTX_CALLBACK_OFFSET] ^= 1;
    expect_callback_rejected(ops->is_default_ctx_callback, callback, webkit_userdata, 8);
    webkit_text[VITALS_WEBKIT_CTX_CALLBACK_OFFSET] = saved_signature;
    webkit_userdata_info_result = -1;
    expect_callback_rejected(ops->is_default_ctx_callback, callback, webkit_userdata, 9);
    webkit_userdata_info_result = 0;
    webkit_userdata_info.mappedSize = VITALS_WEBKIT_REQUEST_SIZE - 1;
    expect_callback_rejected(ops->is_default_ctx_callback, callback, webkit_userdata, 10);
    webkit_userdata_info.mappedSize = saved_size;
    webkit_userdata_info.access = SCE_KERNEL_MEMORY_ACCESS_R;
    expect_callback_rejected(ops->is_default_ctx_callback, callback, webkit_userdata, 11);
    webkit_userdata_info.access = saved_access;
    *(uint32_t *)webkit_userdata ^= 4;
    expect_callback_rejected(ops->is_default_ctx_callback, callback, webkit_userdata, 13);
    *(uint32_t *)webkit_userdata = saved_vtable;
    ++initialized;
    return init_error;
}
void vitals_browser_enable(int value) { enabled = value; }
int vitals_browser_destroy(void) { ++destroyed; return 0; }
int vitals_browser_connect(void *c, int i, unsigned char n, unsigned char *d, int *h) {
    (void)c; (void)i; (void)n; (void)d; *h = 0; return 0;
}
int vitals_browser_close(void *c, int i, int *h) { (void)c; (void)i; *h = 0; return 0; }
int vitals_browser_pending(void *c, int i, int *h) { (void)c; (void)i; *h = 0; return 0; }
int vitals_browser_check(void *c, int *h) { (void)c; *h = 0; return 0; }

int main(int argc, char **argv) {
    unsigned char *arena = mmap((void *)(uintptr_t)0x25000000, 0x500000, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    VitalsBrowserStartArgs args = {VITALS_BROWSER_START_MAGIC, VITALS_BROWSER_START_VERSION, 88, 0};
    const void *arg_data = &args;
    SceSize arg_size = sizeof(args);
    const char *scenario;
    int result, expect_gate_failure = 0;
    assert(argc == 3 && arena != MAP_FAILED);
    assert(strtoul(argv[2], NULL, 10) < BROWSER_ENGINE_COUNT);
    engine = &browser_engines[strtoul(argv[2], NULL, 10)];
    setup_webkit_fixture();
    scenario = argv[1];
    mapped.size = sizeof(mapped);
    strcpy(mapped.module_name, "ScePsp2Compat");
    strcpy(mapped.path, "wb0:/vitals/ScePsp2Compat.suprx");
    mapped.segments[0] = (SceKernelSegmentInfo){.vaddr = arena,
        .filesz = engine->text.text_size, .memsz = engine->text_memsz};
    mapped.segments[1] = (SceKernelSegmentInfo){.vaddr = arena + 0x400000,
        .filesz = engine->data_filesz, .memsz = engine->data_memsz};
    for (size_t i = 0; i < engine->text.signature_count; ++i) {
        const VitalsMaskedSignature *signature = &engine->text.signatures[i];
        memcpy(arena + signature->offset, signature->bytes, signature->length);
    }
    if (strncmp(scenario, "hook-", 5) == 0) fail_hook = atoi(scenario + 5);
    if (strcmp(scenario, "bad-args") == 0) {
        args.magic ^= 1; expect_gate_failure = 1;
    }
    if (strcmp(scenario, "bad-buffer") == 0 || strcmp(scenario, "bad-arg-size") == 0) {
        if (strcmp(scenario, "bad-buffer") == 0) arg_data = NULL;
        else --arg_size;
        expect_gate_failure = 1;
    }
    if (strcmp(scenario, "bad-version") == 0) {
        args.version = 99; expect_gate_failure = 1;
    }
    if (strcmp(scenario, "bad-reserved") == 0) {
        args.reserved = 1; expect_gate_failure = 1;
    }
    if (strcmp(scenario, "bad-negative-id") == 0) {
        args.compat_modid = -1; expect_gate_failure = 1;
    }
    if (strcmp(scenario, "bad-id") == 0) {
        args.compat_modid = 87; expect_gate_failure = 1;
    }
    if (strcmp(scenario, "bad-name") == 0) {
        mapped.module_name[0] ^= 1; expect_gate_failure = 1;
    }
    if (strcmp(scenario, "bad-address") == 0) {
        mapped.segments[1].vaddr = NULL; expect_gate_failure = 1;
    }
    if (strcmp(scenario, "bad-size") == 0) {
        --mapped.segments[0].filesz; expect_gate_failure = 1;
    }
    if (strcmp(scenario, "bad-text-memsz") == 0) {
        --mapped.segments[0].memsz; expect_gate_failure = 1;
    }
    if (strcmp(scenario, "bad-data-filesz") == 0) {
        --mapped.segments[1].filesz; expect_gate_failure = 1;
    }
    if (strcmp(scenario, "bad-data-memsz") == 0) {
        --mapped.segments[1].memsz; expect_gate_failure = 1;
    }
    if (strcmp(scenario, "init-fail") == 0)
        init_error = -0x2180;
    if (strncmp(scenario, "bad-site-", 9) == 0) {
        unsigned int site = (unsigned int)strtoul(scenario + 9, NULL, 10);
        assert(site < engine->text.signature_count);
        arena[engine->text.signatures[site].offset] ^= 1;
        expect_gate_failure = 1;
    }
    result = module_start(arg_size, arg_data);
    if (expect_gate_failure) {
        assert(result == SCE_KERNEL_START_FAILED);
        assert(!installed && !initialized && !enabled);
    } else if (init_error) {
        assert(result == SCE_KERNEL_START_FAILED);
        assert(!installed && initialized == 1 && !enabled);
    } else if (fail_hook == 0) {
        assert(result == SCE_KERNEL_START_FAILED);
        assert(!installed && initialized == 1 && destroyed == 1 && !enabled);
    } else {
        assert(result == (fail_hook < 0 ? SCE_KERNEL_START_SUCCESS :
            SCE_KERNEL_START_SUCCESS));
        assert(initialized == 1 && !destroyed);
        assert(installed == (fail_hook < 0 ? 4 : fail_hook));
        assert(enabled == (fail_hook < 0));
        for (int i = 0; i < installed; ++i) {
            if (offsets[i] == function_offset(BROWSER_CONNECT)) {
                unsigned char done = 0;
                int (*function)(void *, int, unsigned char, unsigned char *) = references[i].func;
                assert(function(NULL, 1, 1, &done) == 29 && done);
            } else if (offsets[i] == function_offset(BROWSER_CHECK)) {
                int (*function)(void *) = references[i].func;
                assert(function(NULL) == 31);
            } else {
                int (*function)(void *, int) = references[i].func;
                assert(function(NULL, 1) == (offsets[i] == function_offset(BROWSER_CLOSE) ? 17 : 23));
            }
        }
        assert(module_stop(0, NULL) == SCE_KERNEL_STOP_FAIL);
        assert(module_start(sizeof(args), &args) ==
            SCE_KERNEL_START_FAILED);
    }
    munmap(arena, 0x500000);
    teardown_webkit_fixture();
    printf("browser module: %s, engine %s PASS\n", scenario, argv[2]);
    return 0;
}
