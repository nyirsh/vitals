#ifndef PSP_STUB_H
#define PSP_STUB_H
/* The PSP calls the browser's logic uses, for its tests on the host (../test_browser.c) */
#include <stdint.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int SceUID;
typedef int64_t SceOff;
typedef struct {
	uint32_t state[4];
	uint64_t length;
	unsigned char buffer[64];
} SceKernelUtilsMd5Context;
int sceKernelUtilsMd5Digest(u8 *data, u32 size, u8 *digest);
int sceKernelUtilsMd5BlockInit(SceKernelUtilsMd5Context *context);
int sceKernelUtilsMd5BlockUpdate(SceKernelUtilsMd5Context *context, u8 *data, u32 size);
int sceKernelUtilsMd5BlockResult(SceKernelUtilsMd5Context *context, u8 *digest);
u32 sceKernelGetSystemTimeLow(void);
SceUID sceKernelCreateSema(const char *name, unsigned int attributes, int initial, int max, void *options);
int sceKernelPollSema(SceUID sema, int count);
int sceKernelSignalSema(SceUID sema, int count);
int sceRtcGetCurrentTick(u64 *tick);
typedef struct {
	int st_mode;
	unsigned int st_attr;
	SceOff st_size;
} SceIoStat;
#define PSP_SEEK_SET 0
#endif
