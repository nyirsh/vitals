/* The one call storage_psp.c makes, for test_storage_psp.c */
#ifndef PSPIOFILEMGR_STUB_H
#define PSPIOFILEMGR_STUB_H
typedef struct {
	int unused;
} SceIoStat;
int sceIoGetstat(const char *path, SceIoStat *status);
#endif
