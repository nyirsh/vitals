/* The storage vitals is on, for libssl and libhttp (vitals_psp.h): the one with the boot plugin that
 * loads them, looked for once, on the first path asked for */

#include "vitals_psp.h"
#include "vitals/storage.h"

#include <pspiofilemgr.h>

static int exists(const char *path)
{
    SceIoStat status;
    return sceIoGetstat(path, &status) >= 0;
}

const char *vitals_psp_path(const char *path, char *buffer, size_t size)
{
    static volatile int known = -1;
    int storage = known;
    if (storage < 0)
        known = storage = vitals_storage_find(exists);
    return vitals_storage_path(path, storage, buffer, size);
}
