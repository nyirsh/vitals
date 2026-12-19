/* A PSP module's log (vitals_psp.h): <VITALS_LOG_NAME>.log in vitals' logs folder, while
 * flags/debug.1 (calls, connections and failures) or flags/debug.2 (and their details) is there,
 * as the app's Options set them. Each line opened, appended and closed, so a crash leaves the one
 * before it */

#include "vitals_psp.h"
#include "vitals/path.h"

#include <pspiofilemgr.h>
#include <pspkernel.h>
#include <stdarg.h>
#include <stdio.h>

#ifndef VITALS_LOG_NAME
#define VITALS_LOG_NAME "vitals"
#endif

#define LOG_FOLDER VITALS_DIRECTORY "/logs"
#define LOG_PATH LOG_FOLDER "/" VITALS_LOG_NAME ".log"

static int g_level = -1;

static int exists(const char *path)
{
    SceIoStat status;
    return sceIoGetstat(path, &status) >= 0;
}

int vitals_psp_log_level(void)
{
    if (g_level < 0) {
        g_level = exists(VITALS_DIRECTORY "/flags/debug.2") ? 2 : exists(VITALS_DIRECTORY "/flags/debug.1") ? 1 : 0;
        if (g_level > 0)
            sceIoMkdir(LOG_FOLDER, 0777);
    }
    return g_level;
}

void vitals_psp_log(int level, const char *format, ...)
{
    if (level > vitals_psp_log_level())
        return;
    char line[320];
    int used = snprintf(line, sizeof(line), VITALS_LOG_NAME ": [%u ms] ",
                        (unsigned int)(sceKernelGetSystemTimeWide() / 1000u));
    va_list arguments;
    va_start(arguments, format);
    int length = vsnprintf(line + used, sizeof(line) - (size_t)used - 2, format, arguments);
    va_end(arguments);
    if (length < 0)
        length = 0;
    used += length;
    if ((size_t)used > sizeof(line) - 2)
        used = (int)sizeof(line) - 2;
    line[used++] = '\n';
    SceUID fd = sceIoOpen(LOG_PATH, PSP_O_WRONLY | PSP_O_CREAT | PSP_O_APPEND, 0777);
    if (fd >= 0) {
        sceIoWrite(fd, line, (SceSize)used);
        sceIoClose(fd);
    }
}

/* newlib's abort() ends here: a module has no process to end, so the thread that called it */
void _exit(int status)
{
    vitals_psp_log(1, "abort (%d)", status);
    sceKernelExitDeleteThread(status);
    for (;;)
        sceKernelSleepThread();
}
