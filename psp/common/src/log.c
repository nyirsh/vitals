/* A PSP module's log (vitals_psp.h): <VITALS_LOG_NAME>.log in vitals' logs folder. What it gets is
 * the build's (vitals/log.h's VITALS_DEBUG: make DEBUG=<level>), as on the other consoles; the app
 * puts the level's build in place. Each line opened, appended and closed, so a crash leaves the one
 * before it */

#include "vitals_psp.h"
#include "vitals/log.h"
#include "vitals/path.h"
#include "vitals/storage.h"

#include <pspiofilemgr.h>
#include <pspkernel.h>
#include <stdarg.h>
#include <stdio.h>

#ifndef VITALS_LOG_NAME
#define VITALS_LOG_NAME "vitals"
#endif

#define LOG_FOLDER VITALS_DIRECTORY "/logs"
#define LOG_PATH LOG_FOLDER "/" VITALS_LOG_NAME ".log"

static int g_folder_made;

void vitals_psp_log(const char *format, ...)
{
    char path[VITALS_STORAGE_PATH_MAX];
    if (!g_folder_made) {
        sceIoMkdir(vitals_psp_path(LOG_FOLDER, path, sizeof(path)), 0777);
        g_folder_made = 1;
    }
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
    SceUID fd = sceIoOpen(vitals_psp_path(LOG_PATH, path, sizeof(path)), PSP_O_WRONLY | PSP_O_CREAT | PSP_O_APPEND, 0777);
    if (fd >= 0) {
        sceIoWrite(fd, line, (SceSize)used);
        sceIoClose(fd);
    }
}

/* newlib's abort() ends here: a module has no process to end, so the thread that called it */
void _exit(int status)
{
    VITALS_LOG("abort (%d)", status);
    sceKernelExitDeleteThread(status);
    for (;;)
        sceKernelSleepThread();
}
