/* The PSP's vitals-http log (vh.h): vitals-http.log in vitals' logs folder, while flags/debug.1
 * (calls, connections and failures) or flags/debug.2 (and their details) is there, as the app's
 * Options set them. Each line opened, appended and closed, so a crash leaves the one before it */

#include "vh.h"

#include <pspiofilemgr.h>
#include <pspkernel.h>
#include <stdarg.h>
#include <stdio.h>

#define LOG_FOLDER VH_DIRECTORY "/logs"
#define LOG_PATH LOG_FOLDER "/vitals-http.log"

static int level = -1;

static int exists(const char *path)
{
	SceIoStat status;
	return sceIoGetstat(path, &status) >= 0;
}

void vh_log_start(void)
{
	level = exists(VH_DIRECTORY "/flags/debug.2") ? 2 : exists(VH_DIRECTORY "/flags/debug.1") ? 1 : 0;
	if (level > 0)
		sceIoMkdir(LOG_FOLDER, 0777);
}

void vh_log(int line_level, const char *format, ...)
{
	if (level < 0)
		vh_log_start();
	if (line_level > level)
		return;
	char line[320];
	int used = snprintf(line, sizeof(line), "vitals-http: [%u ms] ", (unsigned)(sceKernelGetSystemTimeWide() / 1000u));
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

int vh_snprintf(char *out, size_t size, const char *format, ...)
{
	va_list arguments;
	va_start(arguments, format);
	int length = vsnprintf(out, size, format, arguments);
	va_end(arguments);
	return length;
}

/* newlib's abort() ends here: a module has no process to end, so the thread that called it */
void _exit(int status)
{
	vh_log(1, "abort (%d)", status);
	sceKernelExitDeleteThread(status);
	for (;;)
		sceKernelSleepThread();
}
