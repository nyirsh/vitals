/* assert's failure (__assert_func), which libssl's link takes before libc.a's: newlib's prints to
 * stderr through stdio and aborts, and alone pulled in the FILE machinery, fstat, mktime, tzset and
 * sscanf, some 20 KiB. Here it's logged, and the thread that failed it ends, as newlib's abort
 * would end the program */

#include <pspthreadman.h>
#include <stddef.h>

#include "vitals/log.h"

void __assert_func(const char *file, int line, const char *function, const char *expression)
{
    (void)file;
    (void)line;
    (void)function;
    (void)expression;
    VITALS_LOG("assertion failed: %s, %s:%d (%s)", expression, file, line, function != NULL ? function : "-");
    sceKernelExitDeleteThread(-1);
    for (;;)
        sceKernelSleepThread();
}
