/* snprintf and vsnprintf on newlib's integer-only formatter (vsniprintf), which a module's link
 * takes before libc.a's: newlib's own carry floating point (dtoa, mprec and libgcc's soft float),
 * which nothing in vitals' modules prints. Some 30 KiB of each, which a game pays for in its memory */

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>

int vsnprintf(char *buffer, size_t size, const char *format, va_list arguments)
{
    return vsniprintf(buffer, size, format, arguments);
}

int snprintf(char *buffer, size_t size, const char *format, ...)
{
    va_list arguments;
    va_start(arguments, format);
    int result = vsniprintf(buffer, size, format, arguments);
    va_end(arguments);
    return result;
}
