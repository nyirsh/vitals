#ifndef VITALS_USERAGENT_LINE_H
#define VITALS_USERAGENT_LINE_H

#include <stddef.h>

/* useragent.txt's line, as every console's vitals-http takes it: the first line of text that isn't
 * empty or a '#' comment, without the spaces, tabs and '\r' around it, into out (size bytes, with
 * its NUL). Its length, or -1 when there is no such line, or it doesn't fit, or it holds anything
 * but printable ASCII (so the file can't add headers of its own); out is left alone then */
long vitals_useragent_line(const char *text, size_t length, char *out, size_t size);

#endif
