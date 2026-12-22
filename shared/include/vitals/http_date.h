#ifndef VITALS_HTTP_DATE_H
#define VITALS_HTTP_DATE_H

#include <stddef.h>

/* An HTTP date in any of its forms (RFC 6265, 5.1.1), as a cookie's Expires has it, in *seconds since
 * 1970 (negative before): 1, or 0 when it can't be read */
int vitals_http_date(const char *text, size_t length, long long *seconds);

#endif
