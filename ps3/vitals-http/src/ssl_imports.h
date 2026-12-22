#ifndef VITALS_HTTP_SSL_IMPORTS_H
#define VITALS_HTTP_SSL_IMPORTS_H

/* The libssl functions vitals' libhttp calls, imported by NID as Sony's libhttp imports Sony's
 * (cellssl_imports.yml, tools/gen_ssl_imports.py): with vitals installed, vitals' libssl answers.
 * Most are in common/ssl_api.h; these are the rest */

#include "ssl_api.h"

void ERR_clear_error(void);
int _cellSslIsInitd(void);
int cellSsl_205B060C(const void *name, uint64_t *mask, int *flag);
int cellSsl_68D3409E(const void *name, char *buffer, size_t size, size_t *required, uint64_t mask);
int cellSsl_CC6A0CB5(uint64_t *mask);

#endif
