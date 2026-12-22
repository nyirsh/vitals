#ifndef VITALS_APP_CHECK_HTTP_H
#define VITALS_APP_CHECK_HTTP_H

#include "check_run.h"
#include "http.h"

/* The connection test's requests where the console's http.c makes them (the PS3's and the PSP's:
 * check_http.c, with http_get and its retries). The Vita's check.c has its own. */

/* The run's protocol, fetch and stopped (CheckBackend), and the test's reset and cancel
 * (CheckConsole) */
void check_http_protocol(unsigned test, char *body, CheckResult *result);
int check_http_fetch(const char *url, int status_only, char *body, size_t *length, char *reached, size_t reached_size,
                     CheckResult *result);
int check_http_stopped(void);
void check_http_reset(void);
void check_http_cancel(void);

/* ---- what the console gives it ---- */

/* check.c's: what an http_get did, into the test's result */
void check_copy_result(CheckResult *result, const HttpResult *http);
/* check_model.c's: 1 when a request ran out of time, which http_get makes again */
int check_timed_out(int error);

#endif
