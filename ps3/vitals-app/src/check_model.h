#ifndef VITALS_PS3_CHECK_MODEL_H
#define VITALS_PS3_CHECK_MODEL_H

#include "check_judge.h"

/* The PS3's judgements of the connection test's requests (check_model.c), for libhttp's errors; what
 * every console shares is in model.h, and what the PSP does in check_judge.h */

/* libhttp's error, or the certificate check's first flag, in words */
const char *check_error_name(int error, uint32_t verify_error);
/* 1 when a request ran out of time, which the test makes again (http.c): libhttp's own timeout, or a
 * socket's EAGAIN (35) on send or receive, plain or TLS */
int check_timed_out(int error);

#endif
