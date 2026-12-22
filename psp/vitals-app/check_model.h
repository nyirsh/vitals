#ifndef VITALS_PSP_CHECK_MODEL_H
#define VITALS_PSP_CHECK_MODEL_H

#include "check_judge.h"

/* The PSP's judgements of the connection test's requests (check_model.c), for libhttp's errors, as
 * the Vita's (whose libhttp grew out of the PSP's): 0x80431075 a TLS failure, whose
 * sceHttpsGetSslError says which, 0x80431068 a timeout, 0x804360xx the resolver */

/* libhttp's error with libssl's error and detail, in words */
const char *check_error_name(int error, int ssl_error, unsigned detail);
/* 1 when a request ran out of time, which the test makes again (http.c) */
int check_timed_out(int error);

#endif
