#ifndef VITALS_PSP_CHECK_MODEL_H
#define VITALS_PSP_CHECK_MODEL_H

#include "model.h"

/* The PSP's judgements of the connection test's requests (check_model.c), for libhttp's errors, as
 * the Vita's (whose libhttp grew out of the PSP's): 0x80431075 a TLS failure, whose
 * sceHttpsGetSslError says which, 0x80431068 a timeout, 0x804360xx the resolver */

/* A finished request to a protocol endpoint: which state the tile shows */
void check_protocol_judge(unsigned version, CheckResult *result);
/* libhttp's error with libssl's error and detail, in words */
const char *check_error_name(int error, int ssl_error, unsigned detail);
/* 1 when a request ran out of time, which the test makes again (http.c) */
int check_timed_out(int error);
/* 1 when the request failed before any TLS: the name, the network or the connection */
int check_unreachable(int error);

#endif
