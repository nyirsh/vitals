#ifndef VITALS_APP_CHECK_JUDGE_H
#define VITALS_APP_CHECK_JUDGE_H

#include "model.h"

/* The TLS tiles' judgements the PS3 and the PSP share (check_judge.c): one request a tile, with
 * certificate checks on. The Vita's, whose tiles also try without them, are its own check_model.c */

/* A finished request to a protocol endpoint: which state the tile shows */
void check_protocol_judge(unsigned version, CheckResult *result);

/* ---- what the console's check_model.c gives it, for its libhttp's errors ---- */

/* 1 when the request failed before any TLS: the name, the network or the connection */
int check_unreachable(int error);
/* A tile's label for a failure that reached the server: "Cert error", "TLS error" or "Failed" */
const char *check_failure_label(const CheckResult *result);

#endif
