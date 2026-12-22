/* libssl's start, and a stand-in for every function Sony's exports, which the written ones (core.c,
 * connection.c, certificate.c, public.c) take the place of (common/vitals_module.h) */

#define VITALS_LOG_PRINTF vs_log
#include "vitals_module.h"

#define CELLSSL_EXPORT(nid, name) VITALS_STAND_IN(name)
#include "cellssl_exports.h"

VITALS_MODULE_START("libssl")
