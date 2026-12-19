#ifndef VITALS_LOG_SINK_H
#define VITALS_LOG_SINK_H
/* Where the PSP's vitals-ssl logs, for the shared code's VITALS_LOG (vitals/log.h):
 * ms0:/vitals/logs/vitals-ssl.log (../../common/src/log.c), at the level flags/debug.1 or debug.2
 * sets. Built at level 2, so one module serves every level */
#include "vitals_psp.h"
#define VITALS_LOG_SINK(format, ...) vitals_psp_log(2, format, ##__VA_ARGS__)
#endif
