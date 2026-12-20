#ifndef VITALS_LOG_SINK_H
#define VITALS_LOG_SINK_H
/* Where the PSP's vitals-http logs, for the shared code's VITALS_LOG (vitals/log.h):
 * ms0:/vitals/logs/vitals-http.log (../../common/src/log.c), at the build's level */
#include "vitals_psp.h"
#define VITALS_LOG_SINK(format, ...) vitals_psp_log(format, ##__VA_ARGS__)
/* Off: compiled away, while what only a line shows still counts as used */
#define VITALS_LOG_OFF(...) do { if (0) VITALS_LOG_SINK(__VA_ARGS__); } while (0)
#endif
