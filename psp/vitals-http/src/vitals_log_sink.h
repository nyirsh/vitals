#ifndef VITALS_LOG_SINK_H
#define VITALS_LOG_SINK_H
/* Where the PSP's vitals-http logs, for the shared code's VITALS_LOG (vitals/log.h):
 * ms0:/vitals/logs/vitals-http.log, at the level flags/debug.1 or debug.2 sets, read at
 * sceHttpInit (log.c). Built at level 2, so one module serves every level */
void vh_log(int level, const char *format, ...) __attribute__((format(printf, 2, 3)));
#define VITALS_LOG_SINK(format, ...) vh_log(2, format, ##__VA_ARGS__)
#endif
