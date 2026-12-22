#ifndef VITALS_LOG_SINK_H
#define VITALS_LOG_SINK_H
/* The tests' log: stderr */
#include <stdio.h>
#define VITALS_LOG_SINK(format, ...) fprintf(stderr, format "\n", ##__VA_ARGS__)
#define VITALS_LOG_OFF(...) do { if (0) VITALS_LOG_SINK(__VA_ARGS__); } while (0)
#endif
