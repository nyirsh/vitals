#ifndef VITALS_MODULE_H
#define VITALS_MODULE_H

/* What vitals' libssl and libhttp each have once, in their spike.c: module_start, the marker the app
 * knows them by (vitals_marker.h), and a stand-in for each function Sony's exports that isn't written.
 * Each stand-in says it was called, with a running count, on the TTY and in
 * /dev_hdd0/vitals/logs/vitals.log, and returns 0: NULL for the ones that return an object, which is
 * what callers check for (a non-zero failure would read as an object and be used), failure for
 * OpenSSL's int ones, and success for the public ones. They're weak: a written function takes its
 * stand-in's place at link time. Before this, VITALS_LOG_PRINTF is the module's log */

#include "vitals_marker.h"
#include <stddef.h>
#include <stdint.h>

#include <sys/prx_module.h>

#include "vitals_log.h"
#include "vitals/log.h"

/* Calls so far: written on every call, so a run also proves the module's data segment can be
 * written once loaded (a console refuses a segment both writable and executable) */
static uint32_t g_calls;

/* In the debug builds only: a release build writes no log (the count goes on all the same) */
static void say(const char *name)
{
#if VITALS_DEBUG < 1
	(void)name;
	++g_calls;
#else
	char count[9];
	vitals_log_hex(++g_calls, count);
	VITALS_LOG("not written yet: call %s of %s", count, name);
#endif
}

#define VITALS_STAND_IN(name)                       \
	int name(void) __attribute__((weak));       \
	int name(void)                              \
	{                                           \
		say(#name);                         \
		return 0;                           \
	}

/* The module's start, and what tells it from Sony's in the app's connection test */
#define VITALS_MODULE_START(module)                             \
	static const char k_marker[] = VITALS_MARKER(module);   \
	int module_start(size_t args, void *argp)               \
	{                                                       \
		VITALS_KEEP_MARKER(k_marker);                   \
		(void)args;                                     \
		(void)argp;                                     \
		say("module_start");                            \
		return SYS_PRX_RESIDENT;                        \
	}

#endif
