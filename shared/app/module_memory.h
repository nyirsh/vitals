#ifndef VITALS_APP_MODULE_MEMORY_H
#define VITALS_APP_MODULE_MEMORY_H

#include <stddef.h>

/* How much memory each of the app's module builds takes once loaded: the sum of its loaded segments'
 * sizes in memory, which the build measures from the modules' headers (shared/tools/module_memory.py)
 * into a table, app_module_memory[], that each console's installer includes. Sony's modules take
 * the same on every firmware vitals supports: the consoles give theirs as numbers */
typedef struct {
	const char *name; /* as the app names the build: "libssl-pq-debug1.sprx", "debug/1/libssl.suprx" */
	unsigned long memory;
} VitalsModuleMemory;

/* name's size in list, or -1 when it isn't there */
long vitals_module_memory_find(const VitalsModuleMemory *list, size_t count, const char *name);

#endif
