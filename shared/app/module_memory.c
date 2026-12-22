#include "module_memory.h"

#include <string.h>

long vitals_module_memory_find(const VitalsModuleMemory *list, size_t count, const char *name)
{
	for (size_t i = 0; list != NULL && name != NULL && i < count; ++i)
		if (strcmp(list[i].name, name) == 0)
			return (long)list[i].memory;
	return -1;
}
