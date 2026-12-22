/* module_memory.c: looking a build up in the table the build makes (shared/tools/module_memory.py,
 * tested in shared/tests/test_module_memory.py) */
#include "module_memory.h"

#include <assert.h>
#include <stdio.h>

int main(void)
{
	static const VitalsModuleMemory list[] = {{"libssl.sprx", 358352ul}, {"libhttp-debug1.sprx", 112000ul}};
	assert(vitals_module_memory_find(list, 2, "libssl.sprx") == 358352);
	assert(vitals_module_memory_find(list, 2, "libhttp-debug1.sprx") == 112000);
	assert(vitals_module_memory_find(list, 2, "libssl-pq.sprx") == -1);
	assert(vitals_module_memory_find(list, 1, "libhttp-debug1.sprx") == -1);
	assert(vitals_module_memory_find(NULL, 0, "libssl.sprx") == -1);
	assert(vitals_module_memory_find(list, 2, NULL) == -1);
	puts("module memory: a build's size from the build's table PASS");
	return 0;
}
