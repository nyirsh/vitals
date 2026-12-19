/* vitals on the PSP: the shared app (shared/app/app.c) over the PSP's console_psp.c and
 * platform_psp.c. A test build: its connection test goes through the system's libhttp, which
 * vitals-boot swaps for vitals' */

#include "app.h"
#include "psp_app.h"
#include "vitals/log.h"

#include <pspkernel.h>
#include <psppower.h>

PSP_MODULE_INFO("vitals", PSP_MODULE_USER, 0, 1);
PSP_MAIN_THREAD_ATTR(PSP_THREAD_ATTR_USER | PSP_THREAD_ATTR_VFPU);
PSP_MAIN_THREAD_STACK_SIZE_KB(256);
/* The canvas (2 MB), the glyph cache (some 5 MB), the test's buffers and FreeType, with room to
 * spare; the rest of the user partition (about 10 MB of 24) is left for the net modules, which the
 * utility module loads there, and libhttp's and libssl's pools */
PSP_HEAP_SIZE_KB(12 * 1024);

int main(int argc, char **argv)
{
	if (argc > 0 && argv != NULL && argv[0] != NULL)
		psp_app_set_source(argv[0]);
	scePowerSetClockFrequency(333, 333, 166);
	app_log_start();
	VITALS_LOG("vitals app %s (PSP test build) starting, %s", VITALS_VERSION, argc > 0 && argv != NULL ? argv[0] : "-");
	int exit_code = app_main(0);
	sceKernelExitGame();
	return exit_code;
}
