# ARK-5's SystemControl, for its KIRK random numbers (crypto_psp.c): sctrlKernelRand by the NID ARK-5
# exports it under (the first 4 bytes of SHA-1 of its name), not pspsdk's stub's
	.set noreorder

#include "pspimport.s"

	IMPORT_START "SystemCtrlForUser",0x40090000
	IMPORT_FUNC "SystemCtrlForUser",0xB364FBB4,sctrlKernelRand
