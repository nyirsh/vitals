# vitals' libhttp's own (VitalsHttp, vitals-http's exports.exp): the URL a request went to, the
# redirect list applied, for the connection test's redirects. Under Sony's libhttp the import isn't
# linked, and the call answers 0x8002013A
	.set noreorder

#include "pspimport.s"

	IMPORT_START "VitalsHttp",0x00090011
	IMPORT_FUNC "VitalsHttp",0x55DDAFBB,vitalsHttpGetUrl

# vitals' libssl's own (VitalsSsl, vitals-ssl's exports.exp), for telling it from Sony's: under
# Sony's the import isn't linked and the call answers 0x8002013A
	IMPORT_START "VitalsSsl",0x00090011
	IMPORT_FUNC "VitalsSsl",0xE0613333,vitalsSslTlsErrorIsMemory


# ARK-5's SystemControl, for Mbed TLS's entropy (crypto_psp.c, vitals-ssl's): its KIRK random numbers
	IMPORT_START "SystemCtrlForUser",0x40090000
	IMPORT_FUNC "SystemCtrlForUser",0xB364FBB4,sctrlKernelRand
