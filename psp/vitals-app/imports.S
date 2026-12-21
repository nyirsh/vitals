# vitals' libhttp's own (VitalsHttp, vitals-http's exports.exp): the URL a request went to, the
# redirect list applied, for the connection test's redirects. Under Sony's libhttp the import isn't
# linked, and the call answers 0x8002013A
	.set noreorder

#include "pspimport.s"

	IMPORT_START "VitalsHttp",0x00090011
	IMPORT_FUNC "VitalsHttp",0x55DDAFBB,vitalsHttpGetUrl
