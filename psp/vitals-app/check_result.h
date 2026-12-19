#ifndef VITALS_PSP_CHECK_RESULT_H
#define VITALS_PSP_CHECK_RESULT_H

/* What a PSP request records besides the shared CheckResult's fields (shared/app/model.h):
 * sceHttpsGetSslError's error and detail after a TLS failure (0x80431075) */
#define CHECK_RESULT_CONSOLE \
	int ssl_error; \
	unsigned ssl_detail;

#endif
