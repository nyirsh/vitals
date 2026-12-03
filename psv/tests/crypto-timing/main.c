/* What a TLS handshake's public-key steps cost on the Vita (../../../shared/tests/crypto-timing),
 * with Mbed TLS built as vitals' libssl builds it: to weigh session resumption. Started by hand from
 * its bubble, "vitals timing"; its lines go to ux0:data/vitals-timing.txt, ending with "done" */

#include <stdarg.h>
#include <stdint.h>
#include <string.h>

#include <psp2/io/fcntl.h>
#include <psp2/kernel/processmgr.h>

#include <psa/crypto.h>

#include "crypto_platform.h"
#include "timing.h"

#define OUT "ux0:data/vitals-timing.txt"

static SceUID g_out = -1;

static void line(const char *text)
{
	if (g_out < 0)
		return;
	sceIoWrite(g_out, text, strlen(text));
	sceIoWrite(g_out, "\n", 1);
}

static uint64_t now(void)
{
	return (uint64_t)sceKernelGetProcessTimeWide();
}

int main(void)
{
	g_out = sceIoOpen(OUT, SCE_O_WRONLY | SCE_O_CREAT | SCE_O_TRUNC, 0666);
	line("start");
	if (vitals_crypto_platform_init() != 0 || psa_crypto_init() != PSA_SUCCESS) {
		line("Mbed TLS didn't start");
	} else {
		int failed = vitals_crypto_timing(now, line);
		line(failed == 0 ? "done" : "done, with failures");
	}
	if (g_out >= 0)
		sceIoClose(g_out);
	sceKernelExitProcess(0);
	return 0;
}
