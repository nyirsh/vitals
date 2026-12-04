/* What a TLS handshake's public-key steps cost on the PS3 (../../../../shared/tests/crypto-timing),
 * with Mbed TLS built as vitals' libssl builds it: to weigh session resumption. Its lines go to
 * /dev_hdd0/vitals-timing/vitals-timing.txt, ending with "done", and to the console's output (RPCS3's log) */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <sys/process.h>
#include <sys/sys_time.h>

#include <cell/cell_fs.h>
#include <cell/sysmodule.h>

#include <psa/crypto.h>

#include "crypto_platform.h"
#include "timing.h"

SYS_PROCESS_PARAM(1001, 0x10000);

/* In a folder of its own, as the burst's: the drive's root isn't writable for it, so nothing was
 * written there */
#define FOLDER "/dev_hdd0/vitals-timing"
#define OUT FOLDER "/vitals-timing.txt"

static int g_out = -1;

static void line(const char *text)
{
	printf("timing: %s\n", text);
	if (g_out >= 0) {
		uint64_t written = 0;
		cellFsWrite(g_out, text, strlen(text), &written);
		cellFsWrite(g_out, "\n", 1, &written);
	}
}

static uint64_t now(void)
{
	return (uint64_t)sys_time_get_system_time();
}

int main(void)
{
	cellSysmoduleLoadModule(CELL_SYSMODULE_FS);
	cellFsMkdir(FOLDER, 0777);
	if (cellFsOpen(OUT, CELL_FS_O_WRONLY | CELL_FS_O_CREAT | CELL_FS_O_TRUNC, &g_out, NULL, 0) != CELL_FS_SUCCEEDED)
		g_out = -1;
	line("start");
	if (vitals_crypto_platform_init() != 0 || psa_crypto_init() != PSA_SUCCESS) {
		line("Mbed TLS didn't start");
	} else {
		int failed = vitals_crypto_timing(now, line);
		line(failed == 0 ? "done" : "done, with failures");
	}
	if (g_out >= 0)
		cellFsClose(g_out);
	return 0;
}
