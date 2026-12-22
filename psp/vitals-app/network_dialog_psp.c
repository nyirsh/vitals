/* Sony's network connection dialog (network_dialog_psp.h) */

#include "network_dialog_psp.h"

#include "platform.h"
#include "psp_app.h"

#include "vitals/log.h"

#include <pspdisplay.h>
#include <pspgu.h>
#include <pspkernel.h>
#include <psputility.h>
#include <string.h>

#define SCREEN_WIDTH 480
#define SCREEN_HEIGHT 272
#define SCREEN_STRIDE 512
#define FRAME_SIZE (SCREEN_STRIDE * SCREEN_HEIGHT * 4)
/* The app's background (../../shared/app/ui.c's bg), as the graphics chip orders it */
#define BACKGROUND 0xFF1B1410u
/* How long the dialog has to appear or to close; and to close once the system asked the app to exit,
 * which ends it anyway */
#define PATIENCE_MS 15000u
#define EXIT_PATIENCE_MS 2000u

/* The frame's own drawing, under the dialog's: a clear */
static unsigned int __attribute__((aligned(64))) commands[1024];

static int graphics_start(void)
{
	if (sceGuInit() < 0)
		return -1;
	/* The frame buffers platform_psp.c has, which it draws in again after */
	sceGuStart(GU_DIRECT, commands);
	sceGuDrawBuffer(GU_PSM_8888, (void *)0, SCREEN_STRIDE);
	sceGuDispBuffer(SCREEN_WIDTH, SCREEN_HEIGHT, (void *)FRAME_SIZE, SCREEN_STRIDE);
	sceGuDepthBuffer((void *)(FRAME_SIZE * 2), SCREEN_STRIDE);
	sceGuOffset(2048 - SCREEN_WIDTH / 2, 2048 - SCREEN_HEIGHT / 2);
	sceGuViewport(2048, 2048, SCREEN_WIDTH, SCREEN_HEIGHT);
	sceGuScissor(0, 0, SCREEN_WIDTH, SCREEN_HEIGHT);
	sceGuEnable(GU_SCISSOR_TEST);
	sceGuFinish();
	sceGuSync(GU_SYNC_FINISH, GU_SYNC_WHAT_DONE);
	return 0;
}

static void draw_background(void)
{
	sceGuStart(GU_DIRECT, commands);
	sceGuClearColor(BACKGROUND);
	sceGuClear(GU_COLOR_BUFFER_BIT);
	sceGuFinish();
	sceGuSync(GU_SYNC_FINISH, GU_SYNC_WHAT_DONE);
}

static int setting(int id, int otherwise)
{
	int value;
	return sceUtilityGetSystemParamInt(id, &value) < 0 ? otherwise : value;
}

/* Frame after frame until the dialog has closed: 1 when it was shown */
static int show(void)
{
	int shown = 0, displayed = 0, started = 0, closing = 0;
	unsigned patience = PATIENCE_MS;
	uint64_t since = platform_now_ms();
	for (;;) {
		draw_background();
		int status = sceUtilityNetconfGetStatus();
		if (status < 0 || status == PSP_UTILITY_DIALOG_FINISHED || (started && status == PSP_UTILITY_DIALOG_NONE))
			return shown;
		if (status != PSP_UTILITY_DIALOG_NONE)
			started = 1;
		if (status == PSP_UTILITY_DIALOG_VISIBLE) {
			shown = 1;
			if (platform_exit_requested() && !closing) {
				closing = 1;
				patience = EXIT_PATIENCE_MS;
				since = platform_now_ms();
				sceUtilityNetconfShutdownStart();
			} else
				sceUtilityNetconfUpdate(1);
		} else if (status == PSP_UTILITY_DIALOG_QUIT && !closing) {
			closing = 1;
			since = platform_now_ms();
			sceUtilityNetconfShutdownStart();
		}
		/* Never held here by a dialog that doesn't appear or doesn't close */
		if ((!shown || closing) && platform_now_ms() - since > patience) {
			VITALS_LOG("connection dialog: stuck, status %d", status);
			return shown;
		}
		sceDisplayWaitVblankStart();
		sceGuSwapBuffers();
		if (!displayed) {
			sceGuDisplay(GU_TRUE);
			displayed = 1;
		}
	}
}

NetworkDialogResult network_dialog_run(void)
{
	/* Static: the dialog keeps reading them while it's up */
	static pspUtilityNetconfData data;
	static struct pspUtilityNetconfAdhoc adhoc;
	memset(&data, 0, sizeof(data));
	memset(&adhoc, 0, sizeof(adhoc));
	data.base.size = sizeof(data);
	data.base.language = setting(PSP_SYSTEMPARAM_ID_INT_LANGUAGE, PSP_SYSTEMPARAM_LANGUAGE_ENGLISH);
	data.base.buttonSwap = platform_circle_confirms() ? PSP_UTILITY_ACCEPT_CIRCLE : PSP_UTILITY_ACCEPT_CROSS;
	/* The priorities the SDK's sample gives its threads, over the app's (0x20) */
	data.base.graphicsThread = 0x11;
	data.base.accessThread = 0x13;
	data.base.fontThread = 0x12;
	data.base.soundThread = 0x10;
	data.action = PSP_NETCONF_ACTION_CONNECTAP;
	data.adhocparam = &adhoc;
	if (graphics_start() < 0) {
		VITALS_LOG("connection dialog: no graphics");
		return NETWORK_DIALOG_UNAVAILABLE;
	}
	int rc = sceUtilityNetconfInitStart(&data);
	int shown = rc >= 0 && show();
	sceGuTerm();
	psp_screen_restore();
	VITALS_LOG("connection dialog: 0x%08X, %s, result 0x%08X, user memory free %u", (unsigned)rc,
	           shown ? "shown" : "not shown", (unsigned)data.base.result, (unsigned)sceKernelTotalFreeMemSize());
	return shown ? NETWORK_DIALOG_CLOSED : NETWORK_DIALOG_UNAVAILABLE;
}
