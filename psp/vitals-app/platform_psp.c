/* The PSP under the shared app (platform.h): the screen, the pad, the time, the threads and the
 * HOME button's exit. The app draws at 960x544 (the Vita's size, where its text sizes stay readable),
 * which platform_present halves into the 480x272 screen */

#include "platform.h"
#include "psp_app.h"

#include <pspctrl.h>
#include <pspdisplay.h>
#include <pspge.h>
#include <pspkernel.h>
#include <psputility.h>
#include <stdlib.h>
#include <string.h>

#define CANVAS_WIDTH 960
#define CANVAS_HEIGHT 544
#define SCREEN_WIDTH 480
#define SCREEN_HEIGHT 272
/* The frame buffer's rows are 512 pixels apart */
#define SCREEN_STRIDE 512

/* ---- the HOME button: the system asks through the exit callback ---- */

static volatile int exit_requested;

static int exit_callback(int argument1, int argument2, void *common)
{
	(void)argument1, (void)argument2, (void)common;
	exit_requested = 1;
	return 0;
}

/* The callbacks run while this thread sleeps */
static int callback_thread(SceSize length, void *argument)
{
	(void)length, (void)argument;
	int callback = sceKernelCreateCallback("vitals exit", exit_callback, NULL);
	sceKernelRegisterExitCallback(callback);
	sceKernelSleepThreadCB();
	return 0;
}

static void callbacks_start(void)
{
	static int started;
	if (started)
		return;
	int thread = sceKernelCreateThread("vitals callbacks", callback_thread, 0x11, 0x1000, 0, NULL);
	if (thread >= 0)
		sceKernelStartThread(thread, 0, NULL);
	started = 1;
}

int platform_exit_requested(void)
{
	return exit_requested;
}

/* ---- the screen ---- */

static uint32_t *canvas;
/* Two frame buffers in VRAM, uncached: the one shown and the one drawn next */
static uint32_t *frames[2];
static unsigned drawn;

int platform_display_init(void)
{
	callbacks_start();
	canvas = calloc(CANVAS_WIDTH * CANVAS_HEIGHT, sizeof(*canvas));
	if (canvas == NULL)
		return -1;
	uint32_t *vram = (uint32_t *)(0x40000000u | (uintptr_t)sceGeEdramGetAddr());
	frames[0] = vram;
	frames[1] = vram + SCREEN_STRIDE * SCREEN_HEIGHT;
	memset(frames[0], 0, SCREEN_STRIDE * SCREEN_HEIGHT * 4 * 2);
	sceDisplaySetMode(0, SCREEN_WIDTH, SCREEN_HEIGHT);
	sceDisplaySetFrameBuf(frames[0], SCREEN_STRIDE, PSP_DISPLAY_PIXEL_FORMAT_8888, PSP_DISPLAY_SETBUF_NEXTFRAME);
	drawn = 0;
	return 0;
}

uint32_t *platform_canvas(void)
{
	return canvas;
}

void platform_canvas_size(int *width, int *height)
{
	*width = CANVAS_WIDTH;
	*height = CANVAS_HEIGHT;
}

/* Each 2x2 block of the canvas (0xAARRGGBB) averaged into one screen pixel (0xAABBGGRR in memory) */
void platform_present(const uint32_t *pixels)
{
	if (pixels == NULL)
		return;
	uint32_t *frame = frames[drawn ^ 1];
	for (int y = 0; y < SCREEN_HEIGHT; ++y) {
		const uint32_t *top = pixels + (y * 2) * CANVAS_WIDTH, *bottom = top + CANVAS_WIDTH;
		uint32_t *row = frame + y * SCREEN_STRIDE;
		for (int x = 0; x < SCREEN_WIDTH; ++x) {
			uint32_t a = top[x * 2], b = top[x * 2 + 1], c = bottom[x * 2], d = bottom[x * 2 + 1];
			unsigned r = (((a >> 16) & 255) + ((b >> 16) & 255) + ((c >> 16) & 255) + ((d >> 16) & 255) + 2) >> 2;
			unsigned g = (((a >> 8) & 255) + ((b >> 8) & 255) + ((c >> 8) & 255) + ((d >> 8) & 255) + 2) >> 2;
			unsigned bl = ((a & 255) + (b & 255) + (c & 255) + (d & 255) + 2) >> 2;
			row[x] = 0xff000000u | (bl << 16) | (g << 8) | r;
		}
	}
	drawn ^= 1;
	sceDisplayWaitVblankStart();
	sceDisplaySetFrameBuf(frame, SCREEN_STRIDE, PSP_DISPLAY_PIXEL_FORMAT_8888, PSP_DISPLAY_SETBUF_NEXTFRAME);
}

void psp_screen_restore(void)
{
	sceDisplaySetMode(0, SCREEN_WIDTH, SCREEN_HEIGHT);
	platform_present(canvas);
}

/* The frame shown stays on the screen by itself */
void platform_show_again(void)
{
}

void platform_display_close(void)
{
	free(canvas);
	canvas = NULL;
}

/* ---- the pad ---- */

static unsigned last_timestamp;

int platform_pad_init(void)
{
	sceCtrlSetSamplingCycle(0);
	return sceCtrlSetSamplingMode(PSP_CTRL_MODE_ANALOG) < 0 ? -1 : 0;
}

static unsigned buttons_of(unsigned held)
{
	static const struct {
		unsigned psp, app;
	} map[] = {
	    {PSP_CTRL_UP, PAD_UP},         {PSP_CTRL_DOWN, PAD_DOWN},     {PSP_CTRL_LEFT, PAD_LEFT},
	    {PSP_CTRL_RIGHT, PAD_RIGHT},   {PSP_CTRL_CROSS, PAD_CROSS},   {PSP_CTRL_CIRCLE, PAD_CIRCLE},
	    {PSP_CTRL_SQUARE, PAD_SQUARE}, {PSP_CTRL_TRIANGLE, PAD_TRIANGLE}, {PSP_CTRL_START, PAD_START},
	};
	unsigned buttons = 0;
	for (unsigned i = 0; i < sizeof(map) / sizeof(map[0]); ++i)
		if (held & map[i].psp)
			buttons |= map[i].app;
	return buttons;
}

/* The buttons held now, and any held in a sample since the last read, so a short press between two
 * reads isn't lost. The PSP has one stick: it scrolls as the Vita's left one does */
PadState platform_pad_read(void)
{
	PadState state = {0, 128, 128};
	SceCtrlData samples[16];
	int count = sceCtrlPeekBufferPositive(samples, 16);
	if (count <= 0)
		return state;
	unsigned held = 0;
	for (int i = 0; i < count; ++i)
		if (samples[i].TimeStamp - last_timestamp < 0x80000000u && samples[i].TimeStamp != last_timestamp)
			held |= samples[i].Buttons;
	const SceCtrlData *latest = &samples[count - 1];
	held |= latest->Buttons;
	last_timestamp = latest->TimeStamp;
	state.buttons = buttons_of(held);
	state.left_y = latest->Ly;
	return state;
}

/* 0: Circle confirms (as on Japanese consoles), 1: Cross */
int platform_circle_confirms(void)
{
	int swap = 1;
	if (sceUtilityGetSystemParamInt(PSP_SYSTEMPARAM_ID_INT_BUTTON_SWAP, &swap) < 0)
		return 0;
	return swap == 0;
}

/* ---- the time ---- */

void platform_sleep_ms(unsigned ms)
{
	sceKernelDelayThread(ms * 1000u);
}

uint64_t platform_now_ms(void)
{
	return sceKernelGetSystemTimeWide() / 1000u;
}

/* ---- threads and locks ---- */

struct PlatformThread {
	SceUID id;
	void (*run)(void *argument);
	void *argument;
};

static int thread_entry(SceSize length, void *argument)
{
	(void)length;
	PlatformThread *thread = *(PlatformThread **)argument;
	thread->run(thread->argument);
	return 0;
}

PlatformThread *platform_thread_start(const char *name, void (*run)(void *argument), void *argument, size_t stack_size)
{
	PlatformThread *thread = calloc(1, sizeof(*thread));
	if (thread == NULL)
		return NULL;
	thread->run = run;
	thread->argument = argument;
	/* A little under the app's own thread (0x20), which draws and reads the pad */
	thread->id = sceKernelCreateThread(name, thread_entry, 0x22, (SceSize)stack_size, PSP_THREAD_ATTR_USER, NULL);
	if (thread->id < 0 || sceKernelStartThread(thread->id, sizeof(thread), &thread) < 0) {
		if (thread->id >= 0)
			sceKernelDeleteThread(thread->id);
		free(thread);
		return NULL;
	}
	return thread;
}

void platform_thread_join(PlatformThread *thread)
{
	if (thread == NULL)
		return;
	sceKernelWaitThreadEnd(thread->id, NULL);
	sceKernelDeleteThread(thread->id);
	free(thread);
}

struct PlatformMutex {
	SceUID semaphore;
};

PlatformMutex *platform_mutex_create(const char *name)
{
	PlatformMutex *mutex = malloc(sizeof(*mutex));
	if (mutex == NULL)
		return NULL;
	mutex->semaphore = sceKernelCreateSema(name, 0, 1, 1, NULL);
	if (mutex->semaphore < 0) {
		free(mutex);
		return NULL;
	}
	return mutex;
}

void platform_mutex_lock(PlatformMutex *mutex)
{
	sceKernelWaitSema(mutex->semaphore, 1, NULL);
}

void platform_mutex_unlock(PlatformMutex *mutex)
{
	sceKernelSignalSema(mutex->semaphore, 1);
}
