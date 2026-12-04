/* vitals' TLS and HTTP for the XMB itself: the browser, PSN, the Store and trophies use the XMB's own
 * copies of Sony's SSL-C and libhttp, built into vsh.elf, not /dev_flash/sys/external's. Everything in
 * the XMB reaches them through their 114 cellSsl and 201 cellHttp and cellHttpUtil functions (and its
 * libc's bsearch, which lives among them), so vitals' libssl and libhttp are written over them, as one
 * image (xmb_in_place.c says how):
 *
 * 1. Checks, writing nothing: xmb-tls.off and xmb-http.off aren't there, xmb-in-place.pending isn't
 *    either (else the last write never got the XMB to its menu, and it becomes xmb-tls.off), and the
 *    last boot ended properly.
 * 2. On a thread of its own (the system's module loader waits while the boot plugin's module_start
 *    runs, and written from there the XMB never brought its menu up): the XMB hasn't started its SSL
 *    or libhttp, so no object of Sony's ever reaches vitals'; then the image, written
 *    (vitals_xmb_in_place).
 * 3. Once the XMB's menu is up, xmb-in-place.pending goes.
 *
 * It's all in memory: a boot without it is the XMB as Sony made it. Built with VITALS_XMB_DRY_RUN,
 * it does everything but the writing */

#include "vitals/log.h"
#include <stddef.h>
#include <stdint.h>

#include <ppu-lv2.h>

#include "vitals_log.h"
#include "vitals_paths.h"
#include "xmb.h"
#include "xmb_in_place.h"

#ifndef VITALS_DEBUG
#define VITALS_DEBUG 0
#endif

#define XMB_IS_INITD_NID 0x23F0FD4Eu
/* The XMB's cellHttpGetProxy before its cellHttpInit: 0x80710002 (not initialized), as the probe
 * found it; anything else once its libhttp has started */
#define XMB_HTTP_GET_PROXY_NID 0x2A87603Au
#define HTTP_NOT_INITIALIZED ((int)0x80710002)
#define PAF_VIEW_FIND 0xF21655F3u
#define LV2_GET_PID 1
#define LV2_THREAD_EXIT 41
#define LV2_TIMER_USLEEP 141
#define LV2_FS_OPEN 801
/* lv2's debug write of a process's memory: pid, address, size, source (VshFpsCounter's first way) */
#define LV2_DBG_WRITE_PROCESS_MEMORY 905
/* Cobra's PS3MAPI, through syscall 8: a process's memory, written (webMAN MOD's ps3mapi.h) */
#define COBRA_SYSCALL8 8
#define PS3MAPI 0x7777
#define PS3MAPI_SET_PROC_MEM 0x0032
/* What PS3MAPI is given at a time, as VshFpsCounter writes the XMB's code (webMAN MOD's own writes
 * are 256 bytes at most): 2736 bytes in one call answered 0 and wrote nothing */
#define WRITE_PIECE 16u
/* How often the thread looks for the XMB's menu after the write, and for how long (then the marker
 * stays, and the next start leaves the XMB its own code) */
#define MENU_STEP_US 500000u
#define MENU_STEPS 240u

static int file_exists(const char *path)
{
	int fd = -1;
	lv2syscall6(LV2_FS_OPEN, (uint64_t)(uintptr_t)path, 0, (uint64_t)(uintptr_t)&fd, 0, 0, 0);
	if (p1 != 0)
		return 0;
	vitals_log_close(fd);
	return 1;
}

static uint32_t process_id(void)
{
	lv2syscall0(LV2_GET_PID);
	return (uint32_t)p1;
}

static uint32_t word_at(uint32_t address)
{
	return *(volatile const uint32_t *)(uintptr_t)address;
}

/* The process id is read before each call: the lv2syscall macros set r3 and on one by one, so a
 * call among their arguments (process_id() is a syscall itself) overwrote the ones before it, and
 * Cobra was handed the process id as its function (it answered 0, doing nothing) */
static int dbg_write(uint32_t address, const void *data, uint32_t size)
{
	uint64_t pid = process_id();
	lv2syscall4(LV2_DBG_WRITE_PROCESS_MEMORY, pid, address, size, (uint64_t)(uintptr_t)data);
	return (int)p1;
}

static int ps3mapi_write_piece(uint32_t address, const void *data, uint32_t size)
{
	uint64_t pid = process_id();
	lv2syscall6(COBRA_SYSCALL8, PS3MAPI, PS3MAPI_SET_PROC_MEM, pid, address, (uint64_t)(uintptr_t)data, size);
	return (int)p1;
}

static int ps3mapi_write(uint32_t address, const void *data, uint32_t size)
{
	for (uint32_t done = 0; done < size; done += WRITE_PIECE) {
		uint32_t piece = size - done < WRITE_PIECE ? size - done : WRITE_PIECE;
		int rc = ps3mapi_write_piece(address + done, (const uint8_t *)data + done, piece);
		if (rc != 0)
			return rc;
	}
	return 0;
}

/* The XMB's code written, as VshFpsCounter writes it: lv2's debug write, else Cobra's PS3MAPI (the
 * first that answers 0 is used from then on); each one's answer logged the first time */
static int g_writer;

static int write_code(uint32_t address, const void *data, uint32_t size)
{
	if (g_writer == 1)
		return dbg_write(address, data, size);
	if (g_writer == 2)
		return ps3mapi_write(address, data, size);
	int rc = dbg_write(address, data, size);
	VITALS_VERBOSE("xmb: lv2's debug write answered" " %08X", (unsigned)((uint32_t)rc));
	if (rc == 0) {
		g_writer = 1;
		return 0;
	}
	rc = ps3mapi_write(address, data, size);
	VITALS_VERBOSE("xmb: PS3MAPI's write answered" " %08X", (unsigned)((uint32_t)rc));
	if (rc == 0)
		g_writer = 2;
	return rc;
}

int vitals_xmb_write_code(uint32_t address, const void *data, uint32_t size)
{
	return write_code(address, data, size);
}

static int same_text(const char *a, const char *b)
{
	while (*a != '\0' && *a == *b)
		++a, ++b;
	return *a == *b;
}

/* The descriptor the XMB's export table gives for a library's NID, as webMAN MOD finds it, or 0 */
static uint32_t xmb_export(const char *library, uint32_t nid)
{
	uint32_t table = word_at(0x1008Cu) + 0x984u;
	for (; word_at(table) != 0; table += 4) {
		uint32_t export = word_at(table);
		const char *name = (const char *)(uintptr_t)word_at(export + 0x10);
		if (name == 0 || !same_text(library, name))
			continue;
		uint32_t nids = word_at(export + 0x14), functions = word_at(export + 0x18);
		uint16_t count = *(volatile const uint16_t *)(uintptr_t)(export + 6);
		for (uint32_t i = 0; i < count; ++i)
			if (word_at(nids + 4 * i) == nid)
				return word_at(functions + 4 * i);
	}
	return 0;
}

/* What the thread did, for the popup; XMB_PENDING until it's done */
static volatile int g_state = XMB_NONE, g_http_state = XMB_NONE;

int vitals_xmb_state(void)
{
	return g_state;
}

int vitals_xmb_http_state(void)
{
	return g_http_state;
}

static int http_started(void)
{
	int (*get_proxy)(void *, void *, uint32_t, uint32_t *) =
	    (int (*)(void *, void *, uint32_t, uint32_t *))(uintptr_t)xmb_export("cellHttp", XMB_HTTP_GET_PROXY_NID);
	return get_proxy(NULL, NULL, 0, NULL) != HTTP_NOT_INITIALIZED;
}

int vitals_xmb_unstarted(void)
{
	int (*is_initd)(void) = (int (*)(void))(uintptr_t)xmb_export("cellSsl", XMB_IS_INITD_NID);
	return is_initd() == 0 && !http_started();
}

/* Neither started yet (no object of SSL-C's or libhttp's ever reaches vitals'), then the image */
static int in_place(void)
{
	if (!vitals_xmb_unstarted()) {
		VITALS_LOG("xmb: in place: the XMB has started its SSL or libhttp already: it keeps them this boot");
		return XMB_TOO_LATE;
	}
#ifdef VITALS_XMB_DRY_RUN
	return vitals_xmb_in_place(1);
#else
	return vitals_xmb_in_place(0);
#endif
}

/* Once the XMB's menu is up (paf's View_Find finds its plugin, explore_plugin, as boot.c's
 * notification looks for its icon), xmb-in-place.pending goes: the write got the XMB there */
static void menu_awaited(void)
{
	for (uint32_t step = 0; step < MENU_STEPS; ++step) {
		uint32_t find = xmb_export("paf", PAF_VIEW_FIND);
		if (find != 0 && ((uint32_t(*)(const char *))(uintptr_t)find)("explore_plugin") != 0) {
			vitals_xmb_pending_cleared();
			VITALS_LOG("xmb: in place: the XMB's menu is up; xmb-in-place.pending cleared");
			return;
		}
		lv2syscall1(LV2_TIMER_USLEEP, MENU_STEP_US);
	}
	VITALS_LOG("xmb: in place: no XMB menu 2 minutes after the write: xmb-in-place.pending stays, "
	           "the next start leaves the XMB its own code");
}

static void __attribute__((noreturn)) xmb_thread(void *arg)
{
	(void)arg;
	g_state = g_http_state = in_place();
	if (g_state == XMB_ON)
		menu_awaited();
	lv2syscall1(LV2_THREAD_EXIT, 0);
	__builtin_unreachable();
}

extern int32_t sysThreadCreate(uint32_t *thread, void (*entry)(void *), void *arg, int32_t priority, uint64_t stack,
                               uint64_t flags, char *name);

int vitals_xmb_start(int cut_short)
{
	/* The last write over the XMB's code never got it to its menu: that marker is xmb-tls.off now */
	(void)vitals_xmb_pending_found();
	/* xmb.off, an earlier build's, counts as xmb-tls.off until an install renames it */
	if (file_exists(VITALS_XMB_TLS_OFF) || file_exists(VITALS_XMB_OLD_OFF)) {
		VITALS_LOG("xmb: xmb-tls.off is there: the XMB keeps its own SSL and libhttp");
		/* Why the XMB's HTTP is Sony's, unless Options turned that off too */
		g_http_state = file_exists(VITALS_XMB_HTTP_OFF) ? XMB_OFF : XMB_NEEDS_TLS;
		return g_state = XMB_OFF;
	}
	if (cut_short) {
		VITALS_LOG("xmb: the last boot didn't end properly: the XMB keeps its own SSL and libhttp this boot");
		g_http_state = XMB_LEFT_OUT;
		return XMB_LEFT_OUT;
	}
	/* One image for both: the XMB's HTTP can't stay Sony's while its SSL is vitals'. The dry run
	 * writes nothing, so it runs anyway */
	if (file_exists(VITALS_XMB_HTTP_OFF)) {
#ifdef VITALS_XMB_DRY_RUN
		VITALS_LOG("xmb: in place: xmb-http.off is there; a dry run, so it runs anyway");
#else
		VITALS_LOG("xmb: in place: xmb-http.off is there: the XMB keeps its own SSL and libhttp");
		g_http_state = XMB_OFF;
		return g_state = XMB_OFF;
#endif
	}
	g_state = g_http_state = XMB_PENDING;
	uint32_t thread = 0;
	int32_t rc = sysThreadCreate(&thread, xmb_thread, 0, 1000, 0x10000, 0, (char *)"vitals_xmb");
	if (rc != 0) {
		VITALS_LOG("xmb: no thread:" " %08X", (unsigned)((uint32_t)rc));
		g_http_state = XMB_NONE;
		return g_state = XMB_FAILED;
	}
	return XMB_PENDING;
}
