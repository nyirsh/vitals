/* The PSP's part of the shared app (console.h), in this test build: what the system is, the
 * debug output's level, the network for the connection test, where the app's files are. Install,
 * Uninstall and the certificates' update say they aren't here yet */

#include "console.h"

#include "http.h"
#include "installed.h"
#include "platform.h"
#include "psp_app.h"
#include "vitals_paths.h"

#include <pspkernel.h>
#include <pspsdk.h>
#include <stdio.h>
#include <string.h>

static char app_folder[256] = "ms0:/PSP/GAME/vitals";

void psp_app_set_source(const char *eboot)
{
	const char *slash = strrchr(eboot, '/');
	if (slash != NULL && (size_t)(slash - eboot) < sizeof(app_folder))
		snprintf(app_folder, sizeof(app_folder), "%.*s", (int)(slash - eboot), eboot);
}

/* sceKernelDevkitVersion: 0x06060110 for 6.61 */
static unsigned firmware(void)
{
	return (unsigned)sceKernelDevkitVersion();
}

const char *console_system_text(void)
{
	static char text[32];
	unsigned version = firmware();
	snprintf(text, sizeof(text), "%u.%u%u", version >> 24, (version >> 16) & 255, (version >> 8) & 255);
	return text;
}

int console_supported(void)
{
	return (firmware() & 0xffffff00u) == 0x06060100u;
}

int console_unsupported_allowed(void)
{
	return 0;
}

static const ConsoleWords words = {
    .name = "PSP",
    .made_for = "6.61 with ARK-5",
    .install_description = "Not in this test build yet: the modules go in over FTP for now",
};

const ConsoleWords *console_words(void)
{
	return &words;
}

/* ---- vitals on the console ---- */

/* The boot plugin in vitals' folder, however it got there */
int vitals_install_detect(void)
{
	return platform_file_exists(VITALS_BOOT_PLUGIN);
}

int vitals_install_read(char *version, size_t size, int *debug_level)
{
	*debug_level = vitals_debug_read();
	if (vitals_installed_read(version, size) == 0)
		return 0;
	/* Put in by hand: the test build's modules */
	snprintf(version, size, "test");
	return vitals_install_detect() ? 0 : -1;
}

static int not_yet(VitalsNote note)
{
	note("Not in this test build yet.");
	note("Copy vitals_boot.prx and libhttp.prx to " VITALS_DIRECTORY " over FTP,");
	note("and add vitals_boot.prx to SEPLUGINS/PLUGINS.TXT.");
	return -1;
}

int vitals_install_run(int debug_level, VitalsNote note)
{
	(void)debug_level;
	return not_yet(note);
}

int vitals_uninstall_run(VitalsNote note)
{
	return not_yet(note);
}

int vitals_install_set_debug_level(int debug_level, VitalsNote note)
{
	(void)platform_make_folder(VITALS_DIRECTORY);
	if (vitals_debug_write(debug_level) < 0) {
		note("The debug output's level couldn't be written.");
		return -1;
	}
	note(debug_level == 0 ? "Debug output off." : "Debug output on: logs in " VITALS_LOGS_DIRECTORY);
	return 0;
}

int vitals_update_certificates(VitalsNote note)
{
	note("Not in this test build yet: the PSP's app has no downloads.");
	return -1;
}

void vitals_certificates_date(char *text, size_t size, int *stale)
{
	if (size != 0)
		text[0] = '\0';
	*stale = 0;
}

/* Back to the XMB: this test build changes nothing a reboot would apply */
void vitals_reboot(void)
{
	sceKernelExitGame();
}

/* ---- the switches: none yet ---- */

unsigned console_switch_count(void)
{
	return 0;
}

const ConsoleSwitch *console_switch(unsigned index)
{
	(void)index;
	return NULL;
}

static const ConsoleSwitchState log_states[] = {
    {"File", "Debug output goes to " VITALS_LOGS_DIRECTORY, CONSOLE_TONE_USUAL, 0},
};
static const ConsoleSwitch log_switch = {"Logs", {NULL, NULL, NULL}, log_states, 1};

const ConsoleSwitch *console_log_switch(void)
{
	return &log_switch;
}

int console_flag_exists(const char *path)
{
	return platform_file_exists(path);
}

int console_flag_set(const char *path, int present)
{
	if (!present)
		return platform_remove_file(path) == 0 || !platform_file_exists(path) ? 0 : -1;
	(void)platform_make_folder(VITALS_DIRECTORY);
	(void)platform_make_folder(VITALS_FLAGS_DIRECTORY);
	return platform_write_file(path, "", 0);
}

/* ---- the network ---- */

int console_network_start(int (*stop)(void))
{
	return http_network_wait(stop);
}

/* No Mbed TLS in the app yet */
int console_crypto_start(void)
{
	return -1;
}

/* ---- the rest ---- */

void console_app_file(const char *name, char *path, size_t size)
{
	snprintf(path, size, "%s/%s", app_folder, name);
}

void console_close(void)
{
	http_close();
}
