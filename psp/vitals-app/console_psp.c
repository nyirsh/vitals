/* The PSP's part of the shared app (console.h): what the system is, the network for the connection
 * test, where the app's files are (install_psp.c installs). The certificates' update says it isn't
 * here yet */

#include "console.h"

#include "http.h"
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
    .install_description = "Installs vitals: its plugins, libraries, certificates and example lists",
};

const ConsoleWords *console_words(void)
{
	return &words;
}

/* ---- vitals on the console ---- */

/* vitals_install_detect, _read, _run, vitals_uninstall_run and vitals_install_set_debug_level are
 * install_psp.c's */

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

/* Back to the XMB: ARK reads PLUGINS.TXT, and the boot plugin its flags, as each game starts */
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
