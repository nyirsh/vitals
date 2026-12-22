/* The PSP's part of the shared app (console.h): what the system is, the network for the connection
 * test, where the app's files are (install_psp.c installs). The certificates' update says it isn't
 * here yet */

#include "console.h"
#include "crypto_platform.h"

#include "http.h"
#include "network_dialog_psp.h"
#include "platform.h"
#include "psp_app.h"
#include "storage_psp.h"
#include "vitals_paths.h"

#include <pspkernel.h>
#include <pspsdk.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char app_folder[256] = "ms0:/PSP/GAME/vitals";

/* The Logs switch's words, with the folder's name */
static char log_meaning[64] = "Debug output goes to " VITALS_LOGS_DIRECTORY;

void psp_app_set_source(const char *eboot)
{
	psp_storage_start(eboot);
	psp_storage_line(log_meaning);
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

/* vitals_install_detect, _read, _run, vitals_uninstall_run and vitals_install_set_builds are
 * install_psp.c's */

/* install_psp.c's, as is vitals_certificates_date */
int vitals_update_certificates(VitalsNote note)
{
	return vitals_install_update_certificates(note);
}

/* Back to the XMB: ARK reads PLUGINS.TXT, and the boot plugin its flags, as each game starts */
void vitals_reboot(void)
{
	sceKernelExitGame();
}

/* ---- the switches ---- */

/* Each one's .off in ms0:/vitals/flags (vitals_paths.h), as on the other consoles: vitals-boot reads
 * tls.off and http.off as it starts, so they apply from the next game. With TLS off, vitals' HTTP
 * does its TLS on Sony's libssl, as on the Vita */
static const ConsoleSwitchState tls_states[] = {
    {"On", "vitals TLS enabled", CONSOLE_TONE_USUAL, 0},
    {"Off", "Sony TLS enabled", CONSOLE_TONE_RED, 1},
};
/* The host redirects are vitals' HTTP's: On (both), Redirects off (redirects.off) and Off (Sony's,
 * which has none: http.off) */
static const ConsoleSwitchState http_states[] = {
    {"On", "vitals HTTP and redirects enabled", CONSOLE_TONE_USUAL, 0},
    {"Redirects off", "vitals HTTP enabled, redirects disabled", CONSOLE_TONE_ORANGE, 2},
    {"Off", "Sony HTTP enabled, no redirects", CONSOLE_TONE_RED, 1},
};
static const ConsoleSwitchState dns_states[] = {
    {"On", "vitals DNS rules enabled", CONSOLE_TONE_USUAL, 0},
    {"Off", "vitals DNS rules disabled", CONSOLE_TONE_RED, 1},
};
/* How TLS sessions are resumed (shared/include/vitals/session_cache.h): Safe, TLS 1.3's with a
 * fresh key exchange, as browsers; Fast also without one, and TLS 1.2's (resumption.fast); Off, none
 * (resumption.off). libssl reads them as a game starts its TLS */
static const ConsoleSwitchState resumption_states[] = {
    {"Safe", "TLS 1.3 sessions resumed with a fresh key exchange", CONSOLE_TONE_USUAL, 0},
    {"Fast", "Also TLS 1.2 sessions, and TLS 1.3 without a key exchange", CONSOLE_TONE_ORANGE, 2},
    {"Off", "No session resumed: every handshake a full one", CONSOLE_TONE_RED, 1},
};
static const ConsoleSwitch switches[] = {
    {"TLS", {VITALS_TLS_OFF, NULL, NULL}, tls_states, 2, CONSOLE_SECTION_SSL},
    {"HTTP", {VITALS_HTTP_OFF, VITALS_REDIRECTS_OFF, NULL}, http_states, 3, CONSOLE_SECTION_HTTP},
    {"DNS rules", {VITALS_DNS_OFF, NULL, NULL}, dns_states, 2, CONSOLE_SECTION_DNS},
    {"Resumption", {VITALS_RESUMPTION_OFF, VITALS_RESUMPTION_FAST, NULL}, resumption_states, 3, CONSOLE_SECTION_SSL},
};

unsigned console_switch_count(void)
{
	return sizeof(switches) / sizeof(switches[0]);
}

const ConsoleSwitch *console_switch(unsigned index)
{
	return &switches[index];
}

static const ConsoleSwitchState log_states[] = {
    {"File", log_meaning, CONSOLE_TONE_USUAL, 0},
};
static const ConsoleSwitch log_switch = {"Logs", {NULL, NULL, NULL}, log_states, 1, NULL};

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

const char *console_network_blocked(void)
{
	return http_wlan_off() && !http_network_online() ? "The WLAN switch is off" : NULL;
}

/* Sony's connection dialog, unless the PSP is online. Where it can't be shown, what needs the network
 * connects by itself (http_network_wait) */
int console_network_ask(void)
{
	static int unavailable;
	if (unavailable || http_network_online())
		return 1;
	/* What failed shows in the test or the update */
	if (http_network_prepare() < 0)
		return 1;
	/* One left half made would be in the dialog's way */
	http_network_drop();
	if (network_dialog_run() == NETWORK_DIALOG_UNAVAILABLE) {
		unavailable = 1;
		return 1;
	}
	return http_network_online();
}

/* Mbed TLS's entropy, time and mutexes, for curl's TLS (../vitals-ssl/src/crypto_psp.c): the app's
 * own, so its downloads work whatever the PSP's libssl is */
int console_crypto_start(void)
{
	return vitals_crypto_platform_init();
}

/* Mbed TLS's allocations, which libssl's build sends to its pool (psa_user_config.h): the app's heap */
void *vitals_crypto_calloc(size_t count, size_t size);
void vitals_crypto_free(void *pointer);

void *vitals_crypto_calloc(size_t count, size_t size)
{
	return calloc(count, size);
}

void vitals_crypto_free(void *pointer)
{
	free(pointer);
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
