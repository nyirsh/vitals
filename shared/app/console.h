#ifndef VITALS_APP_CONSOLE_H
#define VITALS_APP_CONSOLE_H

#include <stddef.h>

/* What each console's app implements for the shared one (app.c): what the system is, vitals'
 * operations on it, its switches, and the words that differ between consoles. The screens, the
 * menus and their logic are shared; this is what's under them. Each console also provides
 * vitals_paths.h (VITALS_REDIRECTS and VITALS_DNS, the lists' places), platform.h's functions and
 * check.h's connection test */

/* Debug output: 0 off, 1 basic, 2 full; each level has its own builds of vitals' modules */
#define VITALS_DEBUG_LEVEL_COUNT 3

/* libssl's build, besides its debug level: Mbed TLS's crypto, Lite (what consoles need, smaller)
 * or Full (all of it, built for speed), and TLS 1.3's key exchange, classic or post-quantum
 * (X25519MLKEM768 offered first). Every console ships each at every debug level; Lite and classic
 * are the defaults, all zero */
typedef struct {
	int full;
	int post_quantum;
} VitalsCrypto;

/* A line of an operation's progress */
typedef void (*VitalsNote)(const char *line);

/* ---- the system ---- */

/* What the console runs, as the header shows it after the app's version ("4.93 CEX, Cobra 8.5") */
const char *console_system_text(void);
/* 1 on a system vitals is made and tested for; elsewhere the app installs nothing */
int console_supported(void);
/* 1 when the user asked to install on an unsupported system anyway (for testers) */
int console_unsupported_allowed(void);

/* The words that differ between consoles */
typedef struct {
	/* The console's name in a sentence: "PS3" */
	const char *name;
	/* What vitals is made for, after "vitals is made for ": "4.93 CEX with Cobra" */
	const char *made_for;
	/* The Install item's description */
	const char *install_description;
} ConsoleWords;

const ConsoleWords *console_words(void);

/* ---- vitals on the console ---- */

/* 1 when vitals is installed */
int vitals_install_detect(void);
/* The installed version ("2.0"), debug level (0 to 2) and libssl build: 0, or -1 when they can't
 * be read */
int vitals_install_read(char *version, size_t size, int *debug_level, VitalsCrypto *crypto);
/* Install (or reinstall, or update) with that debug level and libssl build, or uninstall: 0, or a
 * negative error. The console reboots afterwards for it to apply */
int vitals_install_run(int debug_level, VitalsCrypto crypto, VitalsNote note);
int vitals_uninstall_run(VitalsNote note);
/* Only the builds change: those of the debug level, and libssl's of that crypto */
int vitals_install_set_builds(int debug_level, VitalsCrypto crypto, VitalsNote note);
/* How much memory the app's build of a module takes once loaded, the one an install of that debug
 * level (and, for libssl, crypto) puts in place, and Sony's module (module_memory.h); -1 when it
 * isn't known */
typedef enum { VITALS_MODULE_LIBSSL, VITALS_MODULE_LIBHTTP } VitalsModule;
long vitals_install_module_memory(VitalsModule module, int debug_level, VitalsCrypto crypto);
long vitals_install_sony_module_memory(VitalsModule module);
/* The trusted certificates downloaded again (Mozilla's, from curl.se) and installed: 0, or the
 * error. No reboot is needed */
int vitals_update_certificates(VitalsNote note);
/* When the certificates were last written, "2026-11-03 21:40", or empty; *stale when they're more
 * than three months old */
void vitals_certificates_date(char *text, size_t size, int *stale);
/* Reboots the console, for an install, an uninstall or the options to apply */
void vitals_reboot(void);

/* ---- the switches the Options screen turns on and off, which apply from the next boot ---- */

/* The flag files a switch owns, at most */
#define CONSOLE_SWITCH_FILES 3

/* A state's colour on the screen */
enum { CONSOLE_TONE_USUAL, CONSOLE_TONE_ORANGE, CONSOLE_TONE_RED };

/* One of a switch's states: its name ("On", "Redirects off"), what it means ("vitals TLS enabled"),
 * its colour, and which of the switch's files are there in it (bit i for files[i]) */
typedef struct {
	const char *name, *meaning;
	int tone;
	unsigned files;
} ConsoleSwitchState;

/* A switch: "TLS", its flag files, and its states in the order Left and Right go through them, the
 * one with everything on first (switches.c reads and writes them); and the Options' section it's in
 * (CONSOLE_SECTION_*), the sections in the order of their first switch. A section's first switch is
 * its on-off: while it isn't in its first state, the section's other switches are hidden. The app
 * adds libssl's builds to the SSL section, after its first switch, and a Debug section last */
typedef struct {
	const char *label;
	const char *files[CONSOLE_SWITCH_FILES];
	const ConsoleSwitchState *states;
	unsigned state_count;
	const char *section;
} ConsoleSwitch;

#define CONSOLE_SECTION_SSL "SSL"
#define CONSOLE_SECTION_HTTP "HTTP"
#define CONSOLE_SECTION_DNS "DNS"
#define CONSOLE_SECTION_XMB "XMB"

/* The states of the switches every console has (console_switches.c), for its own table:
 * - TLS: tls.off
 * - HTTP, the host redirects being vitals' HTTP's: On (both), Redirects off (vitals' HTTP without
 *   them) and Off (Sony's, which has none): http.off, then redirects.off
 * - DNS rules: dns.off
 * - Resumption, how TLS sessions are resumed (vitals/session_cache.h): Safe, TLS 1.3's with a fresh
 *   key exchange, as browsers; Fast also without one, and TLS 1.2's; Off, none: resumption.off, then
 *   resumption.fast */
extern const ConsoleSwitchState console_tls_states[2], console_http_states[3], console_dns_states[2],
	console_resumption_states[3];

/* How many there are (none on a console without them) */
unsigned console_switch_count(void);
const ConsoleSwitch *console_switch(unsigned index);
/* Where the debug output's lines go: its own switch, which the Options show only while the debug
 * output isn't Off */
const ConsoleSwitch *console_log_switch(void);
/* A flag file: 1 when it's there; and writing it (empty, its folders too) or deleting it: 0, or the
 * error */
int console_flag_exists(const char *path);
int console_flag_set(const char *path, int present);

/* ---- the network, for the app's own downloads (download.h) ---- */

/* Starts the console's network and waits for it, and whatever curl needs under it: 0, or the error.
 * stop, when given, is asked while it waits, and 1 from it ends the wait */
int console_network_start(int (*stop)(void));
/* Why the network can't be used now, which the user must change ("The WLAN switch is off", the
 * PSP's), or NULL. While it isn't NULL the menu says so, and the new-release check doesn't
 * start. Asked every frame: a quick read */
const char *console_network_blocked(void);
/* As the app starts, and before the test or the certificate update, on the thread that draws: the console's own way for the
 * user to connect, where the app must show it (the PSP's dialog). 1 to go on, 0 when the user went
 * back. It may take the screen, and leaves the app's last frame on it */
int console_network_ask(void);
/* Mbed TLS's mutexes, entropy and time set up, once, before the app's own use of it (ca_update.c):
 * 0, or -1 when they can't be (without the date, certificates can't be checked) */
int console_crypto_start(void);

/* ---- the rest ---- */

/* Where the app's own file name (CHANGELOG.md, CREDITS.md) is, for platform_read_file */
void console_app_file(const char *name, char *path, size_t size);
/* What the console's app keeps open (its network libraries), closed as the app exits */
void console_close(void);

#endif
