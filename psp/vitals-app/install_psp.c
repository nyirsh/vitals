/* Installing, the builds' change (debug level and crypto) and uninstalling vitals on the PSP
 * (console.h), from the
 * files the app carries in its own folder's install/ (the build puts them there, with each one's
 * size in app_files.h):
 *   vitals_boot.prx, vitals_dns.prx      ms0:/vitals/, and vitals_boot.prx's game and vsh lines in
 *                                        ARK's PLUGINS.TXT (games and the XMB)
 *   libssl and libhttp, at each level    ms0:/vitals/libssl.prx and libhttp.prx: libssl of the crypto
 *                                        chosen (libssl<crypto suffix><-debugN>.prx: libssl.prx,
 *                                        libssl-pq.prx, libssl-full-debug1.prx, libssl-full-pq-debug2.prx...)
 *   sony-certs.pem                       ms0:/vitals/system/, as it is (6.61's CA list)
 *   mozilla-certs.pem                    ms0:/vitals/system/, without Sony's certificates
 *   redirects.txt, dns.txt               ms0:/vitals/, only where there are none: they're the user's
 * all on the storage the app was started from: on a PSP Go ms0: here may be its built-in ef0:
 * (storage_psp.h). With installed.txt, flags/debug.<level> and flags/crypto.full and crypto.pq
 * (installed.h). Every file is checked against its size before anything changes, and each is written next to its place and renamed over it, so a copy cut
 * short leaves the old one. Uninstalling leaves the user's lists, flags/, reports/ and
 * custom-certs.pem, as on the other consoles */

#include "ca_update.h"
#include "console.h"
#include "dates.h"
#include "installed.h"
#include "module_memory.h"
#include "platform.h"
#include "plugins_txt.h"
#include "psp_app.h"
#include "storage_psp.h"
#include "vitals_paths.h"

#include "vitals/log.h"
#include "vitals/store_certs.h"

#include <pspiofilemgr.h>
#include <psprtc.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
	const char *name;
	unsigned long size;
} AppFile;

/* The build's: static const AppFile app_files[], and static const VitalsModuleMemory
 * app_module_memory[] (module_memory.h) */
#include "app_files.h"
#include "module_memory_table.h"

#define FILE_LIMIT (1024u * 1024u)
#define PLUGINS_TXT_LIMIT (64u * 1024u)

static const char *const level_suffixes[VITALS_DEBUG_LEVEL_COUNT] = {"", "-debug1", "-debug2"};
static const char *const libhttp_builds[VITALS_DEBUG_LEVEL_COUNT] = {"libhttp.prx", "libhttp-debug1.prx",
                                                                    "libhttp-debug2.prx"};
static const char *const level_names[VITALS_DEBUG_LEVEL_COUNT] = {"off", "Basic", "Full"};

/* libssl's build of that level and crypto, in the app's install/: "libssl-full-pq-debug2.prx" */
static const char *libssl_build(int debug_level, VitalsCrypto crypto)
{
	static char name[48];
	snprintf(name, sizeof(name), "libssl%s%s.prx", vitals_crypto_suffix(crypto), level_suffixes[debug_level]);
	return name;
}

static const char *crypto_name(VitalsCrypto crypto)
{
	static const char *const names[2][2] = {{"Lite", "Lite, post-quantum"},
	                                        {"Full", "Full, post-quantum"}};
	return names[crypto.full ? 1 : 0][crypto.post_quantum ? 1 : 0];
}

/* The screen's note, given each line with the paths of the storage the app works on. One operation
 * runs at a time */
static VitalsNote screen_note;

static void shown_note(const char *line)
{
	char text[192];
	snprintf(text, sizeof(text), "%s", line);
	psp_storage_line(text);
	screen_note(text);
}

static VitalsNote note_shown(VitalsNote note)
{
	screen_note = note;
	return shown_note;
}

static void notef(VitalsNote note, const char *format, ...) __attribute__((format(printf, 2, 3)));
static void notef(VitalsNote note, const char *format, ...)
{
	char line[192];
	va_list arguments;
	va_start(arguments, format);
	vsnprintf(line, sizeof(line), format, arguments);
	va_end(arguments);
	psp_storage_line(line);
	VITALS_LOG("install: %s", line);
	note(line);
}

static void app_install_file(const char *name, char *path, size_t size)
{
	char relative[96];
	snprintf(relative, sizeof(relative), VITALS_APP_INSTALL_FOLDER "/%s", name);
	console_app_file(relative, path, size);
}

static long file_size(const char *path)
{
	char buffer[PSP_PATH_MAX];
	SceIoStat status;
	return sceIoGetstat(psp_path(path, buffer), &status) >= 0 ? (long)status.st_size : -1;
}

/* A whole file of at most limit bytes, NUL-terminated (*length without it), or NULL */
static char *read_whole(const char *path, size_t limit, size_t *length)
{
	long size = file_size(path);
	if (size < 0 || (size_t)size > limit)
		return NULL;
	char *data = malloc((size_t)size + 1);
	if (data == NULL)
		return NULL;
	long read = platform_read_file(path, data, (size_t)size);
	if (read != size) {
		free(data);
		return NULL;
	}
	data[size] = '\0';
	*length = (size_t)size;
	return data;
}

/* data into path through path.new, renamed over it: 0, or -1 */
static int write_through(const char *path, const void *data, size_t length)
{
	char temporary[160];
	snprintf(temporary, sizeof(temporary), "%s.new", path);
	if (platform_write_file(temporary, data, length) < 0) {
		(void)platform_remove_file(temporary);
		return -1;
	}
	(void)platform_remove_file(path);
	if (platform_rename(temporary, path) < 0) {
		(void)platform_remove_file(temporary);
		return -1;
	}
	return 0;
}

static long expected_size(const char *name)
{
	for (size_t i = 0; i < sizeof(app_files) / sizeof(app_files[0]); ++i)
		if (strcmp(app_files[i].name, name) == 0)
			return (long)app_files[i].size;
	return -1;
}

/* Whether one of the app's files is there whole: 0, or -1 with a note */
static int check_app_file(const char *name, VitalsNote note)
{
	char path[256];
	app_install_file(name, path, sizeof(path));
	long size = file_size(path), wanted = expected_size(name);
	if (size >= 0 && size == wanted)
		return 0;
	if (size < 0)
		notef(note, "Missing: %s", path);
	else
		notef(note, "Damaged: %s (%ld bytes, not %ld)", path, size, wanted);
	return -1;
}

/* One of the app's files, checked again as it's read */
static char *read_app_file(const char *name, size_t *length, VitalsNote note)
{
	char path[256];
	app_install_file(name, path, sizeof(path));
	char *data = read_whole(path, FILE_LIMIT, length);
	if (data == NULL || (long)*length != expected_size(name)) {
		notef(note, "Can't read %s whole", path);
		free(data);
		return NULL;
	}
	return data;
}

static int copy_app_file(const char *name, const char *to, VitalsNote note)
{
	size_t length;
	char *data = read_app_file(name, &length, note);
	if (data == NULL)
		return -1;
	int rc = write_through(to, data, length);
	free(data);
	if (rc < 0)
		notef(note, "Can't write %s", to);
	else
		notef(note, "Copied %s", to);
	return rc;
}

/* Every file an install of that level and crypto copies, before anything is changed */
static int check_release(int debug_level, VitalsCrypto crypto, VitalsNote note)
{
	const char *const names[] = {"vitals_boot.prx",  "vitals_dns.prx", libssl_build(debug_level, crypto),
	                             libhttp_builds[debug_level], "sony-certs.pem", "mozilla-certs.pem",
	                             "redirects.txt",    "dns.txt"};
	int rc = 0;
	for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i)
		if (check_app_file(names[i], note) < 0)
			rc = -1;
	if (rc < 0)
		note("Nothing was changed: copy the app's folder to PSP/GAME again");
	return rc;
}

static void make_folders(void)
{
	static const char *const folders[] = {VITALS_DIRECTORY,       VITALS_SYSTEM_DIRECTORY, VITALS_FLAGS_DIRECTORY,
	                                      VITALS_LOGS_DIRECTORY, VITALS_REPORTS_DIRECTORY, "ms0:/SEPLUGINS"};
	for (size_t i = 0; i < sizeof(folders) / sizeof(folders[0]); ++i)
		(void)platform_make_folder(folders[i]);
}

/* vitals-boot's lines in ARK's PLUGINS.TXT (game and vsh), in or out, a copy of the list kept when it changes */
static int edit_plugins_txt(int add, VitalsNote note)
{
	size_t length = 0;
	char *list = read_whole(VITALS_PLUGINS_TXT, PLUGINS_TXT_LIMIT, &length);
	if (list == NULL && platform_file_exists(VITALS_PLUGINS_TXT)) {
		note("Can't read " VITALS_PLUGINS_TXT);
		return -1;
	}
	size_t capacity = length + 2 * strlen(VITALS_BOOT_PLUGIN) + 32, used = 0;
	char *edited = malloc(capacity);
	int rc = edited != NULL ? plugins_txt_edit(list, length, VITALS_BOOT_PLUGIN, add, edited, capacity, &used) : -1;
	if (rc == PLUGINS_TXT_SAME)
		note(add ? VITALS_PLUGINS_TXT " already loads vitals in games and the XMB"
		         : VITALS_PLUGINS_TXT " doesn't list vitals");
	else if (rc > 0) {
		if (list != NULL && write_through(VITALS_PLUGINS_TXT_BACKUP, list, length) == 0)
			note("Saved the list as it was: " VITALS_PLUGINS_TXT_BACKUP);
		if (write_through(VITALS_PLUGINS_TXT, edited, used) < 0) {
			note("Can't write " VITALS_PLUGINS_TXT);
			rc = -1;
		} else
			note(add ? "Added vitals_boot.prx to " VITALS_PLUGINS_TXT " (games and the XMB)"
			         : "Removed vitals_boot.prx from " VITALS_PLUGINS_TXT);
	}
	free(list);
	free(edited);
	return rc < 0 ? -1 : 0;
}

/* Mozilla's part of the store: the certificates already installed when there are (a later
 * certificate update's), else the app's, without those in Sony's list */
static int write_mozilla(VitalsNote note)
{
	size_t sony_length = 0, bundle_length = 0;
	char *sony = read_app_file("sony-certs.pem", &sony_length, note);
	int kept = platform_file_exists(VITALS_BUNDLE);
	char *bundle = kept ? read_whole(VITALS_BUNDLE, FILE_LIMIT, &bundle_length)
	                    : read_app_file("mozilla-certs.pem", &bundle_length, note);
	char *out = bundle != NULL ? malloc(bundle_length + 1) : NULL;
	size_t length = 0;
	VitalsStoreFilter filter;
	int rc = sony != NULL && out != NULL &&
	                 vitals_store_mozilla(bundle, bundle_length, sony, sony_length, out, bundle_length + 1, &length,
	                                      &filter) == 0
	             ? write_through(VITALS_BUNDLE, out, length)
	             : -1;
	if (rc == 0)
		notef(note, "%s Mozilla's certificates: %u, %u left out as Sony's", kept ? "Kept" : "Wrote", filter.kept,
		      filter.sony);
	else
		note("Can't write Mozilla's certificates, " VITALS_BUNDLE);
	free(sony);
	free(bundle);
	free(out);
	return rc;
}

static int copy_builds(int debug_level, VitalsCrypto crypto, VitalsNote note)
{
	return copy_app_file(libssl_build(debug_level, crypto), VITALS_LIBSSL, note) < 0 ||
	               copy_app_file(libhttp_builds[debug_level], VITALS_LIBHTTP, note) < 0
	           ? -1
	           : 0;
}

int vitals_install_detect(void)
{
	size_t length = 0;
	char *list = read_whole(VITALS_PLUGINS_TXT, PLUGINS_TXT_LIMIT, &length);
	int listed = list != NULL && plugins_txt_lists(list, length, VITALS_BOOT_PLUGIN);
	free(list);
	return listed && platform_file_exists(VITALS_BOOT_PLUGIN);
}

int vitals_install_read(char *version, size_t size, int *debug_level, VitalsCrypto *crypto)
{
	*debug_level = vitals_debug_read();
	*crypto = vitals_crypto_read();
	if (vitals_installed_read(version, size) == 0)
		return 0;
	/* Put in by hand, before the installer */
	snprintf(version, size, "test");
	return vitals_install_detect() ? 0 : -1;
}

int vitals_install_run(int debug_level, VitalsCrypto crypto, VitalsNote note)
{
	if (debug_level < 0 || debug_level >= VITALS_DEBUG_LEVEL_COUNT)
		debug_level = 0;
	note = note_shown(note);
	/* One install at a time: ARK loads one boot plugin of the two, and the rest could be the other's */
	const char *other = psp_storage_other_install();
	if (other != NULL) {
		notef(note, "vitals is already installed on %s", other);
		note("Nothing was changed: uninstall it first, with the app copied there");
		return -1;
	}
	if (check_release(debug_level, crypto, note) < 0)
		return -1;
	make_folders();
	notef(note, "Debug output: %s", level_names[debug_level]);
	notef(note, "Crypto: %s", crypto_name(crypto));
	if (copy_app_file("vitals_boot.prx", VITALS_BOOT_PLUGIN, note) < 0 ||
	    copy_app_file("vitals_dns.prx", VITALS_DNS_MODULE, note) < 0 || copy_builds(debug_level, crypto, note) < 0 ||
	    copy_app_file("sony-certs.pem", VITALS_SONY_CERTS, note) < 0 || write_mozilla(note) < 0)
		return -1;
	static const char *const examples[][2] = {{"redirects.txt", VITALS_REDIRECTS}, {"dns.txt", VITALS_DNS}};
	for (size_t i = 0; i < sizeof(examples) / sizeof(examples[0]); ++i)
		if (platform_file_exists(examples[i][1]))
			notef(note, "Kept %s", examples[i][1]);
		else if (copy_app_file(examples[i][0], examples[i][1], note) < 0)
			return -1;
	if (edit_plugins_txt(1, note) < 0 || vitals_installed_write() < 0 || vitals_debug_write(debug_level) < 0 ||
	    vitals_crypto_write(crypto) < 0)
		return -1;
	(void)platform_remove_file(VITALS_OLD_PLUGINS_TXT_BACKUP);
	vitals_move_earlier_reports(note);
	return 0;
}

int vitals_uninstall_run(VitalsNote note)
{
	note = note_shown(note);
	if (edit_plugins_txt(0, note) < 0)
		return -1;
	(void)vitals_debug_write(0);
	(void)vitals_crypto_write((VitalsCrypto){0, 0});
	static const char *const files[] = {VITALS_BOOT_PLUGIN, VITALS_DNS_MODULE, VITALS_LIBSSL,   VITALS_LIBHTTP,
	                                    VITALS_SONY_CERTS,  VITALS_BUNDLE,     VITALS_INSTALLED, VITALS_BOOT_LOG,
	                                    VITALS_OLD_PLUGINS_TXT_BACKUP};
	for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); ++i)
		if (platform_remove_file(files[i]) == 0)
			notef(note, "Deleted %s", files[i]);
	/* The logs go; the folder stays while anything of the user's is in it */
	static const char *const logs[] = {"vitals-ssl.log", "vitals-http.log", "vitals-app.log"};
	for (size_t i = 0; i < sizeof(logs) / sizeof(logs[0]); ++i) {
		char path[96];
		snprintf(path, sizeof(path), VITALS_LOGS_DIRECTORY "/%s", logs[i]);
		(void)platform_remove_file(path);
	}
	static const char *const folders[] = {VITALS_SYSTEM_DIRECTORY, VITALS_LOGS_DIRECTORY, VITALS_FLAGS_DIRECTORY,
	                                      VITALS_REPORTS_DIRECTORY, VITALS_DIRECTORY};
	char buffer[PSP_PATH_MAX];
	for (size_t i = 0; i < sizeof(folders) / sizeof(folders[0]); ++i)
		if (sceIoRmdir(psp_path(folders[i], buffer)) >= 0)
			notef(note, "Deleted %s", folders[i]);
	return 0;
}

static void download_log(const char *line)
{
	VITALS_VERBOSE("curl: %s", line);
}

/* Update certificates: curl's copy of Mozilla's bundle, downloaded with the app's own curl and Mbed
 * TLS trusting only the bundle the app carries, checked (ca_update.c), without Sony's list, over
 * Mozilla's part of the store; nothing changes when it can't be had. Sony's list stays as installed */
int vitals_install_update_certificates(VitalsNote note)
{
	note = note_shown(note);
	if (!vitals_install_detect()) {
		note("vitals isn't installed: Install puts the certificates in");
		return -1;
	}
	size_t sony_length = 0, trust_length = 0;
	char *sony = read_app_file("sony-certs.pem", &sony_length, note);
	char *trust = sony != NULL ? read_app_file("mozilla-certs.pem", &trust_length, note) : NULL;
	if (trust == NULL || console_network_start(NULL) < 0) {
		if (trust != NULL)
			note("No network connection: the certificates weren't changed");
		free(sony);
		free(trust);
		return -1;
	}
	VitalsCaBundle bundle;
	int rc = vitals_ca_download(trust, trust_length, "vitals/" VITALS_VERSION " (PSP)", download_log, sony, sony_length,
	                            &bundle, note);
	free(sony);
	free(trust);
	if (rc < 0) {
		note("The certificates weren't changed");
		return -1;
	}
	make_folders();
	rc = write_through(VITALS_BUNDLE, bundle.data, bundle.size);
	vitals_ca_free(&bundle);
	if (rc < 0) {
		note("Can't write " VITALS_BUNDLE ": the certificates weren't changed");
		return -1;
	}
	note("Wrote " VITALS_BUNDLE ": games read it from their next start");
	return 0;
}

/* Mozilla's part's date, the PSP's clock's (files keep local time) */
void vitals_certificates_date(char *text, size_t size, int *stale)
{
	*stale = 0;
	if (size == 0)
		return;
	text[0] = '\0';
	char buffer[PSP_PATH_MAX];
	SceIoStat status;
	if (sceIoGetstat(psp_path(VITALS_BUNDLE, buffer), &status) < 0)
		return;
	ScePspDateTime when = status.sce_st_mtime, today;
	snprintf(text, size, "%04u-%02u-%02u", when.year, when.month, when.day);
	if (sceRtcGetCurrentClockLocalTime(&today) >= 0)
		*stale = vitals_older_than_three_months(when.year, when.month, when.day, today.year, today.month, today.day);
}

/* The level's libhttp and the level's and crypto's libssl, and the boot plugin and vitals_dns.prx
 * again with them, the app's own, so a change of the builds also brings every module up to the
 * app's (a newer app copied over an older install keeps its version while it's in the works) */
int vitals_install_set_builds(int debug_level, VitalsCrypto crypto, VitalsNote note)
{
	if (debug_level < 0 || debug_level >= VITALS_DEBUG_LEVEL_COUNT)
		return -1;
	note = note_shown(note);
	if (check_app_file("vitals_boot.prx", note) < 0 || check_app_file("vitals_dns.prx", note) < 0 ||
	    check_app_file(libssl_build(debug_level, crypto), note) < 0 ||
	    check_app_file(libhttp_builds[debug_level], note) < 0) {
		note("Nothing was changed: copy the app's folder to PSP/GAME again");
		return -1;
	}
	notef(note, "Debug output: %s", level_names[debug_level]);
	notef(note, "Crypto: %s", crypto_name(crypto));
	make_folders();
	return copy_app_file("vitals_boot.prx", VITALS_BOOT_PLUGIN, note) < 0 ||
	               copy_app_file("vitals_dns.prx", VITALS_DNS_MODULE, note) < 0 ||
	               copy_builds(debug_level, crypto, note) < 0 || vitals_debug_write(debug_level) < 0 ||
	               vitals_crypto_write(crypto) < 0
	           ? -1
	           : 0;
}

long vitals_install_module_memory(VitalsModule module, int debug_level, VitalsCrypto crypto)
{
	if (debug_level < 0 || debug_level >= VITALS_DEBUG_LEVEL_COUNT)
		return -1;
	return vitals_module_memory_find(app_module_memory, sizeof(app_module_memory) / sizeof(app_module_memory[0]),
	                                 module == VITALS_MODULE_LIBSSL ? libssl_build(debug_level, crypto)
	                                                                : libhttp_builds[debug_level]);
}

long vitals_install_sony_module_memory(VitalsModule module)
{
	/* flash0:/kd's modules are encrypted: their loaded segments' sizes as firmware 6.61's decrypted
	 * ones have them (dumps/psp/6.61/flash0/kd), the only firmware vitals supports */
	return module == VITALS_MODULE_LIBSSL ? 203676 : 116540;
}
