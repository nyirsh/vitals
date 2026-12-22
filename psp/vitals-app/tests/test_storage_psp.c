/* storage_psp.c on this machine, over made-up storages: the app's paths on the storage it was started
 * from, and an install on the other one found, but not when ms0: and ef0: are the same storage */
#include "console.h"
#include "platform.h"
#include "storage_psp.h"
#include "vitals_paths.h"

#include <assert.h>
#include <pspiofilemgr.h>
#include <stdio.h>
#include <string.h>

static char files[8][PSP_PATH_MAX];
static const char *folder;
/* ms0: sent to ef0:, and a PSP with no ef0: */
static int redirected, card_only;

static const char *real(const char *path, char *out)
{
	snprintf(out, PSP_PATH_MAX, "%s", path);
	if (redirected && strncmp(out, "ms0:", 4) == 0)
		memcpy(out, "ef", 2);
	return out;
}

static int find(const char *path)
{
	char name[PSP_PATH_MAX];
	real(path, name);
	for (int i = 0; i < 8; ++i)
		if (files[i][0] != '\0' && strcmp(files[i], name) == 0)
			return i;
	return -1;
}

static void put(const char *path)
{
	if (find(path) >= 0)
		return;
	for (int i = 0; i < 8; ++i)
		if (files[i][0] == '\0') {
			real(path, files[i]);
			return;
		}
	assert(0);
}

int sceIoGetstat(const char *path, SceIoStat *status)
{
	(void)status;
	return card_only && strncmp(path, "ef0:", 4) == 0 ? -1 : find(path);
}

int platform_write_file(const char *path, const void *data, size_t length)
{
	(void)data, (void)length;
	put(path);
	return 0;
}

int platform_remove_file(const char *path)
{
	int i = find(path);
	if (i < 0)
		return -1;
	files[i][0] = '\0';
	return 0;
}

void console_app_file(const char *name, char *path, size_t size)
{
	snprintf(path, size, "%s/%s", folder, name);
}

static void start(const char *app_folder)
{
	char eboot[PSP_PATH_MAX];
	memset(files, 0, sizeof(files));
	redirected = card_only = 0;
	folder = app_folder;
	snprintf(eboot, sizeof(eboot), "%s/EBOOT.PBP", folder);
	psp_storage_start(eboot);
}

#define CARD "ms0:/PSP/GAME/vitals"
#define BUILT_IN "ef0:/PSP/GAME/vitals"

int main(void)
{
	char buffer[PSP_PATH_MAX];

	/* From the card: as on every other PSP */
	start(CARD);
	assert(strcmp(psp_path(VITALS_PLUGINS_TXT, buffer), "ms0:/SEPLUGINS/PLUGINS.TXT") == 0);
	assert(strcmp(VITALS_SHOWN_PATH(VITALS_REDIRECTS), "ms0:/vitals/redirects.txt") == 0);
	card_only = 1;
	put(VITALS_BOOT_PLUGIN);
	assert(psp_storage_other_install() == NULL);
	/* An install on the built-in storage */
	card_only = 0;
	put("ef0:/vitals/vitals_boot.prx");
	assert(strstr(psp_storage_other_install(), "ef0:") != NULL);

	/* From the built-in storage */
	start(BUILT_IN);
	assert(strcmp(psp_path(VITALS_PLUGINS_TXT, buffer), "ef0:/SEPLUGINS/PLUGINS.TXT") == 0);
	assert(strcmp(psp_path(VITALS_BOOT_PLUGIN, buffer), "ef0:/vitals/vitals_boot.prx") == 0);
	assert(strcmp(VITALS_SHOWN_PATH(VITALS_DNS), "ef0:/vitals/dns.txt") == 0);
	put("ef0:/vitals/vitals_boot.prx");
	assert(psp_storage_other_install() == NULL);
	put(VITALS_BOOT_PLUGIN);
	assert(strstr(psp_storage_other_install(), "ms0:") != NULL);
	assert(find(BUILT_IN "/storage.tmp") < 0);

	/* One storage under both names: its own install isn't another's, from either name, nor with a
	 * file left by a check cut short; and the check leaves nothing */
	static const char *const folders[] = {CARD, BUILT_IN};
	for (int i = 0; i < 2; ++i) {
		start(folders[i]);
		redirected = 1;
		put("ef0:/vitals/vitals_boot.prx");
		put(BUILT_IN "/storage.tmp");
		assert(psp_storage_other_install() == NULL);
		assert(find(BUILT_IN "/storage.tmp") < 0);
	}

	puts("storage_psp: the app's storage, the other's install, one storage with two names PASS");
	return 0;
}
