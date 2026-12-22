/* The storage the app works on (storage_psp.h) */

#include "storage_psp.h"

#include "console.h"
#include "platform.h"
#include "vitals_paths.h"

#include <pspiofilemgr.h>
#include <stdio.h>
#include <string.h>

static int storage = VITALS_STORAGE_CARD;

/* What the screens and the report name, as shown: set at start, then only read, from any thread */
static struct {
	const char *path;
	char shown[VITALS_STORAGE_PATH_MAX];
} shown[] = {
    {VITALS_REDIRECTS, ""},
    {VITALS_DNS, ""},
    {VITALS_REPORTS_DIRECTORY, ""},
    {VITALS_LOGS_DIRECTORY, ""},
};
#define SHOWN_COUNT (sizeof(shown) / sizeof(shown[0]))

void psp_storage_start(const char *eboot)
{
	storage = vitals_storage_of(eboot) == VITALS_STORAGE_BUILT_IN ? VITALS_STORAGE_BUILT_IN : VITALS_STORAGE_CARD;
	for (unsigned i = 0; i < SHOWN_COUNT; ++i) {
		snprintf(shown[i].shown, sizeof(shown[i].shown), "%s", shown[i].path);
		vitals_storage_move(shown[i].shown, storage);
	}
}

const char *psp_path(const char *path, char buffer[PSP_PATH_MAX])
{
	return vitals_storage_path(path, storage, buffer, PSP_PATH_MAX);
}

void psp_storage_line(char *line)
{
	vitals_storage_move(line, storage);
}

const char *psp_shown_path(const char *path)
{
	for (unsigned i = 0; i < SHOWN_COUNT; ++i)
		if (shown[i].shown[0] != '\0' && strcmp(path, shown[i].path) == 0)
			return shown[i].shown;
	return path;
}

static int there(const char *path)
{
	SceIoStat status;
	return sceIoGetstat(path, &status) >= 0;
}

/* Whether both names are one storage, as when a custom firmware sends ms0: to the built-in one: a
 * file made in the app's folder shows under the other name too */
static int same_storage(void)
{
	char probe[PSP_PATH_MAX], other[PSP_PATH_MAX];
	console_app_file("storage.tmp", probe, sizeof(probe));
	if (vitals_storage_of(probe) < 0)
		return 0;
	snprintf(other, sizeof(other), "%s", probe);
	memcpy(other, storage == VITALS_STORAGE_BUILT_IN ? "ms" : "ef", 2);
	/* One left by a run cut short */
	(void)platform_remove_file(probe);
	if (there(other) || platform_write_file(probe, "", 0) < 0)
		return 0;
	int same = there(other);
	(void)platform_remove_file(probe);
	return same;
}

const char *psp_storage_other_install(void)
{
	int built_in = storage == VITALS_STORAGE_BUILT_IN;
	if (!there(built_in ? VITALS_BOOT_PLUGIN : "ef0:/vitals/vitals_boot.prx") || same_storage())
		return NULL;
	return built_in ? "the memory card (ms0:)" : "the built-in storage (ef0:)";
}
