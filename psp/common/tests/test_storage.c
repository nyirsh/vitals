/* vitals/storage.h on this machine: which storage vitals is found on, and its paths moved there */
#include "vitals/path.h"
#include "vitals/storage.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static int on_card, on_built_in;

static int exists(const char *path)
{
	if (strcmp(path, VITALS_DIRECTORY "/vitals_boot.prx") == 0)
		return on_card;
	assert(strcmp(path, "ef0:/vitals/vitals_boot.prx") == 0);
	return on_built_in;
}

static int find(int card, int built_in)
{
	on_card = card;
	on_built_in = built_in;
	return vitals_storage_find(exists);
}

int main(void)
{
	/* The card first, as ARK does; every other PSP has only the card */
	assert(find(1, 0) == VITALS_STORAGE_CARD);
	assert(find(0, 1) == VITALS_STORAGE_BUILT_IN);
	assert(find(1, 1) == VITALS_STORAGE_CARD);
	assert(find(0, 0) == -1);

	assert(vitals_storage_of("ms0:/vitals/vitals_boot.prx") == VITALS_STORAGE_CARD);
	assert(vitals_storage_of("EF0:/PSP/GAME/vitals/EBOOT.PBP") == VITALS_STORAGE_BUILT_IN);
	assert(vitals_storage_of("flash0:/kd/libssl.prx") == -1);
	assert(vitals_storage_of("disc0:/x") == -1);
	assert(vitals_storage_of("ef") == -1 && vitals_storage_of("") == -1 && vitals_storage_of(NULL) == -1);

	char out[VITALS_STORAGE_PATH_MAX];
	const char *path = VITALS_SYSTEM_DIRECTORY "/sony-certs.pem";
	assert(vitals_storage_path(path, VITALS_STORAGE_CARD, out, sizeof(out)) == path);
	assert(vitals_storage_path(path, -1, out, sizeof(out)) == path);
	assert(strcmp(vitals_storage_path(path, VITALS_STORAGE_BUILT_IN, out, sizeof(out)),
	              "ef0:/vitals/system/sony-certs.pem") == 0);
	/* Another device's, and one there already, stay as they are */
	path = "flash0:/kd/libssl.prx";
	assert(vitals_storage_path(path, VITALS_STORAGE_BUILT_IN, out, sizeof(out)) == path);
	path = "ef0:/PSP/GAME/vitals/install/dns.txt";
	assert(vitals_storage_path(path, VITALS_STORAGE_BUILT_IN, out, sizeof(out)) == path);
	/* Never past the buffer */
	char small[8];
	assert(strcmp(vitals_storage_path("ms0:/vitals", VITALS_STORAGE_BUILT_IN, small, sizeof(small)), "ef0:/vi") == 0);

	char line[] = "Moved ms0:/a to ms0:/b, not ms0 or items0:";
	vitals_storage_move(line, VITALS_STORAGE_CARD);
	assert(strcmp(line, "Moved ms0:/a to ms0:/b, not ms0 or items0:") == 0);
	vitals_storage_move(line, VITALS_STORAGE_BUILT_IN);
	assert(strcmp(line, "Moved ef0:/a to ef0:/b, not ms0 or items0:") == 0);

	puts("storage: found card first, paths and lines moved PASS");
	return 0;
}
