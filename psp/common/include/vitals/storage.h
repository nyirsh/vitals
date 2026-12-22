/* Which of the PSP's storages vitals is on: the memory card, ms0:, or the PSP Go's built-in storage,
 * ef0:. Every path in the sources is the card's (vitals/path.h), and is moved to the built-in
 * storage's as it's used: the two devices' names are the same length, so only two letters change.
 * No calls of its own, for the kernel plugin, the libraries, the app and the host tests alike */
#ifndef VITALS_PSP_STORAGE_H
#define VITALS_PSP_STORAGE_H

#include <stddef.h>

#define VITALS_STORAGE_CARD 0
#define VITALS_STORAGE_BUILT_IN 1
/* The longest of vitals' own paths, with room to spare */
#define VITALS_STORAGE_PATH_MAX 64

/* The storage a path is on, whatever its case, or -1 for another device's or none */
static inline int vitals_storage_of(const char *path)
{
	if (path == NULL || path[0] == '\0' || path[1] == '\0' || path[2] != '0' || path[3] != ':')
		return -1;
	char first = (char)(path[0] | 0x20), second = (char)(path[1] | 0x20);
	return first == 'm' && second == 's'   ? VITALS_STORAGE_CARD
	       : first == 'e' && second == 'f' ? VITALS_STORAGE_BUILT_IN
	                                       : -1;
}

/* Every "ms0:/" in text, a path or a line that names some, made the storage's */
static inline void vitals_storage_move(char *text, int storage)
{
	if (storage != VITALS_STORAGE_BUILT_IN)
		return;
	for (; *text != '\0'; ++text)
		if (text[0] == 'm' && text[1] == 's' && text[2] == '0' && text[3] == ':' && text[4] == '/') {
			text[0] = 'e';
			text[1] = 'f';
		}
}

/* path on that storage, in out when it had to change */
static inline const char *vitals_storage_path(const char *path, int storage, char *out, size_t size)
{
	if (storage != VITALS_STORAGE_BUILT_IN || vitals_storage_of(path) != VITALS_STORAGE_CARD || size == 0)
		return path;
	size_t length = 0;
	for (; path[length] != '\0' && length + 1 < size; ++length)
		out[length] = path[length];
	out[length] = '\0';
	out[0] = 'e';
	out[1] = 'f';
	return out;
}

/* The storage with vitals' boot plugin, the card first, as ARK-5 looks for its plugins; -1 when
 * neither has it */
static inline int vitals_storage_find(int (*exists)(const char *path))
{
	return exists("ms0:/vitals/vitals_boot.prx")   ? VITALS_STORAGE_CARD
	       : exists("ef0:/vitals/vitals_boot.prx") ? VITALS_STORAGE_BUILT_IN
	                                               : -1;
}

#endif
