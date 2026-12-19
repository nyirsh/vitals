/* The PSP's files for the shared app (platform.h), on sceIo */

#include "platform.h"

#include <pspiofilemgr.h>
#include <string.h>

long platform_read_file(const char *path, char *data, size_t capacity)
{
	SceUID fd = sceIoOpen(path, PSP_O_RDONLY, 0);
	if (fd < 0)
		return -1;
	size_t length = 0;
	while (length < capacity) {
		int read = sceIoRead(fd, data + length, capacity - length);
		if (read <= 0)
			break;
		length += (size_t)read;
	}
	sceIoClose(fd);
	return (long)length;
}

int platform_write_file(const char *path, const void *data, size_t length)
{
	SceUID fd = sceIoOpen(path, PSP_O_WRONLY | PSP_O_CREAT | PSP_O_TRUNC, 0777);
	if (fd < 0)
		return -1;
	int written = length != 0 ? sceIoWrite(fd, data, length) : 0;
	int closed = sceIoClose(fd);
	return written == (int)length && closed >= 0 ? 0 : -1;
}

int platform_file_exists(const char *path)
{
	SceIoStat status;
	return sceIoGetstat(path, &status) >= 0;
}

int platform_make_folder(const char *path)
{
	return sceIoMkdir(path, 0777) >= 0 || platform_file_exists(path) ? 0 : -1;
}

int platform_remove_file(const char *path)
{
	return sceIoRemove(path) >= 0 ? 0 : -1;
}

int platform_rename(const char *from, const char *to)
{
	return sceIoRename(from, to) >= 0 ? 0 : -1;
}

int platform_list_folder(const char *path, void (*each)(void *context, const char *name), void *context)
{
	SceUID fd = sceIoDopen(path);
	if (fd < 0)
		return -1;
	SceIoDirent entry;
	memset(&entry, 0, sizeof(entry));
	while (sceIoDread(fd, &entry) > 0) {
		if (strcmp(entry.d_name, ".") != 0 && strcmp(entry.d_name, "..") != 0)
			each(context, entry.d_name);
		memset(&entry, 0, sizeof(entry));
	}
	sceIoDclose(fd);
	return 0;
}
