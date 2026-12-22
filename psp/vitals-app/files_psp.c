/* The PSP's files for the shared app (platform.h), on sceIo, on the storage the app works on
 * (storage_psp.h) */

#include "platform.h"
#include "storage_psp.h"

#include <pspiofilemgr.h>
#include <string.h>

long platform_read_file(const char *path, char *data, size_t capacity)
{
	char buffer[PSP_PATH_MAX];
	SceUID fd = sceIoOpen(psp_path(path, buffer), PSP_O_RDONLY, 0);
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
	char buffer[PSP_PATH_MAX];
	SceUID fd = sceIoOpen(psp_path(path, buffer), PSP_O_WRONLY | PSP_O_CREAT | PSP_O_TRUNC, 0777);
	if (fd < 0)
		return -1;
	int written = length != 0 ? sceIoWrite(fd, data, length) : 0;
	int closed = sceIoClose(fd);
	return written == (int)length && closed >= 0 ? 0 : -1;
}

int platform_file_exists(const char *path)
{
	char buffer[PSP_PATH_MAX];
	SceIoStat status;
	return sceIoGetstat(psp_path(path, buffer), &status) >= 0;
}

int platform_make_folder(const char *path)
{
	char buffer[PSP_PATH_MAX];
	return sceIoMkdir(psp_path(path, buffer), 0777) >= 0 || platform_file_exists(path) ? 0 : -1;
}

int platform_remove_file(const char *path)
{
	char buffer[PSP_PATH_MAX];
	return sceIoRemove(psp_path(path, buffer)) >= 0 ? 0 : -1;
}

int platform_rename(const char *from, const char *to)
{
	char buffer[PSP_PATH_MAX], to_buffer[PSP_PATH_MAX];
	return sceIoRename(psp_path(from, buffer), psp_path(to, to_buffer)) >= 0 ? 0 : -1;
}

int platform_list_folder(const char *path, void (*each)(void *context, const char *name), void *context)
{
	char buffer[PSP_PATH_MAX];
	SceUID fd = sceIoDopen(psp_path(path, buffer));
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
