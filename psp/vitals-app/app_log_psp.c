/* The PSP's side of the app's log (app_log.h): vitals-app.log in ms0:/vitals/logs, each
 * line opened, appended and closed, so a crash leaves the line before it */

#include "app_log.h"
#include "storage_psp.h"

#include <pspiofilemgr.h>

int app_log_to_file(void)
{
	return 1;
}

void app_log_write(const char *line, size_t length)
{
	char buffer[PSP_PATH_MAX];
	SceUID fd = sceIoOpen(psp_path(VITALS_APP_LOG, buffer), PSP_O_WRONLY | PSP_O_CREAT | PSP_O_APPEND, 0777);
	if (fd < 0)
		return;
	sceIoWrite(fd, line, length);
	sceIoClose(fd);
}
