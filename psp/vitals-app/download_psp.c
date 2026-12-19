/* The app's own downloads (download.h), not on the PSP yet: they need curl and Mbed TLS built for
 * it, which vitals' libhttp brings. Every download fails at once, so the new-release check finds
 * nothing */

#include "download.h"

#include <stdio.h>
#include <string.h>

int vitals_download(const VitalsDownload *request, VitalsDownloaded *result)
{
	(void)request;
	memset(result, 0, sizeof(*result));
	result->error = -1;
	snprintf(result->message, sizeof(result->message), "Downloads aren't in the PSP's app yet");
	return -1;
}

void vitals_download_free(VitalsDownloaded *result)
{
	(void)result;
}

const char *vitals_download_error(int error)
{
	(void)error;
	return "Downloads aren't in the PSP's app yet";
}
