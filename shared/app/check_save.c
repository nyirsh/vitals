/* The connection test's report in the console's reports folder (check_report.h) */

#include "check_report.h"

#include "platform.h"
#include "vitals_paths.h"

#include <stdlib.h>

/* Room for the whole report, the longest lists included */
#define REPORT_MAX (96 * 1024)

int check_report_save(const CheckReportFormat *format, const CheckService *service, const CheckReportTime *time,
                      char *path, size_t path_size)
{
	check_report_path(path, path_size, VITALS_REPORTS_DIRECTORY, "connection-test", time, platform_now_ms());
	CheckReport report = {malloc(REPORT_MAX), 0, REPORT_MAX};
	if (report.data == NULL)
		return -1;
	check_report_write(format, service, &report);
	(void)platform_make_folder(VITALS_DIRECTORY);
	(void)platform_make_folder(VITALS_REPORTS_DIRECTORY);
	int result = platform_write_file(path, report.data, report.used);
	/* A partly written report isn't kept */
	if (result < 0)
		(void)platform_remove_file(path);
	free(report.data);
	return result;
}
