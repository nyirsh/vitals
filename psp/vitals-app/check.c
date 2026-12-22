/* The PSP's part of the connection test (check.h): its requests through the system's libhttp
 * (http.c), its judges, which libhttp answered, and its report's own lines. The run itself, its
 * thread and its results are shared (check_run.c, check_service.c) */

#include "check.h"
#include "check_model.h"
#include "check_report.h"
#include "check_run.h"

#include "console.h"
#include "http.h"
#include "platform.h"
#include "storage_psp.h"
#include "vitals_paths.h"
#include "vitals/log.h"
#include "vitals/redirect_list.h"

#include <pspiofilemgr.h>
#include <pspnet_resolver.h>
#include <psprtc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The run was cancelled: http.c ends its request, and the run asks before each check */
static volatile int stopping;

static void lock(void)
{
	check_lock();
}

static void unlock(void)
{
	check_unlock();
}

static void copy_result(CheckResult *r, const HttpResult *h)
{
	r->http_code = h->http_code;
	r->error = h->error;
	r->ssl_error = h->ssl_error;
	r->ssl_detail = h->ssl_detail;
	r->elapsed_ms = h->elapsed_ms;
	r->attempts = h->attempts;
}

static void log_result(const char *what, const CheckResult *r)
{
	VITALS_LOG("test %s: state %d, HTTP %d, error 0x%08X, ssl 0x%08X/0x%08X, %u ms, %s", what, r->state, r->http_code,
	           (unsigned)r->error, (unsigned)r->ssl_error, r->ssl_detail, r->elapsed_ms, r->message);
}

/* ---- the host redirect list, read as vitals reads it ---- */

static SceUID redirect_fd = -1;

static int read_redirects(unsigned int offset, void *buffer, unsigned int size)
{
	if (sceIoLseek32(redirect_fd, (int)offset, PSP_SEEK_SET) < 0)
		return -1;
	return sceIoRead(redirect_fd, buffer, size);
}

static unsigned load_redirects(const char *path, CheckRedirect *list, unsigned max)
{
	char buffer[PSP_PATH_MAX];
	redirect_fd = sceIoOpen(psp_path(path, buffer), PSP_O_RDONLY, 0);
	if (redirect_fd < 0)
		return 0;
	unsigned count = check_run_read_rules(read_redirects, list, max);
	sceIoClose(redirect_fd);
	redirect_fd = -1;
	return count;
}

/* ---- the PSP's side of the shared run ---- */

static char open_notice[96];

static int backend_open(char *text, size_t size)
{
	int rc = http_open();
	if (rc < 0)
		snprintf(text, size, (rc & 0xffff0000) == 0x80410000 ? "No network connection (0x%08X)" : "Network set-up failed: 0x%08X",
		         (unsigned)rc);
	snprintf(open_notice, sizeof(open_notice), "%s", rc < 0 ? text : "");
	return rc;
}

static int vitals_http = -1, vitals_ssl = -1;
static char http_release[16];

/* vitals' libssl (imports.S): 0 for an error that isn't a memory one; Sony's leaves it unlinked */
int vitalsSslTlsErrorIsMemory(int error);

static void backend_parts(CheckParts *parts)
{
	vitals_http = parts->http = http_library(http_release, sizeof(http_release));
	/* libssl is loaded with libhttp, which imports it: vitals' answers its own call */
	vitals_ssl = parts->tls = vitalsSslTlsErrorIsMemory(0) == 0;
	/* vitals' libhttp applies the redirect list, and vitals-boot the DNS rules, unless the Options
	 * turned them off */
	parts->redirects_off = platform_file_exists(VITALS_REDIRECTS_OFF);
	parts->dns_off = platform_file_exists(VITALS_DNS_OFF);
	parts->vitals = parts->http == 1 && parts->tls == 1;
	parts->http_outdated = parts->http != 1;
	VITALS_LOG("libhttp: %s %s, libssl: %s", vitals_http == 1 ? "vitals'" : vitals_http == 0 ? "Sony's" : "unknown",
	           http_release, vitals_ssl ? "vitals'" : "Sony's");
}

static void backend_protocol(unsigned test, char *body, CheckResult *r)
{
	/* A fresh URL each time, so no cache answers for the server */
	char url[160];
	const char *endpoint = check_endpoint(test);
	snprintf(url, sizeof(url), "%s%ccheck=%llu", endpoint, strchr(endpoint, '?') != NULL ? '&' : '?',
	         (unsigned long long)http_now_ms());
	HttpResult h;
	http_get(url, body, CHECK_BODY_MAX + 1, &h);
	copy_result(r, &h);
	check_protocol_judge(test, r);
}

static int backend_fetch(const char *url, int status_only, char *body, size_t *length, char *reached, size_t reached_size,
                         CheckResult *r)
{
	HttpResult h;
	int rc = http_get(url, body, status_only ? 0 : CHECK_BODY_MAX + 1, &h);
	copy_result(r, &h);
	*length = h.length;
	/* Which host answered, from vitals' libhttp ("" from Sony's) */
	if (reached_size != 0)
		snprintf(reached, reached_size, "%s", h.reached);
	if (rc < 0)
		check_request_failure(r, "");
	return rc;
}

/* A name looked up through sceNetResolver, as a game would: vitals-boot applies the DNS rules to its
 * query and answer. The resolver gives one address; a name that doesn't exist is 0x80410414 (6.61,
 * the answer to a block rule), and libhttp's numbers (0x804360xx) are taken in the same words */
static void backend_lookup(const char *name, CheckLookup *out)
{
	memset(out, 0, sizeof(*out));
	unsigned char work[1024];
	int resolver = -1;
	int rc = sceNetResolverCreate(&resolver, work, sizeof(work));
	if (rc < 0) {
		VITALS_LOG("lookup %s: sceNetResolverCreate 0x%08X", name, (unsigned)rc);
		out->error = CHECK_LOOKUP_FAILED;
		return;
	}
	/* 2 seconds a try (the timeout is in microseconds, as libhttp gives it), 3 tries */
	struct in_addr address = {0};
	rc = stopping ? -1 : sceNetResolverStartNtoA(resolver, name, &address, 2000000u, 3);
	sceNetResolverDelete(resolver);
	VITALS_LOG("lookup %s: 0x%08X", name, (unsigned)rc);
	if (rc >= 0) {
		/* In network order, as it went over the wire */
		memcpy(out->addresses[0], &address.s_addr, 4);
		out->count = 1;
		out->found = 1;
		return;
	}
	switch ((unsigned)rc) {
	case 0x80410414u:
	case 0x80436007u:
		out->error = CHECK_LOOKUP_NO_HOST;
		break;
	case 0x80436003u:
		out->error = CHECK_LOOKUP_TRY_AGAIN;
		break;
	default:
		out->error = CHECK_LOOKUP_FAILED;
	}
}

static int backend_stopped(void)
{
	return stopping;
}

static const CheckBackend backend = {
    .open = backend_open,
    .parts = backend_parts,
    .load = load_redirects,
    .protocol = backend_protocol,
    .fetch = backend_fetch,
    .lookup = backend_lookup,
    .stopped = backend_stopped,
    .policy_failed = NULL,
    .log = log_result,
    .lock = lock,
    .unlock = unlock,
    .now_ms = http_now_ms,
};

/* ---- the report ---- */

static void report_about(CheckReport *report, const CheckService *s)
{
	(void)s;
	/* vitals' libssl verifies against vitals' CA store (Sony's list, Mozilla's, the user's) */
	check_report_add(report, "Certificate verification=enabled (%s)\nTimeouts are retried, up to %u attempts in all.\n",
	                 vitals_ssl == 1 ? "vitals' CA store" : "the flash's CAs", HTTP_ATTEMPTS);
	check_report_add(report, "console=%s\n", console_system_text());
	check_report_add(report, "parts=HTTP: %s %s, TLS: %s\n",
	                 vitals_http < 0 ? "?" : vitals_http ? "vitals' libhttp" : "Sony's libhttp", http_release,
	                 vitals_ssl == 1 ? "vitals' libssl (Mbed TLS)" : vitals_ssl == 0 ? "Sony's libssl" : "?");
	if (open_notice[0] != '\0')
		check_report_add(report, "network=%s\n", open_notice);
}

static void report_result(CheckReport *report, const CheckResult *r)
{
	check_report_add(report, "ssl_error=0x%08X\nssl_detail=0x%08X\n", (unsigned)r->ssl_error, r->ssl_detail);
}

static const CheckReportFormat report_format = {"PSP", "sceHttp", report_about, report_result, NULL};

#define REPORT_MAX (96 * 1024)

static int save_report(const CheckService *s, char *path, size_t path_size)
{
	ScePspDateTime now;
	CheckReportTime local = {0};
	int have_time = sceRtcGetCurrentClockLocalTime(&now) >= 0;
	if (have_time)
		local = (CheckReportTime){now.year, now.month, now.day, now.hour, now.minute, now.second};
	check_report_path(path, path_size, VITALS_REPORTS_DIRECTORY, "connection-test", have_time ? &local : NULL,
	                  http_now_ms());
	psp_storage_line(path);
	CheckReport report = {malloc(REPORT_MAX), 0, REPORT_MAX};
	if (report.data == NULL)
		return -1;
	check_report_write(&report_format, s, &report);
	(void)platform_make_folder(VITALS_DIRECTORY);
	(void)platform_make_folder(VITALS_REPORTS_DIRECTORY);
	int rc = -1;
	SceUID fd = sceIoOpen(path, PSP_O_WRONLY | PSP_O_CREAT | PSP_O_TRUNC, 0777);
	if (fd >= 0) {
		int written = sceIoWrite(fd, report.data, report.used);
		rc = sceIoClose(fd) >= 0 && written == (int)report.used ? 0 : -1;
		if (rc != 0)
			sceIoRemove(path);
	}
	free(report.data);
	VITALS_LOG("report: %s, %d", path, rc);
	return rc;
}

static void reset(void)
{
	stopping = 0;
	http_reset_cancel();
}

static void cancel(void)
{
	stopping = 1;
	http_cancel();
}

const CheckConsole check_console = {&backend, reset, cancel, NULL, save_report};
