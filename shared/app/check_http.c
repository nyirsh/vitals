/* The connection test's requests through the console's http.c (check_http.h) */

#include "check_http.h"
#include "check_judge.h"

#include <stdio.h>
#include <string.h>

/* The run was cancelled: http.c ends its request, and the run asks before each check */
static volatile int stopping;

/* http_get_once, made again while it times out: servers and the network are slow at times, which says
 * nothing about TLS; the result is the last attempt's, with every attempt's time */
int http_get(const char *url, char *body, size_t capacity, HttpResult *result)
{
	unsigned elapsed = 0, attempts = 0;
	int rc;
	do {
		rc = http_get_once(url, body, capacity, result);
		elapsed += result->elapsed_ms;
		++attempts;
	} while (!http_cancelled() && rc < 0 && check_timed_out(rc) && attempts < HTTP_ATTEMPTS);
	result->elapsed_ms = elapsed;
	result->attempts = attempts;
	return rc;
}

void check_http_protocol(unsigned test, char *body, CheckResult *r)
{
	/* A fresh URL each time, so no cache answers for the server */
	char url[160];
	const char *endpoint = check_endpoint(test);
	snprintf(url, sizeof(url), "%s%ccheck=%llu", endpoint, strchr(endpoint, '?') != NULL ? '&' : '?',
	         (unsigned long long)http_now_ms());
	HttpResult h;
	http_get(url, body, CHECK_BODY_MAX + 1, &h);
	check_copy_result(r, &h);
	check_protocol_judge(test, r);
}

int check_http_fetch(const char *url, int status_only, char *body, size_t *length, char *reached, size_t reached_size,
                     CheckResult *r)
{
	HttpResult h;
	int rc = http_get(url, body, status_only ? 0 : CHECK_BODY_MAX + 1, &h);
	check_copy_result(r, &h);
	*length = h.length;
	/* Which host answered, from vitals' libhttp */
	if (reached_size != 0)
		snprintf(reached, reached_size, "%s", h.reached);
	if (rc < 0)
		check_request_failure(r, "");
	return rc;
}

int check_http_stopped(void)
{
	return stopping;
}

void check_http_reset(void)
{
	stopping = 0;
	http_reset_cancel();
}

void check_http_cancel(void)
{
	stopping = 1;
	http_cancel();
}
