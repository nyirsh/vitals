/* The PS3's and the PSP's requests for the connection test (check_http.c), over an http.c that answers
 * from a script, with the PS3's results */

#include "check_http.h"
#include "check_judge.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

#define TIMED_OUT ((int)0x80710093)
#define REFUSED ((int)0x80710b01)

static int script[8], made, cancelled, cancel_at;
static char last_url[200];
static size_t last_capacity;

int http_get_once(const char *url, char *body, size_t capacity, HttpResult *result)
{
	memset(result, 0, sizeof(*result));
	snprintf(last_url, sizeof(last_url), "%s", url);
	last_capacity = capacity;
	int rc = script[made++];
	result->elapsed_ms = 100;
	if (made == cancel_at)
		cancelled = 1;
	snprintf(result->reached, sizeof(result->reached), "reached.example");
	if (rc < 0)
		return result->error = rc;
	result->http_code = 200;
	if (capacity != 0)
		result->length = (size_t)snprintf(body, capacity, "hello");
	return 0;
}
int http_cancelled(void) { return cancelled; }
void http_cancel(void) { cancelled = 1; }
void http_reset_cancel(void) { cancelled = 0; }
uint64_t http_now_ms(void) { return 1234; }

void check_copy_result(CheckResult *r, const HttpResult *h)
{
	r->http_code = h->http_code;
	r->error = h->error;
	r->elapsed_ms = h->elapsed_ms;
	r->attempts = h->attempts;
}

static void play(int first, int second, int third)
{
	script[0] = first, script[1] = second, script[2] = third;
	made = cancelled = cancel_at = 0;
}

int main(void)
{
	HttpResult h;
	char body[CHECK_BODY_MAX + 1];
	/* Only a timeout is made again, at most HTTP_ATTEMPTS times, every attempt's time counted */
	play(0, 0, 0);
	assert(http_get("https://a.example/", body, sizeof(body), &h) == 0 && made == 1 && h.attempts == 1);
	play(REFUSED, 0, 0);
	assert(http_get("https://a.example/", body, sizeof(body), &h) == REFUSED && made == 1);
	play(TIMED_OUT, 0, 0);
	assert(http_get("https://a.example/", body, sizeof(body), &h) == 0 && h.attempts == 2 && h.elapsed_ms == 200);
	play(TIMED_OUT, TIMED_OUT, TIMED_OUT);
	assert(http_get("https://a.example/", body, sizeof(body), &h) == TIMED_OUT);
	assert(made == HTTP_ATTEMPTS && h.attempts == HTTP_ATTEMPTS && h.error == TIMED_OUT);
	/* Not after a cancel */
	play(TIMED_OUT, 0, 0);
	cancel_at = 1;
	assert(http_get("https://a.example/", body, sizeof(body), &h) == TIMED_OUT && made == 1);

	/* A tile: a fresh URL, and the judge's state */
	CheckResult r;
	memset(&r, 0, sizeof(r));
	play(0, 0, 0);
	check_http_protocol(3, body, &r);
	assert(r.state == CHECK_PASS && r.http_code == 200 && strstr(last_url, "check=1234") != NULL);
	assert(strncmp(last_url, check_endpoint(3), strlen(check_endpoint(3))) == 0 && last_capacity == sizeof(body));
	play(REFUSED, 0, 0);
	check_http_protocol(0, body, &r);
	assert(r.state == CHECK_FAIL && r.message[0] != '\0');
	assert(strcmp(check_protocol_display(0, &r, 1).label, "Blocked") == 0);
	assert(strcmp(check_protocol_display(3, &r, 1).label, "TLS error") == 0);

	/* A fetch: the body unless only its status is wanted, and the host that answered */
	size_t length = 99;
	char reached[64];
	memset(&r, 0, sizeof(r));
	play(0, 0, 0);
	assert(check_http_fetch("https://b.example/", 0, body, &length, reached, sizeof(reached), &r) == 0);
	assert(length == 5 && strcmp(body, "hello") == 0 && strcmp(reached, "reached.example") == 0);
	play(0, 0, 0);
	assert(check_http_fetch("https://b.example/", 1, body, &length, NULL, 0, &r) == 0);
	assert(length == 0 && last_capacity == 0);
	play(REFUSED, 0, 0);
	assert(check_http_fetch("https://b.example/", 1, body, &length, reached, sizeof(reached), &r) == REFUSED);
	assert(r.error == REFUSED && r.message[0] != '\0');

	/* Cancelling stops the run and http.c's request, until the next run */
	check_http_cancel();
	assert(check_http_stopped() && cancelled);
	check_http_reset();
	assert(!check_http_stopped() && !cancelled);
	puts("check_http: PASS");
	return 0;
}
