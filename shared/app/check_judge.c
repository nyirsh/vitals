/* How the PS3 and the PSP judge and show the TLS tiles (check_judge.h) */

#include "check_judge.h"

#include <stdio.h>

void check_protocol_judge(unsigned version, CheckResult *r)
{
	(void)version;
	if (r->http_code == 200 && r->error == 0) {
		r->state = CHECK_PASS;
		snprintf(r->message, sizeof(r->message), "HTTP %d", r->http_code);
	} else if (r->http_code > 0 && r->error == 0) {
		/* Redirects aren't followed, as on the Vita */
		r->state = CHECK_FAIL;
		snprintf(r->message, sizeof(r->message), "HTTP %d (no redirect followed)", r->http_code);
	} else {
		r->state = CHECK_FAIL;
		check_request_failure(r, "");
	}
}

/* TLS 1.0 and 1.1 are refused by vitals on purpose: a refusal there is the secure answer, shown
 * as a block, once TLS 1.3 shows vitals is the one answering */
CheckProtocolDisplay check_protocol_display(unsigned version, const CheckResult *r, int vitals_enabled)
{
	CheckProtocolDisplay display = {r->state, "Waiting", NULL, r->state};
	switch (r->state) {
	case CHECK_PASS:
		display.label = "Connected";
		display.qualifier = version < 2 ? "insecure" : "secure";
		if (version < 2)
			display.style = display.detail_style = CHECK_WARNING;
		break;
	case CHECK_FAIL:
		if (version < 2 && vitals_enabled == 1 && !check_unreachable(r->error)) {
			display.style = display.detail_style = CHECK_PASS;
			display.label = "Blocked";
			display.qualifier = "secure";
		} else if (check_unreachable(r->error)) {
			display.label = "Unreachable";
		} else {
			display.label = check_failure_label(r);
		}
		break;
	case CHECK_RUNNING:
		display.label = "Checking...";
		break;
	case CHECK_INFO:
		display.label = "Not tested";
		break;
	default:
		break;
	}
	return display;
}

unsigned check_request_ms(const CheckResult *r)
{
	return r->elapsed_ms;
}

int check_request_unreachable(const CheckResult *r)
{
	return check_unreachable(r->error);
}
