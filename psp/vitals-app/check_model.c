/* The connection test's judgements on the PSP (check_model.h). What's the same on every console (the
 * endpoints, the badssl.com battery, the TLS report's parser) is shared/app/model.c */

#include "check_model.h"

#include <stdio.h>
#include <string.h>

int check_unreachable(int error)
{
	uint32_t e = (uint32_t)error;
	return e == 0x80431068u || e == 0x80431063u || (e >= 0x80436000u && e <= 0x804360ffu) ||
	       (e & 0xffff0000u) == 0x80410000u;
}

int check_timed_out(int error)
{
	return (uint32_t)error == 0x80431068u;
}

static int certificate_error(const CheckResult *r)
{
	return (uint32_t)r->error == 0x80431075u && (uint32_t)r->ssl_error == 0x80435060u;
}

const char *check_error_name(int e, int ssl, unsigned detail)
{
	/* The detail's flags aren't known on the PSP yet (the Vita's meanings didn't hold: every site,
	 * good or bad, gave 0x2C); check_request_failure shows them */
	(void)detail;
	if ((uint32_t)e == 0x80431075u && (uint32_t)ssl == 0x80435060u)
		return "Certificate rejected";
	if ((uint32_t)e == 0x80431075u && (uint32_t)ssl == 0x80435061u)
		return "TLS handshake failed";
	if ((uint32_t)e == 0x80431075u && (uint32_t)ssl == 0x80435062u)
		return "TLS connection error";
	if ((uint32_t)e >= 0x80436000u && (uint32_t)e <= 0x804360ffu)
		return "DNS lookup failed";
	switch ((uint32_t)e) {
	case 0:
		return "OK";
	case 0x80431001u:
		/* What vitals' stand-in libhttp answers everything with */
		return "libhttp not ready";
	case 0x80431068u:
		return "Request timed out";
	case 0x80431080u:
		return "Request cancelled";
	case 0x80431075u:
		return "TLS request failed";
	case 0x80431063u:
		return "Network failure";
	case 0x80431060u:
	case 0x80433060u:
		return "Invalid URL";
	default:
		return (e & 0xffff0000u) == 0x80410000u ? "No network connection" : "Request failed";
	}
}

void check_request_failure(CheckResult *r, const char *prefix)
{
	if (certificate_error(r)) {
		snprintf(r->message, sizeof(r->message), "%sCertificate rejected (flags 0x%02X)", prefix, r->ssl_detail);
		return;
	}
	snprintf(r->message, sizeof(r->message), "%s%s (0x%08X)", prefix, check_error_name(r->error, r->ssl_error, r->ssl_detail),
	         (unsigned)r->error);
}

void check_protocol_judge(unsigned version, CheckResult *r)
{
	(void)version;
	if (r->http_code == 200 && r->error == 0) {
		r->state = CHECK_PASS;
		snprintf(r->message, sizeof(r->message), "HTTP %d", r->http_code);
	} else if (r->http_code > 0 && r->error == 0) {
		r->state = CHECK_FAIL;
		snprintf(r->message, sizeof(r->message), "HTTP %d (no redirect followed)", r->http_code);
	} else {
		r->state = CHECK_FAIL;
		check_request_failure(r, "");
	}
}

/* TLS 1.0 and 1.1 refused once vitals answers (TLS 1.3 connecting says so) is the secure answer */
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
		} else if (check_unreachable(r->error))
			display.label = "Unreachable";
		else if (certificate_error(r))
			display.label = "Cert error";
		else if ((uint32_t)r->error == 0x80431075u)
			display.label = "TLS error";
		else
			display.label = "Failed";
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

void check_protocol_detail(unsigned version, const CheckResult *r, char *text, size_t capacity)
{
	(void)version;
	if (r->message[0] != '\0')
		snprintf(text, capacity, "%s", r->message);
	else
		snprintf(text, capacity, "%s", r->state == CHECK_RUNNING ? "Testing..." : "-");
}

void check_request_codes(const CheckResult *r, char *text, size_t capacity)
{
	if (r->error || r->ssl_error)
		snprintf(text, capacity, "0x%08X / 0x%08X", (unsigned)r->error, (unsigned)r->ssl_error);
	else
		snprintf(text, capacity, "%s", r->state == CHECK_PASS ? "OK" : "-");
}

unsigned check_request_ms(const CheckResult *r)
{
	return r->elapsed_ms;
}

int check_request_unreachable(const CheckResult *r)
{
	return check_unreachable(r->error);
}
