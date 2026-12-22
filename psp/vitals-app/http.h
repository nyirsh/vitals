#ifndef VITALS_PSP_HTTP_H
#define VITALS_PSP_HTTP_H

#include <stddef.h>
#include <stdint.h>

/* HTTPS through the system's libhttp, as a game makes it: the net modules loaded through the
 * utility module (where vitals-boot swaps in vitals' libhttp), Sony's libssl, the flash's CAs */

typedef struct {
	/* The response's status, 0 without one; the request's error (libhttp's), 0 when it worked */
	int http_code, error;
	/* sceHttpsGetSslError's after a TLS failure (0x80431075) */
	int ssl_error;
	unsigned ssl_detail;
	unsigned elapsed_ms, attempts;
	size_t length;
	/* The URL the request went to, the redirect list applied (vitals' libhttp's vitalsHttpGetUrl);
	 * "" under Sony's */
	char reached[320];
} HttpResult;

/* The WLAN switch is off: only a PSP Go, through a phone over Bluetooth, can connect */
int http_wlan_off(void);
/* The network's modules and stack started, without connecting: 0, or the error */
int http_network_prepare(void);
/* 1 while the PSP has an IP address */
int http_network_online(void);
/* Ends the connection, or one being made, and waits for that, at most 5 seconds */
void http_network_drop(void);
/* The network modules, the stack and the first connection the system settings have, when the PSP isn't
 * online already, waiting up to 20 seconds for an IP address and asking stop (or NULL) as it waits: 0, or the error */
int http_network_wait(int (*stop)(void));
/* The network, then libssl and libhttp with the flash's CAs: 0, or the failing call's result */
int http_open(void);
void http_close(void);
/* Which libhttp is loaded: 1 vitals', 0 Sony's, -1 none or unknown; its version in version */
int http_library(char *version, size_t size);
/* GET url into body (capacity bytes, NUL-terminated; 0 reads no body), certificate checks on,
 * redirects not followed. A request that times out is made again, up to HTTP_ATTEMPTS in all. 0 when
 * a response came (any status), else the last attempt's error, also in result->error */
#define HTTP_ATTEMPTS 3
int http_get(const char *url, char *body, size_t capacity, HttpResult *result);
/* One attempt at it, and whether http_cancel was called: what shared/app/check_http.c makes http_get of */
int http_get_once(const char *url, char *body, size_t capacity, HttpResult *result);
int http_cancelled(void);
/* Ends the request in progress, and any made after it until http_reset_cancel, from another thread */
void http_cancel(void);
void http_reset_cancel(void);
uint64_t http_now_ms(void);

#endif
