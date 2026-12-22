/* The states of the switches every console has (console.h), in the words the Options show */

#include "console.h"

const ConsoleSwitchState console_tls_states[2] = {
	{"On", "vitals TLS enabled", CONSOLE_TONE_USUAL, 0},
	{"Off", "Sony TLS enabled", CONSOLE_TONE_RED, 1},
};

const ConsoleSwitchState console_http_states[3] = {
	{"On", "vitals HTTP and redirects enabled", CONSOLE_TONE_USUAL, 0},
	{"Redirects off", "vitals HTTP enabled, redirects disabled", CONSOLE_TONE_ORANGE, 2},
	{"Off", "Sony HTTP enabled, no redirects", CONSOLE_TONE_RED, 1},
};

const ConsoleSwitchState console_dns_states[2] = {
	{"On", "vitals DNS rules enabled", CONSOLE_TONE_USUAL, 0},
	{"Off", "vitals DNS rules disabled", CONSOLE_TONE_RED, 1},
};

const ConsoleSwitchState console_resumption_states[3] = {
	{"Safe", "TLS 1.3 sessions resumed with a fresh key exchange", CONSOLE_TONE_USUAL, 0},
	{"Fast", "Also TLS 1.2 sessions, and TLS 1.3 without a key exchange", CONSOLE_TONE_ORANGE, 2},
	{"Off", "No session resumed: every handshake a full one", CONSOLE_TONE_RED, 1},
};
