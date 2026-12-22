/* HTTPS through the system's libhttp (http.h): what a PSP game does, so that with vitals installed
 * its libhttp answers */

#include "http.h"
#include "storage_psp.h"
#include "vitals_paths.h"
#include "check_model.h"

#include "vitals/log.h"

#include <pspkernel.h>
#include <pspnet.h>
#include <pspnet_apctl.h>
#include <pspnet_inet.h>
#include <pspnet_resolver.h>
#include <psphttp.h>
#include <pspssl.h>
#include <psputility.h>
#include <pspwlan.h>
#include <stdio.h>
#include <string.h>

/* Not in pspsdk's psphttp.h */
int sceHttpsGetSslError(int id, int *error, unsigned int *detail);

/* What LittleBigPlanet gives them (measured on a PSP-1000, 6.61) */
#define SSL_POOL_SIZE 0x28000
#define HTTP_POOL_SIZE 0x25800
#define USER_AGENT "vitals/" VITALS_VERSION " (PSP)"
#define TIMEOUT_US (5u * 1000u * 1000u)

static int modules_ready, stack_ready, libraries_ready, ssl_ready;
static SceUID guard = -1;
static volatile int cancelled;
static int current = -1;

uint64_t http_now_ms(void)
{
	return sceKernelGetSystemTimeWide() / 1000u;
}

static void lock(void)
{
	if (guard >= 0)
		sceKernelWaitSema(guard, 1, NULL);
}

static void unlock(void)
{
	if (guard >= 0)
		sceKernelSignalSema(guard, 1);
}

/* Diagnostic, while vitals' libhttp doesn't load through sceUtilityLoadNetModule: loads it from
 * vitals' folder as a plain module, logging each step, to tell a problem of the module's from
 * one of the firmware's load path. On success the test goes on with it, as with the system's */
static int load_vitals_directly(int utility_error)
{
	char buffer[PSP_PATH_MAX];
	const char *path = psp_path(VITALS_LIBHTTP, buffer);
	SceUID id = sceKernelLoadModule(path, 0, NULL);
	VITALS_LOG("diagnostic: sceKernelLoadModule(%s): 0x%08X, user memory free %u", path,
	           (unsigned)id, (unsigned)sceKernelTotalFreeMemSize());
	if (id < 0)
		return utility_error;
	int status = 0;
	int rc = sceKernelStartModule(id, 0, NULL, &status, NULL);
	VITALS_LOG("diagnostic: sceKernelStartModule: 0x%08X, module_start 0x%08X", (unsigned)rc, (unsigned)status);
	return rc < 0 ? utility_error : 0;
}

/* libssl before libhttp, which imports it */
static int load_modules(void)
{
	static const int modules[] = {PSP_NET_MODULE_COMMON,    PSP_NET_MODULE_INET, PSP_NET_MODULE_PARSEURI,
	                              PSP_NET_MODULE_PARSEHTTP, PSP_NET_MODULE_SSL,  PSP_NET_MODULE_HTTP};
	for (unsigned i = 0; i < sizeof(modules) / sizeof(modules[0]); ++i) {
		int rc = sceUtilityLoadNetModule(modules[i]);
		VITALS_LOG("sceUtilityLoadNetModule(%d): 0x%08X, user memory free %u, largest block %u", modules[i],
		           (unsigned)rc, (unsigned)sceKernelTotalFreeMemSize(), (unsigned)sceKernelMaxFreeMemSize());
		/* 0x80110F01: loaded already */
		if (rc < 0 && modules[i] == PSP_NET_MODULE_HTTP && (unsigned)rc != 0x80110F01u)
			rc = load_vitals_directly(rc);
		if (rc < 0 && (unsigned)rc != 0x80110F01u)
			return rc;
	}
	return 0;
}

int http_wlan_off(void)
{
	return sceWlanGetSwitchState() == 0;
}

int http_network_prepare(void)
{
	int rc;
	if (!modules_ready) {
		if ((rc = load_modules()) < 0)
			return rc;
		modules_ready = 1;
	}
	if (!stack_ready) {
		if ((rc = sceNetInit(128 * 1024, 42, 4 * 1024, 42, 4 * 1024)) < 0 || (rc = sceNetInetInit()) < 0 ||
		    (rc = sceNetResolverInit()) < 0 || (rc = sceNetApctlInit(0x8000, 48)) < 0) {
			VITALS_LOG("network stack: 0x%08X", (unsigned)rc);
			return rc;
		}
		stack_ready = 1;
	}
	return 0;
}

static int network_state(void)
{
	int state = PSP_NET_APCTL_STATE_DISCONNECTED;
	return stack_ready && sceNetApctlGetState(&state) >= 0 ? state : PSP_NET_APCTL_STATE_DISCONNECTED;
}

int http_network_online(void)
{
	return network_state() == PSP_NET_APCTL_STATE_GOT_IP;
}

void http_network_drop(void)
{
	if (network_state() == PSP_NET_APCTL_STATE_DISCONNECTED)
		return;
	int rc = sceNetApctlDisconnect();
	uint64_t deadline = http_now_ms() + 5000;
	while (network_state() != PSP_NET_APCTL_STATE_DISCONNECTED && http_now_ms() < deadline)
		sceKernelDelayThread(50 * 1000);
	VITALS_LOG("disconnected: 0x%08X, state %d", (unsigned)rc, network_state());
}

int http_network_wait(int (*stop)(void))
{
	int rc = http_network_prepare();
	if (rc < 0)
		return rc;
	int state = network_state();
	if (state == PSP_NET_APCTL_STATE_GOT_IP)
		return 0;
	/* With the switch off, Network Settings' connection would only be waited for */
	if (http_wlan_off()) {
		VITALS_LOG("the WLAN switch is off");
		return (int)0x80410A05;
	}
	/* The first connection in Network Settings */
	if (state == PSP_NET_APCTL_STATE_DISCONNECTED && (rc = sceNetApctlConnect(1)) < 0) {
		VITALS_LOG("sceNetApctlConnect: 0x%08X", (unsigned)rc);
		return rc;
	}
	uint64_t deadline = http_now_ms() + 20000;
	for (;;) {
		if ((rc = sceNetApctlGetState(&state)) < 0)
			return rc;
		if (state == PSP_NET_APCTL_STATE_GOT_IP) {
			VITALS_LOG("network up");
			return 0;
		}
		if ((stop != NULL && stop()) || http_now_ms() > deadline) {
			VITALS_LOG("no IP address (state %d)", state);
			/* SCE_NET_APCTL_ERROR_NOT_CONNECTED, as the PS3's */
			return (int)0x80410A05;
		}
		sceKernelDelayThread(100 * 1000);
	}
}

int http_open(void)
{
	if (libraries_ready)
		return 0;
	int rc = http_network_wait(NULL);
	if (rc < 0)
		return rc;
	if (guard < 0 && (guard = sceKernelCreateSema("vitals http", 0, 1, 1, NULL)) < 0)
		return guard;
	/* A failure here shows in the TLS tiles' errors: vitals' libhttp has its own TLS */
	rc = sceSslInit(SSL_POOL_SIZE);
	ssl_ready = rc >= 0;
	VITALS_LOG("sceSslInit: 0x%08X", (unsigned)rc);
	if ((rc = sceHttpInit(HTTP_POOL_SIZE)) < 0) {
		VITALS_LOG("sceHttpInit: 0x%08X", (unsigned)rc);
		return rc;
	}
	if ((rc = sceHttpsInit(0, 0, 0, 0)) < 0) {
		VITALS_LOG("sceHttpsInit: 0x%08X", (unsigned)rc);
		sceHttpEnd();
		return rc;
	}
	rc = sceHttpsLoadDefaultCert(0, 0);
	VITALS_LOG("libhttp ready, sceHttpsLoadDefaultCert: 0x%08X", (unsigned)rc);
	libraries_ready = 1;
	return 0;
}

void http_close(void)
{
	if (libraries_ready) {
		sceHttpsEnd();
		sceHttpEnd();
		libraries_ready = 0;
	}
	if (ssl_ready)
		sceSslEnd();
	ssl_ready = 0;
}

/* vitals' libhttp keeps Sony's module name; its version is vitals' (0.x), Sony's 6.61 one is 2.1 */
int http_library(char *version, size_t size)
{
	version[0] = '\0';
	SceUID ids[128];
	int count = 0;
	if (sceKernelGetModuleIdList(ids, sizeof(ids), &count) < 0)
		return -1;
	for (int i = 0; i < count && i < 128; ++i) {
		SceKernelModuleInfo info;
		memset(&info, 0, sizeof(info));
		info.size = sizeof(info);
		if (sceKernelQueryModuleInfo(ids[i], &info) < 0 || strcmp(info.name, "SceHttp_Library") != 0)
			continue;
		snprintf(version, size, "%u.%u", info.version[1], info.version[0]);
		return info.version[1] < 2;
	}
	return -1;
}

void http_cancel(void)
{
	lock();
	cancelled = 1;
	if (current >= 0)
		sceHttpAbortRequest(current);
	unlock();
}

void http_reset_cancel(void)
{
	lock();
	cancelled = 0;
	unlock();
}

/* vitals' libhttp's (imports.S) */
int vitalsHttpGetUrl(int request, char *url, unsigned int size, unsigned int *required);

static int fetch_once(const char *url, char *body, size_t capacity, HttpResult *result)
{
	memset(result, 0, sizeof(*result));
	if (capacity != 0)
		body[0] = '\0';
	uint64_t started = http_now_ms();
	int connection = -1, request = -1, rc;
	int template = sceHttpCreateTemplate(USER_AGENT, 1, 1);
	if (template < 0) {
		rc = template;
		goto done;
	}
	/* As the other consoles': 5 seconds each way, redirects not followed, nothing kept */
	sceHttpSetResolveTimeOut(template, TIMEOUT_US);
	sceHttpSetConnectTimeOut(template, TIMEOUT_US);
	sceHttpSetSendTimeOut(template, TIMEOUT_US);
	sceHttpSetRecvTimeOut(template, TIMEOUT_US);
	sceHttpDisableRedirect(template);
	sceHttpDisableKeepAlive(template);
	sceHttpDisableCookie(template);
	if ((rc = connection = sceHttpCreateConnectionWithURL(template, url, 0)) < 0)
		goto done;
	if ((rc = request = sceHttpCreateRequestWithURL(connection, PSP_HTTP_METHOD_GET, (char *)url, 0)) < 0)
		goto done;
	sceHttpAddExtraHeader(request, "Cache-Control", "no-cache", 0);
	lock();
	if (cancelled)
		rc = (int)0x80431080;
	else
		current = request;
	unlock();
	if (rc < 0)
		goto done;
	rc = sceHttpSendRequest(request, NULL, 0);
	unsigned int required = 0;
	if (vitalsHttpGetUrl(request, result->reached, sizeof(result->reached), &required) < 0)
		result->reached[0] = '\0';
	if (rc >= 0) {
		int status = 0;
		rc = sceHttpGetStatusCode(request, &status);
		if (rc >= 0)
			result->http_code = status;
	}
	while (rc >= 0 && capacity != 0 && result->length + 1 < capacity) {
		int read = sceHttpReadData(request, body + result->length, capacity - 1 - result->length);
		if (read < 0)
			rc = read;
		if (read <= 0)
			break;
		result->length += (size_t)read;
	}
	if (capacity != 0)
		body[result->length] = '\0';
	if ((unsigned)rc == 0x80431075u) {
		int ssl_error = 0;
		unsigned detail = 0;
		if (sceHttpsGetSslError(request, &ssl_error, &detail) >= 0) {
			result->ssl_error = ssl_error;
			result->ssl_detail = detail;
		}
	}
done:
	lock();
	current = -1;
	if (cancelled && rc >= 0 && result->http_code == 0)
		rc = (int)0x80431080;
	unlock();
	if (request >= 0)
		sceHttpDeleteRequest(request);
	if (connection >= 0)
		sceHttpDeleteConnection(connection);
	if (template >= 0)
		sceHttpDeleteTemplate(template);
	result->elapsed_ms = (unsigned)(http_now_ms() - started);
	if (rc < 0) {
		result->error = rc;
		return rc;
	}
	return 0;
}

int http_get(const char *url, char *body, size_t capacity, HttpResult *result)
{
	unsigned elapsed = 0, attempts = 0;
	int rc;
	do {
		rc = fetch_once(url, body, capacity, result);
		elapsed += result->elapsed_ms;
		++attempts;
		VITALS_VERBOSE("GET %s: rc 0x%08X, HTTP %d, ssl 0x%08X/0x%08X, %u ms", url, (unsigned)rc, result->http_code,
		               (unsigned)result->ssl_error, result->ssl_detail, result->elapsed_ms);
		if (cancelled)
			break;
	} while (rc < 0 && check_timed_out(rc) && attempts < HTTP_ATTEMPTS);
	result->elapsed_ms = elapsed;
	result->attempts = attempts;
	return rc;
}
