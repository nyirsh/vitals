/* The DNS rules (ms0:/vitals/dns.txt) on the PSP, as the Vita and the PS3 apply them: the shared
 * engine (../../shared/dns/dns_rules.c) decides, here in the kernel, and every lookup's query and
 * answer pass through it.
 *
 * Sony's resolver (pspnet_resolver.prx, sceNetResolver) is a user module, as the network stack under
 * it is: there's no kernel call all lookups pass through, as there is on the other consoles, and a
 * user module can't call into the kernel's memory. So when the resolver starts, the plugin loads
 * vitals_dns.prx, a user module of a few functions (../vitals-dns), and points the resolver's
 * imports of sceNetInetSendto and sceNetInetRecvfrom at its own. Those hand each DNS message to
 * vitalsDnsQuery and vitalsDnsAnswer below, system calls, and send or give back what comes out.
 * Every lookup through sceNetResolver is covered: games', libhttp's (Sony's and vitals'), the
 * system's.
 *
 * The list is read again at most every 5 seconds, when a lookup comes; ms0:/vitals/flags/dns.off
 * turns the rules off the same way */

#include "dns.h"

#include "dns_rules.h"
#include "vitals/storage.h"

#include <pspkernel.h>
#include <pspsdk.h>
#include <pspiofilemgr.h>
#include <pspthreadman_kernel.h>
#include <systemctrl.h>
#include <string.h>

/* The card's, or the PSP Go's built-in storage's (dns_start) */
static char g_list_path[] = "ms0:/vitals/dns.txt";
static char g_off_path[] = "ms0:/vitals/flags/dns.off";
static char g_module_path[] = "ms0:/vitals/vitals_dns.prx";
#define DNS_MODULE_NAME "vitals_dns"
#define RESOLVER_MODULE "sceNetResolver_Library"
/* sceNetInet's, as the resolver imports them, and vitals_dns.prx's (VitalsDnsHook, the first 4
 * bytes of SHA-1 of each name) */
#define NID_SENDTO 0x05038FC7
#define NID_RECVFROM 0xC91142E4
#define NID_HOOK_SENDTO 0x082C26B7
#define NID_HOOK_RECVFROM 0xF46655B7
#define MIPS_J(target) (0x08000000 | (((u32)(target) >> 2) & 0x03FFFFFF))

static FindImport g_find_import;
static DnsLog g_log;
static STMOD_HANDLER g_previous;
static SceUID g_lock = -1;
static VitalsDnsRules g_rules;
static unsigned char g_message[VITALS_DNS_MESSAGE_MAX], g_out[VITALS_DNS_MESSAGE_MAX];

/* The list, as the engine reads it in parts; none while dns.off is there */
static int read_list(unsigned int offset, void *buffer, unsigned int size)
{
	SceIoStat status;
	if (offset == 0 && sceIoGetstat(g_off_path, &status) >= 0)
		return -1;
	SceUID fd = sceIoOpen(g_list_path, PSP_O_RDONLY, 0);
	if (fd < 0)
		return fd;
	int rc = sceIoLseek32(fd, (int)offset, PSP_SEEK_SET);
	if (rc >= 0)
		rc = sceIoRead(fd, buffer, size);
	sceIoClose(fd);
	return rc;
}

/* A system call's buffer: all of it in user memory (the caller's k1 says it's a user call) */
static int user_buffer(u32 k1, const void *pointer, u32 size)
{
	u32 at = (u32)pointer;
	if ((k1 & 0x100000) == 0)
		return pointer != NULL;
	return pointer != NULL && at + size >= at && ((at | (at + size)) & 0x80000000u) == 0;
}

int vitalsDnsQuery(int socket, const void *message, unsigned int length, void *out, unsigned int capacity)
{
	u32 k1 = pspSdkSetK1(0);
	int result = 0;
	if (length > VITALS_DNS_MESSAGE_MAX || !user_buffer(k1, message, length) || !user_buffer(k1, out, capacity) ||
	    g_lock < 0) {
		pspSdkSetK1(k1);
		return 0;
	}
	char name[VITALS_DNS_HOST_MAX], target[VITALS_DNS_HOST_MAX];
	unsigned type = 0;
	target[0] = '\0';
	sceKernelWaitSema(g_lock, 1, NULL);
	memcpy(g_message, message, length);
	size_t out_length = 0;
	int named = vitals_dns_query_name(g_message, length, name, sizeof(name), &type) == 0;
	VitalsDnsQueryAction action =
	    vitals_dns_rules_query(&g_rules, 0, socket, g_message, length, (int64_t)sceKernelGetSystemTimeWide(), g_out,
	                           sizeof(g_out), &out_length, target, sizeof(target));
	if (action == VITALS_DNS_RENAMED && out_length <= capacity) {
		memcpy(out, g_out, out_length);
		result = (int)out_length;
	}
	sceKernelSignalSema(g_lock, 1);
	if (named && action != VITALS_DNS_PASS)
		g_log("dns: ", name, " -> ", target);
	pspSdkSetK1(k1);
	return result;
}

int vitalsDnsAnswer(int socket, void *buffer, unsigned int length, unsigned int capacity)
{
	u32 k1 = pspSdkSetK1(0);
	int result = 0;
	if (capacity > VITALS_DNS_MESSAGE_MAX)
		capacity = VITALS_DNS_MESSAGE_MAX;
	if (length > capacity || !user_buffer(k1, buffer, capacity) || g_lock < 0) {
		pspSdkSetK1(k1);
		return 0;
	}
	sceKernelWaitSema(g_lock, 1, NULL);
	if (vitals_dns_rules_waiting(&g_rules, 0, socket)) {
		memcpy(g_message, buffer, length);
		size_t size = vitals_dns_rules_answer(&g_rules, 0, socket, g_message, length,
		                                      (int64_t)sceKernelGetSystemTimeWide(), g_out, capacity);
		if (size > 0) {
			memcpy(buffer, g_out, size);
			result = (int)size;
		}
	}
	sceKernelSignalSema(g_lock, 1);
	pspSdkSetK1(k1);
	return result;
}

/* Points one of the resolver's imports at vitals_dns.prx's function: 1 when done */
static int point_import(u32 nid, u32 hook_nid, const char *name)
{
	u32 stub = g_find_import(RESOLVER_MODULE, "sceNetInet", nid);
	u32 hook = sctrlHENFindFunction(DNS_MODULE_NAME, "VitalsDnsHook", hook_nid);
	if (stub == 0 || hook == 0) {
		g_log("dns: not hooked (the resolver's import or vitals_dns's function wasn't found): ", name, NULL, NULL);
		return 0;
	}
	_sw(MIPS_J(hook), stub);
	_sw(0, stub + 4);
	return 1;
}

/* Loads vitals_dns.prx (once: it stays until the game ends) and hooks the resolver: in a thread of
 * its own, as the module manager can't load a module while it's starting one */
static int hook_resolver(SceSize args, void *argp)
{
	(void)args, (void)argp;
	if (sceKernelFindModuleByName(DNS_MODULE_NAME) == NULL) {
		SceUID id = sceKernelLoadModule(g_module_path, 0, NULL);
		int status = 0;
		int rc = id < 0 ? id : sceKernelStartModule(id, 0, NULL, &status, NULL);
		if (rc < 0) {
			g_log("dns: ", g_module_path, " wasn't loaded; the DNS rules don't apply", NULL);
			sceKernelExitDeleteThread(0);
			return 0;
		}
	}
	int hooked = point_import(NID_SENDTO, NID_HOOK_SENDTO, "sendto") &&
	             point_import(NID_RECVFROM, NID_HOOK_RECVFROM, "recvfrom");
	sctrlFlushCache();
	if (hooked)
		g_log("dns: the resolver's lookups go through the DNS rules (", g_list_path, ")", NULL);
	sceKernelExitDeleteThread(0);
	return 0;
}

static int module_starting(SceModule *module)
{
	if (strcmp(module->modname, RESOLVER_MODULE) == 0) {
		/* Ahead of the game's threads, so it's done before the resolver's first lookup */
		SceUID thread = sceKernelCreateThread("vitals_dns_hook", hook_resolver, 0x10, 0x1000, 0, NULL);
		if (thread >= 0)
			sceKernelStartThread(thread, 0, NULL);
	}
	return g_previous != NULL ? g_previous(module) : 0;
}

void dns_start(FindImport find_import, DnsLog log, int storage)
{
	vitals_storage_move(g_list_path, storage);
	vitals_storage_move(g_off_path, storage);
	vitals_storage_move(g_module_path, storage);
	g_find_import = find_import;
	g_log = log;
	vitals_dns_rules_init(&g_rules, read_list);
	g_lock = sceKernelCreateSema("vitals_dns", 0, 1, 1, NULL);
	g_previous = sctrlHENSetStartModuleHandler(module_starting);
}
