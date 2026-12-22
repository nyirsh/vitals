/* vitals-boot: the PSP's kernel plugin. It makes the firmware load vitals' libhttp and libssl in
 * place of Sony's, in games and in the XMB alike.
 *
 * Every PRX the firmware loads, whether a game asks for it through sceUtilityLoadModule or the XMB
 * loads it by path, is opened by the module manager through IoFileMgrForKernel's sceIoOpen. The
 * plugin points the module manager's import of that one function at its own, which opens
 * vitals' file whenever flash0:/kd/libhttp.prx or libssl.prx is asked for and vitals' file
 * exists, and passes everything else through. Without the file, Sony's library loads as before, so
 * each can be tried on its own: vitals' libssl under Sony's libhttp, for one.
 *
 * The utility module loads them into a block sized for Sony's, which vitals' libssl doesn't fit:
 * at start the plugin grows the utility's size for each module whose file is there.
 *
 * ms0:/vitals/flags/tls.off and http.off (the app's Options) leave Sony's libssl or libhttp, each
 * on its own, read at start, so from the next restart: vitals' libhttp does its TLS on Sony's
 * libssl too (vitals-http/src/tls_sony.c).
 *
 * It also applies the DNS rules, ms0:/vitals/dns.txt, to every lookup (dns.c).
 *
 * Its log, ms0:/vitals/boot.txt, follows the debug output the app sets (flags/debug.<level>), as
 * libssl's and libhttp's do: Off writes nothing, Basic what it replaced and the utility's blocks,
 * Full each of the module manager's calls on vitals' files too.
 *
 * All of these are on the storage ARK loaded the plugin from: ms0:, or on a PSP Go also its built-in
 * ef0: (use_storage) */

#include <pspkernel.h>
#include <pspsdk.h>
#include <pspiofilemgr.h>
#include <pspinit.h>
#include <systemctrl.h>
#include <string.h>

#include "dns.h"
#include "vitals/storage.h"

PSP_MODULE_INFO("vitals_boot", PSP_MODULE_KERNEL, 0, 1);

/* The card's paths, made the built-in storage's at start when that's where vitals is (use_storage) */
static char log_path[] = "ms0:/vitals/boot.txt";
static char debug_basic_path[] = "ms0:/vitals/flags/debug.1";
static char debug_full_path[] = "ms0:/vitals/flags/debug.2";
#define NID_IO_OPEN 0x109F50BC /* IoFileMgrForKernel sceIoOpen, unchanged since 1.x */
/* SystemCtrlForKernel's sctrlHENFindImport, as ARK-5 exports it (the hash of its name). The SDK's
 * stub imports it under 0x39DF1C8B, which ARK-5 doesn't export, so it's found at run time */
#define NID_FIND_IMPORT 0xE6B0F656
#define MIPS_J(target) (0x08000000 | (((u32)(target) >> 2) & 0x03FFFFFF))

typedef struct
{
	const char *sony;
	char vitals[32];
	char off[32]; /* the flag that leaves Sony's */
} Replacement;

static Replacement replacements[] = {
	{"flash0:/kd/libhttp.prx", "ms0:/vitals/libhttp.prx", "ms0:/vitals/flags/http.off"},
	{"flash0:/kd/libssl.prx", "ms0:/vitals/libssl.prx", "ms0:/vitals/flags/tls.off"},
};
#define REPLACEMENT_COUNT (sizeof(replacements) / sizeof(replacements[0]))
/* Each replacement's off flag, as read at start */
static int sony_library[REPLACEMENT_COUNT];

/* The debug output, read at start: 0 Off, 1 Basic, 2 Full */
static int log_level;

/* Appends a line straight to the log. Only called on a redirect and at start-up, which are rare */
static void log_text(const char *first, const char *second)
{
	if (log_level == 0)
		return;
	SceUID fd = sceIoOpen(log_path, PSP_O_WRONLY | PSP_O_CREAT | PSP_O_APPEND, 0777);
	if (fd < 0)
		return;
	sceIoWrite(fd, first, strlen(first));
	if (second != NULL)
		sceIoWrite(fd, second, strlen(second));
	sceIoWrite(fd, "\r\n", 2);
	sceIoClose(fd);
}

static void log_parts(const char *a, const char *b, const char *c, const char *d)
{
	if (log_level == 0)
		return;
	SceUID fd = sceIoOpen(log_path, PSP_O_WRONLY | PSP_O_CREAT | PSP_O_APPEND, 0777);
	if (fd < 0)
		return;
	const char *parts[4] = {a, b, c, d};
	for (int i = 0; i < 4 && parts[i] != NULL; i++)
		sceIoWrite(fd, parts[i], strlen(parts[i]));
	sceIoWrite(fd, "\r\n", 2);
	sceIoClose(fd);
}

static int same_path(const char *a, const char *b)
{
	for (; *a != '\0' && *b != '\0'; a++, b++) {
		char x = *a >= 'A' && *a <= 'Z' ? *a + 32 : *a;
		char y = *b >= 'A' && *b <= 'Z' ? *b + 32 : *b;
		if (x != y)
			return 0;
	}
	return *a == *b;
}

/* The file of ours the module manager has open: its device check is answered as flash's (module_ioctl),
 * and at Full each of its uses is logged, as when finding what the firmware does to a flash module
 * that the memory stick's file failed (0x80020846) */
static SceUID ours = -1;

static void log_call(const char *what, u32 a, u32 b, u32 result)
{
	static const char digits[] = "0123456789ABCDEF";
	char line[64];
	char *at = line;
	u32 values[3] = {a, b, result};
	static const char *const names[3] = {" ", " ", " -> "};
	for (int v = 0; v < 3; v++) {
		for (const char *n = names[v]; *n != '\0'; n++)
			*at++ = *n;
		*at++ = '0';
		*at++ = 'x';
		for (int shift = 28; shift >= 0; shift -= 4)
			*at++ = digits[(values[v] >> shift) & 0xF];
	}
	*at = '\0';
	if (log_level >= 2)
		log_text(what, line);
}

static int module_read(SceUID fd, void *data, SceSize size)
{
	int rc = sceIoRead(fd, data, size);
	if (fd == ours)
		log_call("  read", size, 0, (u32)rc);
	return rc;
}

static SceOff module_lseek(SceUID fd, SceOff offset, int whence)
{
	SceOff rc = sceIoLseek(fd, offset, whence);
	if (fd == ours)
		log_call("  lseek", (u32)offset, (u32)whence, (u32)rc);
	return rc;
}

static int module_lseek32(SceUID fd, int offset, int whence)
{
	int rc = sceIoLseek32(fd, offset, whence);
	if (fd == ours)
		log_call("  lseek32", (u32)offset, (u32)whence, (u32)rc);
	return rc;
}

/* The module manager's check that a module's device may load modules: 0x208007 when it loads into
 * a block (sceKernelLoadModuleToBlock, the utility's way), 0x208006 otherwise
 * (sceKernelLoadModuleForKernel). Flash answers them, the memory stick doesn't know them, so the
 * load is refused. For vitals' file, flash's answer */
static int module_ioctl(SceUID fd, unsigned int command, void *in, int in_size, void *out, int out_size)
{
	if (fd == ours && (command == 0x208006 || command == 0x208007)) {
		log_call("  ioctl (answered as flash)", command, (u32)in_size, 0);
		return 0;
	}
	int rc = sceIoIoctl(fd, command, in, in_size, out, out_size);
	if (fd == ours)
		log_call("  ioctl", command, (u32)in_size, (u32)rc);
	return rc;
}

static int module_close(SceUID fd)
{
	int rc = sceIoClose(fd);
	if (fd == ours) {
		log_call("  close", 0, 0, (u32)rc);
		ours = -1;
	}
	return rc;
}

/* Diagnostic: the utility's loads into its blocks (sceKernelLoadModuleToBlock), logged for vitals'
 * files with the block's size and address, to tell why one is refused */
typedef SceUID (*LoadToBlock)(const char *path, SceUID block, SceUID *new_block, int flag, void *option);
typedef int (*QueryBlock)(SceUID block, u32 *info);
static LoadToBlock load_to_block;
static QueryBlock query_block;
static int opened_ours;

static SceUID utility_load_to_block(const char *path, SceUID block, SceUID *new_block, int flag, void *option)
{
	u32 info[14] = {sizeof(info)}; /* SceSysmemMemoryBlockInfo: addr at 40, memSize at 44 */
	int queried = query_block != NULL ? query_block(block, info) : -1;
	opened_ours = 0;
	SceUID id = load_to_block(path, block, new_block, flag, option);
	if (!opened_ours && log_level >= 2 && path != NULL) {
		log_text("  into a utility block: ", path);
		log_call("  (size, address)", queried < 0 ? (u32)queried : info[11], info[10], (u32)id);
	}
	if (opened_ours)
		log_call("  into the utility's block (size, address)", queried < 0 ? (u32)queried : info[11], info[10],
				 (u32)id);
	return id;
}

static int flag_exists(const char *path)
{
	SceIoStat status;
	return sceIoGetstat(path, &status) >= 0;
}

/* Diagnostic, at Full: every module file the module manager opens, with the user partition's free
 * memory then (all of it, and its largest piece), to tell a load that has no room left */
typedef SceSize (*FreeMemory)(void);
static FreeMemory total_free, largest_free;

static void log_other_open(const char *path, SceUID fd)
{
	if (log_level < 2 || path == NULL)
		return;
	log_text("open ", path);
	log_call("  user memory free, largest ->", total_free != NULL ? total_free() : 0,
			 largest_free != NULL ? largest_free() : 0, (u32)fd);
}

/* The module manager's sceIoOpen. Runs in the loader's (kernel) context */
static SceUID module_open(const char *path, int flags, SceMode mode)
{
	if (path != NULL) {
		for (unsigned int i = 0; i < REPLACEMENT_COUNT; i++) {
			if (!same_path(path, replacements[i].sony) || sony_library[i])
				continue;
			SceUID fd = sceIoOpen(replacements[i].vitals, flags, mode);
			if (fd >= 0) {
				ours = fd;
				opened_ours = 1;
				log_text("loading ", replacements[i].vitals);
				return fd;
			}
			log_text("not found, Sony's loads: ", replacements[i].vitals);
			break;
		}
	}
	SceUID fd = sceIoOpen(path, flags, mode);
	log_other_open(path, fd);
	return fd;
}

/* What a module takes of the block it's loaded into: the module manager wants room for the larger
 * of its file and its loaded segments (vitals' modules are plain ELF). 0 if it can't be read */
static u32 module_size(const char *path)
{
	SceUID fd = sceIoOpen(path, PSP_O_RDONLY, 0);
	if (fd < 0)
		return 0;
	u32 header[0x34 / 4];
	u32 size = 0;
	if (sceIoRead(fd, header, sizeof(header)) == sizeof(header) && header[0] == 0x464C457F) {
		u32 phoff = header[0x1C / 4];
		u32 phnum = header[0x2C / 4] & 0xFFFF;
		for (u32 i = 0; i < phnum && i < 8; i++) {
			u32 ph[8];
			if (sceIoLseek32(fd, (int)(phoff + i * 32), PSP_SEEK_SET) < 0 || sceIoRead(fd, ph, sizeof(ph)) != sizeof(ph))
				break;
			if (ph[0] == 1 && ph[2] + ph[5] > size) /* PT_LOAD: vaddr + memsz */
				size = ph[2] + ph[5];
		}
		int file = sceIoLseek32(fd, 0, PSP_SEEK_END);
		if (file > 0 && (u32)file > size)
			size = (u32)file;
	}
	sceIoClose(fd);
	return size;
}

static u32 find_word(u32 from, u32 to, u32 value)
{
	for (u32 at = from; at + 4 <= to; at += 4)
		if (_lw(at) == value)
			return at;
	return 0;
}

/* The utility module (sceUtilityLoadModule, sceUtilityLoadNetModule) loads each group of modules
 * into one block it allocates beforehand, of a size it keeps for the group in its data: 0x44000 for
 * libssl's, 0x28000 for libhttp's on 6.61. The module manager refuses a module bigger than what's
 * left of the block, before reading it. Each group's record (24 bytes) is
 *   u16 loaded, u8 count, u8 flags, prerequisites, modules (records whose first word is the path),
 *   u32 block size, ...
 * Grows the block of vitals' module's group only when the module doesn't fit it, to what it takes:
 * one that fits (as vitals' release builds do) leaves the game all the memory Sony's left it (the
 * block is the module's alone: a libssl of 0x43F62 bytes loaded into libssl's 0x44000). `near` is an
 * address in the utility module (one of its import stubs); its strings and data are within 64 KiB
 * after it */
static void grow_utility_block(u32 near, const Replacement *replacement)
{
	u32 ours = module_size(replacement->vitals);
	if (ours == 0)
		return;
	u32 from = near & ~3u, to = from + 0x10000;
	u32 length = strlen(replacement->sony) + 1;
	u32 path = 0;
	for (u32 at = from; at + length <= to && path == 0; at += 4)
		if (memcmp((const void *)at, replacement->sony, length) == 0)
			path = at;
	u32 entry = path != 0 ? find_word(from, to, path) : 0;
	u32 group = 0;
	for (u32 at = from; entry != 0 && (at = find_word(at, to, entry)) != 0; at += 4) {
		u32 candidate = at - 8;
		u32 size = _lw(candidate + 12);
		if ((_lw(candidate) & 0xFFFF) == 0 && size >= 0x1000 && size <= 0x100000 && (size & 0xFFF) == 0) {
			group = candidate;
			break;
		}
	}
	if (group == 0) {
		log_text("  the utility's block size was not found; not grown: ", replacement->sony);
		return;
	}
	u32 before = _lw(group + 12);
	if (ours <= before) {
		log_call("  utility block kept: the module fits", before, ours, before);
		return;
	}
	u32 after = (ours + 0xFFF) & ~0xFFFu;
	_sw(after, group + 12);
	log_call("  utility block grown", before, ours, after);
}

/* Where vitals is: ARK gives a plugin its own path as it starts it. Without one, wherever the plugin's
 * file is, as libssl and libhttp look for it (common/src/storage.c) */
static int use_storage(SceSize args, const void *argp)
{
	int storage = args > 4 ? vitals_storage_of(argp) : -1;
	if (storage < 0)
		storage = vitals_storage_find(flag_exists);
	vitals_storage_move(log_path, storage);
	vitals_storage_move(debug_basic_path, storage);
	vitals_storage_move(debug_full_path, storage);
	for (unsigned int i = 0; i < REPLACEMENT_COUNT; i++) {
		vitals_storage_move(replacements[i].vitals, storage);
		vitals_storage_move(replacements[i].off, storage);
	}
	return storage;
}

int module_start(SceSize args, void *argp)
{
	int storage = use_storage(args, argp);
	log_level = flag_exists(debug_full_path) ? 2 : flag_exists(debug_basic_path) ? 1 : 0;
	/* sceKernelTotalFreeMemSize and sceKernelMaxFreeMemSize: the user partition's */
	total_free = (FreeMemory)sctrlHENFindFunction("sceSystemMemoryManager", "SysMemUserForUser", 0xF919F628);
	largest_free = (FreeMemory)sctrlHENFindFunction("sceSystemMemoryManager", "SysMemUserForUser", 0xA291F107);
	/* ARK starts it in the XMB (PLUGINS.TXT's vsh line) and as each game starts (its game line) */
	log_text(sceKernelInitKeyConfig() == PSP_INIT_KEYCONFIG_VSH ? "vitals-boot 0.2: starting in the XMB"
	                                                            : "vitals-boot 0.2: starting in a game",
	         NULL);
	FindImport find_import = (FindImport)sctrlHENFindFunction("SystemControl", "SystemCtrlForKernel", NID_FIND_IMPORT);
	if (find_import == NULL) {
		log_text("vitals-boot 0.2: SystemControl's sctrlHENFindImport was not found; nothing replaced", NULL);
		return 0;
	}
	for (unsigned int i = 0; i < REPLACEMENT_COUNT; i++)
		if ((sony_library[i] = flag_exists(replacements[i].off)))
			log_text("vitals-boot 0.2: Sony's library loads, as asked by ", replacements[i].off);
	u32 stub = find_import("sceModuleManager", "IoFileMgrForKernel", NID_IO_OPEN);
	if (stub == 0) {
		log_text("vitals-boot 0.2: the module manager's sceIoOpen import was not found; nothing replaced",
				 NULL);
		return 0;
	}
	_sw(MIPS_J(module_open), stub);
	_sw(0, stub + 4); /* nop in the delay slot */
	/* sceIoIoctl's makes vitals' files load, and sceIoClose's ends that for the file; the others only
	 * log, so they're Full's */
	static const struct {
		u32 nid;
		void *hook;
		const char *name;
	} hooks[] = {
		{0x63632449, module_ioctl, "sceIoIoctl"},     {0x810C4BC3, module_close, "sceIoClose"},
		{0x6A638D83, module_read, "sceIoRead"},       {0x27EB27B8, module_lseek, "sceIoLseek"},
		{0x68963324, module_lseek32, "sceIoLseek32"},
	};
	unsigned int hook_count = log_level >= 2 ? sizeof(hooks) / sizeof(hooks[0]) : 2;
	for (unsigned int i = 0; i < hook_count; i++) {
		u32 at = find_import("sceModuleManager", "IoFileMgrForKernel", hooks[i].nid);
		if (at == 0) {
			log_text("  not imported by the module manager: ", hooks[i].name);
			continue;
		}
		_sw(MIPS_J(hooks[i].hook), at);
		_sw(0, at + 4);
	}
	/* sceKernelLoadModuleToBlock's import: an address in the utility module */
	u32 utility = find_import("sceUtility_Driver", "ModuleMgrForKernel", 0xD4EE2D26);
	load_to_block = (LoadToBlock)sctrlHENFindFunction("sceModuleManager", "ModuleMgrForKernel", 0xD4EE2D26);
	query_block = (QueryBlock)sctrlHENFindFunction("sceSystemMemoryManager", "SysMemForKernel", 0xE860BE8F);
	/* Its loads into the blocks, logged at Full */
	if (utility != 0 && load_to_block != NULL && log_level >= 2) {
		_sw(MIPS_J(utility_load_to_block), utility);
		_sw(0, utility + 4);
	}
	if (utility == 0)
		log_text("  the utility module was not found; its blocks are not grown", NULL);
	else
		for (unsigned int i = 0; i < REPLACEMENT_COUNT; i++)
			if (!sony_library[i])
				grow_utility_block(utility, &replacements[i]);
	dns_start(find_import, log_parts, storage);
	sctrlFlushCache();
	log_text("vitals-boot 0.2: watching module loads", NULL);
	return 0;
}
