/* vitals-boot: the PSP's kernel plugin. It makes the firmware load vitals' libhttp and libssl in
 * place of Sony's, in games and in the XMB alike.
 *
 * Every PRX the firmware loads, whether a game asks for it through sceUtilityLoadModule or the XMB
 * loads it by path, is opened by the module manager through IoFileMgrForKernel's sceIoOpen. The
 * plugin points the module manager's import of that one function at its own, which opens
 * vitals' file whenever flash0:/kd/libhttp.prx or libssl.prx is asked for and vitals' file
 * exists, and passes everything else through. Without the file, Sony's library loads as before, so
 * each can be tried on its own: vitals' libssl under Sony's libhttp, for one */

#include <pspkernel.h>
#include <pspsdk.h>
#include <pspiofilemgr.h>
#include <systemctrl.h>
#include <string.h>

PSP_MODULE_INFO("vitals_boot", PSP_MODULE_KERNEL, 0, 1);

#define LOG_PATH "ms0:/vitals/boot.txt"
#define NID_IO_OPEN 0x109F50BC /* IoFileMgrForKernel sceIoOpen, unchanged since 1.x */
/* SystemCtrlForKernel's sctrlHENFindImport, as ARK-5 exports it (the hash of its name). The SDK's
 * stub imports it under 0x39DF1C8B, which ARK-5 doesn't export, so it's found at run time */
#define NID_FIND_IMPORT 0xE6B0F656
#define MIPS_J(target) (0x08000000 | (((u32)(target) >> 2) & 0x03FFFFFF))

typedef struct
{
	const char *sony;
	const char *vitals;
} Replacement;

static const Replacement replacements[] = {
	{"flash0:/kd/libhttp.prx", "ms0:/vitals/libhttp.prx"},
	{"flash0:/kd/libssl.prx", "ms0:/vitals/libssl.prx"},
};

/* Appends a line straight to the log. Only called on a redirect and at start-up, which are rare */
static void log_text(const char *first, const char *second)
{
	SceUID fd = sceIoOpen(LOG_PATH, PSP_O_WRONLY | PSP_O_CREAT | PSP_O_APPEND, 0777);
	if (fd < 0)
		return;
	sceIoWrite(fd, first, strlen(first));
	if (second != NULL)
		sceIoWrite(fd, second, strlen(second));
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

/* Diagnostic: the file of ours the module manager has open, whose every use is logged, to find
 * what the firmware does to a flash module that the memory stick's file fails (0x80020846) */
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

/* The module manager's check that a module's device may load modules (0x208007): flash answers
 * it, the memory stick doesn't know it, so the load is refused. For vitals' file, flash's answer */
#define IOCTL_LOAD_DEVICE 0x208007

static int module_ioctl(SceUID fd, unsigned int command, void *in, int in_size, void *out, int out_size)
{
	if (fd == ours && command == IOCTL_LOAD_DEVICE) {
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

/* The module manager's sceIoOpen. Runs in the loader's (kernel) context */
static SceUID module_open(const char *path, int flags, SceMode mode)
{
	if (path != NULL) {
		for (unsigned int i = 0; i < sizeof(replacements) / sizeof(replacements[0]); i++) {
			if (!same_path(path, replacements[i].sony))
				continue;
			SceUID fd = sceIoOpen(replacements[i].vitals, flags, mode);
			if (fd >= 0) {
				ours = fd;
				log_text("loading ", replacements[i].vitals);
				return fd;
			}
			log_text("not found, Sony's loads: ", replacements[i].vitals);
			break;
		}
	}
	return sceIoOpen(path, flags, mode);
}

int module_start(SceSize args, void *argp)
{
	(void)args;
	(void)argp;
	typedef u32 (*FindImport)(const char *mod_name, const char *library, u32 nid);
	FindImport find_import = (FindImport)sctrlHENFindFunction("SystemControl", "SystemCtrlForKernel", NID_FIND_IMPORT);
	if (find_import == NULL) {
		log_text("vitals-boot 0.1: SystemControl's sctrlHENFindImport was not found; nothing replaced", NULL);
		return 0;
	}
	u32 stub = find_import("sceModuleManager", "IoFileMgrForKernel", NID_IO_OPEN);
	if (stub == 0) {
		log_text("vitals-boot 0.1: the module manager's sceIoOpen import was not found; nothing replaced",
				 NULL);
		return 0;
	}
	_sw(MIPS_J(module_open), stub);
	_sw(0, stub + 4); /* nop in the delay slot */
	static const struct {
		u32 nid;
		void *hook;
		const char *name;
	} hooks[] = {
		{0x6A638D83, module_read, "sceIoRead"},       {0x27EB27B8, module_lseek, "sceIoLseek"},
		{0x68963324, module_lseek32, "sceIoLseek32"}, {0x63632449, module_ioctl, "sceIoIoctl"},
		{0x810C4BC3, module_close, "sceIoClose"},
	};
	for (unsigned int i = 0; i < sizeof(hooks) / sizeof(hooks[0]); i++) {
		u32 at = find_import("sceModuleManager", "IoFileMgrForKernel", hooks[i].nid);
		if (at == 0) {
			log_text("  not imported by the module manager: ", hooks[i].name);
			continue;
		}
		_sw(MIPS_J(hooks[i].hook), at);
		_sw(0, at + 4);
	}
	sctrlFlushCache();
	log_text("vitals-boot 0.1: watching module loads", NULL);
	return 0;
}
