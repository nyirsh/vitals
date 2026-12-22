/* The persistent stores, Sony's flash1:/net/http/auth.dat and cookie.dat, through sceHttpStorage
 * (http_storage.prx, which the browser loads around its use of them), as Sony's libhttp reaches
 * them, in their format: a u32 length, the MD5 of the body that long, then records of a u8 tag, a
 * u16 length and its data. See ../../docs/libhttp-browser.md, section 11 */

#include "vh.h"

#include <pspiofilemgr.h>
#include <psprtc.h>
#include <psputils.h>
#include <pspthreadman.h>
#include <string.h>

/* http_storage.prx's (imports.S): the first argument picks the file, VH_STORE_AUTH or
 * VH_STORE_COOKIE. Unresolved (the module not loaded) each answers 0x8002013A */
int sceHttpStorageOpen(int index, int flags, int mode);
int sceHttpStorageClose(int index);
int sceHttpStorageRead(int index, void *data, unsigned int size);
int sceHttpStorageWrite(int index, const void *data, unsigned int size);
SceOff sceHttpStorageLseek(int index, SceOff offset, int whence);
int sceHttpStorageGetstat(int index, SceIoStat *stat);

/* Sony's flags: write, create and truncate (with Sony's 0x02000000), and read */
#define OPEN_CREATE 0x02000602
#define OPEN_READ 0x01
#define HEADER_SIZE 20u

/* One store open at a time, as Sony's single busy flag: sceHttpLoad/Save* meanwhile answer
 * VH_ERROR_BUSY */
static SceUID busy = -1;
static int index_open = -1, failed;
static unsigned int body_length, left;
static SceKernelUtilsMd5Context md5;
static unsigned char buffer[1024];
static unsigned int buffered;

int vh_store_init(void)
{
	if (busy < 0)
		busy = sceKernelCreateSema("vitals http store", 0, 1, 1, NULL);
	return busy < 0 ? busy : 0;
}

static int take(void)
{
	return busy >= 0 && sceKernelPollSema(busy, 1) >= 0 ? 0 : VH_ERROR_BUSY;
}

static void give_back(void)
{
	if (index_open >= 0)
		sceHttpStorageClose(index_open);
	index_open = -1;
	sceKernelSignalSema(busy, 1);
}

long long vh_time(void)
{
	u64 tick = 0;
	sceRtcGetCurrentTick(&tick);
	return vh_time_from_tick(tick);
}

long long vh_time_from_tick(unsigned long long tick)
{
	/* An sceRtc tick counts microseconds from the year 1 */
	return (long long)(tick / 1000000ull) - 62135596800ll;
}

unsigned long long vh_tick_from_time(long long time)
{
	return (unsigned long long)(time + 62135596800ll) * 1000000ull;
}

void vh_md5(const void *data, size_t size, unsigned char digest[16])
{
	sceKernelUtilsMd5Digest((u8 *)data, (u32)size, digest);
}

/* ---- writing ---- */

static void flush(void)
{
	if (buffered != 0 && !failed && sceHttpStorageWrite(index_open, buffer, buffered) != (int)buffered)
		failed = 1;
	buffered = 0;
}

static void put(const void *data, unsigned int size)
{
	sceKernelUtilsMd5BlockUpdate(&md5, (u8 *)data, size);
	body_length += size;
	if (size > sizeof(buffer) - buffered)
		flush();
	if (size > sizeof(buffer)) {
		if (!failed && sceHttpStorageWrite(index_open, data, size) != (int)size)
			failed = 1;
		return;
	}
	memcpy(buffer + buffered, data, size);
	buffered += size;
}

int vh_store_write_begin(int index)
{
	int rc = take();
	if (rc < 0)
		return rc;
	rc = sceHttpStorageOpen(index, OPEN_CREATE, 0644);
	if (rc < 0) {
		VH_LOG("store %d: not opened to write: 0x%08X", index, (unsigned)rc);
		give_back();
		return rc;
	}
	index_open = index;
	failed = 0;
	buffered = 0;
	body_length = 0;
	/* The header's place, written last */
	static const unsigned char blank[HEADER_SIZE];
	if (sceHttpStorageWrite(index, blank, sizeof(blank)) != (int)sizeof(blank))
		failed = 1;
	sceKernelUtilsMd5BlockInit(&md5);
	return 0;
}

void vh_store_record(unsigned int tag, const void *data, unsigned int length)
{
	if (length > 0xFFFFu)
		return;
	unsigned char head[3] = {(unsigned char)tag, (unsigned char)length, (unsigned char)(length >> 8)};
	put(head, sizeof(head));
	if (length != 0)
		put(data, length);
}

int vh_store_write_end(void)
{
	flush();
	unsigned char header[HEADER_SIZE];
	header[0] = (unsigned char)body_length;
	header[1] = (unsigned char)(body_length >> 8);
	header[2] = (unsigned char)(body_length >> 16);
	header[3] = (unsigned char)(body_length >> 24);
	sceKernelUtilsMd5BlockResult(&md5, header + 4);
	if (!failed && ((int)sceHttpStorageLseek(index_open, 0, PSP_SEEK_SET) != 0 ||
	                sceHttpStorageWrite(index_open, header, sizeof(header)) != (int)sizeof(header)))
		failed = 1;
	int index = index_open;
	give_back();
	VH_VERBOSE("store %d: %u bytes written%s", index, body_length, failed ? ", failing" : "");
	return failed ? VH_ERROR_NETWORK : 0;
}

/* ---- reading ---- */

static int read_exact(void *data, unsigned int size)
{
	return sceHttpStorageRead(index_open, data, size) == (int)size ? 0 : -1;
}

int vh_store_read_begin(int index)
{
	int rc = take();
	if (rc < 0)
		return rc;
	SceIoStat status;
	memset(&status, 0, sizeof(status));
	if ((rc = sceHttpStorageGetstat(index, &status)) < 0 || (rc = sceHttpStorageOpen(index, OPEN_READ, 0)) < 0) {
		VH_VERBOSE("store %d: none (0x%08X)", index, (unsigned)rc);
		give_back();
		return 0;
	}
	index_open = index;
	unsigned char header[HEADER_SIZE], digest[16];
	if (read_exact(header, sizeof(header)) < 0)
		goto none;
	body_length = header[0] | header[1] << 8 | header[2] << 16 | (unsigned int)header[3] << 24;
	if (status.st_size < (SceOff)HEADER_SIZE || (unsigned long long)(status.st_size - HEADER_SIZE) < body_length)
		goto none;
	/* The body's MD5, then back to its start */
	sceKernelUtilsMd5BlockInit(&md5);
	for (unsigned int done = 0; done < body_length;) {
		unsigned int size = body_length - done < sizeof(buffer) ? body_length - done : sizeof(buffer);
		if (read_exact(buffer, size) < 0)
			goto none;
		sceKernelUtilsMd5BlockUpdate(&md5, buffer, size);
		done += size;
	}
	sceKernelUtilsMd5BlockResult(&md5, digest);
	if (memcmp(digest, header + 4, sizeof(digest)) != 0 ||
	    (int)sceHttpStorageLseek(index, HEADER_SIZE, PSP_SEEK_SET) != (int)HEADER_SIZE)
		goto none;
	left = body_length;
	return 1;
none:
	VH_LOG("store %d: unreadable or failing its check: left out", index);
	give_back();
	return 0;
}

int vh_store_read_next(unsigned int *tag, void *data, unsigned int size, unsigned int *length)
{
	unsigned char head[3];
	if (left < sizeof(head) || read_exact(head, sizeof(head)) < 0)
		return 0;
	left -= sizeof(head);
	unsigned int whole = head[1] | head[2] << 8;
	if (whole > left)
		return 0;
	left -= whole;
	*tag = head[0];
	*length = whole;
	unsigned int keep = whole < size ? whole : size;
	if (keep != 0 && read_exact(data, keep) < 0)
		return 0;
	/* What doesn't fit, passed over */
	for (unsigned int skip = whole - keep; skip != 0;) {
		unsigned int part = skip < sizeof(buffer) ? skip : sizeof(buffer);
		if (read_exact(buffer, part) < 0)
			return 0;
		skip -= part;
	}
	return 1;
}

void vh_store_read_end(void)
{
	give_back();
}
