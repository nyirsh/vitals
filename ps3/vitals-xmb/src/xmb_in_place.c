/* vitals' libssl and libhttp in the XMB's own code: written over its libhttp and SSL-C, one run of
 * code (xmb_493.h's block) that only their 315 exports reach, from the image
 * vitals-xmb/tools/xmb_image.py makes (system/xmb_image.bin). Nothing loaded beside the XMB's own
 * code, so the XMB pays only for vitals' data (64 KB pages), not for a second copy of TLS and HTTP.
 *
 * 1. The XMB checked, reading only: the block is what the image was made for (its checksum), every
 *    call into it from outside and every export descriptor is where and what xmb_493.h says.
 * 2. The image read through once for its checksum, then again to load it: its data into pages of
 *    its own, the data's fixups applied (its address), its imports given the descriptors the system's
 *    loader gave this plugin's own imports of the same functions (the in-place build imports them all,
 *    trim_stubs.py --imports-of), the exports and starts read and checked.
 * 3. Before writing: a copy of the block (to put back), the XMB checked again (its block, and SSL and
 *    HTTP not started), and the system's turnoff marker written, so a boot this takes down leaves
 *    the XMB alone on the next; and vitals' own, xmb-in-place.pending, which a restart of the XMB
 *    alone finds too, deleted once the XMB's menu is up (xmb.c): found at a start, it becomes
 *    xmb-tls.off (vitals_xmb_pending_found).
 * 4. The code streamed over the block: each piece with its fixups, and the XMB's binary search (the
 *    one function of the block the rest of the XMB calls directly) copied from the XMB into its
 *    place; each piece read back.
 * 5. libssl's and libhttp's module_start called, then the XMB's callers pointed at vitals': each
 *    export's descriptor given vitals' code and TOC, each call a bl to its island, the search's
 *    caller a bl to its copy, and the search's own descriptor (the XMB exports it, stdc's bsearch,
 *    to the modules it loads) its copy's code. Anything failing before the callers are all pointed puts the XMB back
 *    as it was; vitals' data pages stay the XMB's once a module has started.
 *
 * A dry run (VITALS_XMB_DRY_RUN) does 1, 2 and 4, writes nothing, logs the data's address and the
 * checksums of the code and data it would write (the data's before its imports, which are this
 * console's): vitals-xmb/tools/xmb_dry_run.py makes the same from the image on the Mac. With
 * logging on it also lists the XMB's pointers into the block (pointer_scan). Its memory goes back
 * after */

#include "vitals/log.h"
#include <stddef.h>
#include <stdint.h>

#include <ppu-lv2.h>

#include "vitals_log.h"
#include "vitals_paths.h"
#include "xmb.h"
#include "xmb_493.h"
#include "xmb_in_place.h"

#define LV2_FS_OPEN 801
#define LV2_FS_READ 802
#define LV2_FS_CLOSE 804
#define LV2_FS_RENAME 812
#define LV2_FS_UNLINK 814
#define LV2_O_WRONLY 0x1
#define LV2_O_CREAT 0x40
#define LV2_MEMORY_ALLOCATE 348
#define LV2_MEMORY_FREE 349
#define LV2_MEMORY_SIZE 352
#define PAGE (64u * 1024u)
#define PAGES_64K 0x200u

#define IMAGE_MAGIC 0x56584D49u /* "VXMI" */
#define IMAGE_VERSION 1u
#define DATA_FLAG 0x80000000u
#define ADDR32 1u
#define ADDR16_LO 4u
#define ADDR16_HI 5u
#define ADDR16_HA 6u
#define ADDR64 38u
#define EXPORT_COUNT (XMB_SSL_COUNT + XMB_HTTP_COUNT)
#define START_COUNT 2u
/* At most two pages of data (68 KB now; 128 KB with room) */
#define DATA_MAX (2u * PAGE)

/* The scratch page: reads, then the code's fixups (all of them are read before the code), then the
 * exports */
#define IO_SIZE (16u * 1024u)
#define EXPORTS_BYTES (EXPORT_COUNT * 16u)
#define FIXUP_CAPACITY ((PAGE - IO_SIZE - EXPORTS_BYTES) / 12u)

typedef struct ImageHeader {
	uint32_t magic, version, block_start, block_size, block_fnv1a, code_size, data_file_size, data_size,
	    fixup_count, import_count, export_count, start_count, keep, keep_size, bridge, body_fnv1a;
} ImageHeader;

typedef struct Fixup {
	uint32_t location, kind, addend;
} Fixup;

typedef struct Export {
	uint32_t library, nid, descriptor, island;
} Export;

static const char *const k_import_libraries[] = {"sysPrxForUser", "sys_net", "sys_fs"};

static uint32_t word_at(uint32_t address)
{
	return *(volatile const uint32_t *)(uintptr_t)address;
}

static uint32_t fnv1a(uint32_t hash, const uint8_t *data, uint32_t size)
{
	for (uint32_t i = 0; i < size; ++i)
		hash = (hash ^ data[i]) * 0x01000193u;
	return hash;
}

static uint32_t free_memory(void)
{
	uint32_t info[2] = {0, 0};
	lv2syscall1(LV2_MEMORY_SIZE, (uint64_t)(uintptr_t)info);
	return info[1];
}

/* 64 KB pages of the XMB's memory, or 0 */
static uint32_t allocate(uint32_t size)
{
	uint32_t address = 0;
	lv2syscall3(LV2_MEMORY_ALLOCATE, size, PAGES_64K, (uint64_t)(uintptr_t)&address);
	return p1 == 0 ? address : 0;
}

static void release(uint32_t address)
{
	if (address != 0) {
		lv2syscall1(LV2_MEMORY_FREE, address);
	}
}

/* The image file, read through in order */
typedef struct Reader {
	int fd;
	uint32_t hash;
} Reader;

static int reader_open(Reader *reader)
{
	reader->fd = -1;
	reader->hash = 0x811C9DC5u;
	lv2syscall6(LV2_FS_OPEN, (uint64_t)(uintptr_t)VITALS_XMB_IMAGE, 0, (uint64_t)(uintptr_t)&reader->fd, 0, 0, 0);
	return p1 == 0;
}

static void reader_close(Reader *reader)
{
	if (reader->fd >= 0) {
		lv2syscall1(LV2_FS_CLOSE, reader->fd);
	}
	reader->fd = -1;
}

/* Exactly size bytes, or 0; what's read counts towards the body's checksum unless it's the header */
static int reader_read(Reader *reader, void *buffer, uint32_t size, int counted)
{
	uint8_t *at = buffer;
	while (size > 0) {
		uint64_t got = 0;
		lv2syscall4(LV2_FS_READ, reader->fd, (uint64_t)(uintptr_t)at, size, (uint64_t)(uintptr_t)&got);
		if (p1 != 0 || got == 0 || got > size)
			return 0;
		if (counted)
			reader->hash = fnv1a(reader->hash, at, (uint32_t)got);
		at += got;
		size -= (uint32_t)got;
	}
	return 1;
}

static int same_text(const char *a, const char *b)
{
	while (*a != '\0' && *a == *b)
		++a, ++b;
	return *a == *b;
}

/* This module's own import table (the linker's __libstubstart to __libstubend): the descriptor the
 * system's loader gave its import of library's NID, or 0 */
extern const uint8_t __libstubstart[], __libstubend[];

static uint32_t own_import(const char *library, uint32_t nid)
{
	/* The linker's .lib.stub.top, a word of 0, comes first: zero words are stepped over */
	for (const uint8_t *entry = __libstubstart; entry + 0x1C <= __libstubend;
	     entry += entry[0] != 0 ? entry[0] : 4) {
		if (entry[0] == 0)
			continue;
		const char *name = (const char *)(uintptr_t)word_at((uint32_t)(uintptr_t)entry + 0x10);
		if (name == NULL || !same_text(library, name))
			continue;
		uint32_t count = *(const uint16_t *)(entry + 6);
		uint32_t nids = word_at((uint32_t)(uintptr_t)entry + 0x14), slots = word_at((uint32_t)(uintptr_t)entry + 0x18);
		for (uint32_t i = 0; i < count; ++i)
			if (word_at(nids + 4 * i) == nid)
				return word_at(slots + 4 * i);
	}
	return 0;
}

/* One fixup's value written into buffer at offset, as the system's loader writes a relocation's;
 * 0 if it doesn't fit */
static int apply(uint8_t *buffer, uint32_t size, uint32_t offset, uint32_t kind, uint32_t value)
{
	switch (kind) {
	case ADDR32:
		if (offset % 4 != 0 || offset + 4 > size)
			return 0;
		*(uint32_t *)(buffer + offset) = value;
		return 1;
	case ADDR64:
		if (offset % 4 != 0 || offset + 8 > size)
			return 0;
		*(uint32_t *)(buffer + offset) = 0;
		*(uint32_t *)(buffer + offset + 4) = value;
		return 1;
	case ADDR16_LO:
	case ADDR16_HI:
	case ADDR16_HA:
		if (offset % 2 != 0 || offset + 2 > size)
			return 0;
		*(uint16_t *)(buffer + offset) = (uint16_t)(kind == ADDR16_LO ? value
		                                            : kind == ADDR16_HI ? value >> 16
		                                                                : (value + 0x8000u) >> 16);
		return 1;
	default:
		return 0;
	}
}

/* The XMB's export number i (xmb_493.h's numbering: SSL-C's, then libhttp's) */
static const XmbFunction *xmb_function(uint32_t i)
{
	return i < XMB_SSL_COUNT ? &k_xmb_ssl[i] : &k_xmb_http[i - XMB_SSL_COUNT];
}

/* The block's checksum is one of an XMB xmb_493.h is for (4.93's or 4.92's, which differ only inside
 * the block, which the image goes over whole) */
static int known_block(uint32_t hash)
{
	for (uint32_t i = 0; i < XMB_BLOCK_FNV1A_COUNT; ++i)
		if (hash == k_xmb_block_fnv1a[i])
			return 1;
	return 0;
}

/* 1. The XMB as xmb_493.h has it, at every place this would write or redirect */
static int xmb_ready(void)
{
	uint32_t hash = 0x811C9DC5u;
	for (uint32_t address = XMB_BLOCK_START; address < XMB_BLOCK_END; ++address)
		hash = (hash ^ *(volatile const uint8_t *)(uintptr_t)address) * 0x01000193u;
	if (!known_block(hash)) {
		VITALS_LOG("xmb: in place: not 4.92's or 4.93's XMB, the block's checksum is" " %08X", (unsigned)(hash));
		return 0;
	}
	for (uint32_t i = 0; i < XMB_CALL_COUNT; ++i)
		if (word_at(k_xmb_calls[i].site) != k_xmb_calls[i].instruction) {
			VITALS_LOG("xmb: in place: not 4.92's or 4.93's XMB, a call isn't there, at" " %08X", (unsigned)(k_xmb_calls[i].site));
			return 0;
		}
	for (uint32_t i = 0; i < XMB_KEEP_CALL_COUNT; ++i)
		if (word_at(k_xmb_keep_calls[i].site) != k_xmb_keep_calls[i].instruction) {
			VITALS_LOG("xmb: in place: not 4.92's or 4.93's XMB, a call isn't there, at" " %08X", (unsigned)(k_xmb_keep_calls[i].site));
			return 0;
		}
	for (uint32_t i = 0; i < XMB_KEEP_DESCRIPTOR_COUNT; ++i)
		if (word_at(k_xmb_keep_descriptors[i]) != XMB_KEEP) {
			VITALS_LOG("xmb: in place: not 4.92's or 4.93's XMB, bsearch's descriptor isn't there, at" " %08X", (unsigned)(k_xmb_keep_descriptors[i]));
			return 0;
		}
	uint32_t toc = word_at(k_xmb_ssl[0].descriptor + 4);
	for (uint32_t i = 0; i < XMB_DESCRIPTOR_COUNT; ++i) {
		const XmbDescriptor *d = &k_xmb_descriptors[i];
		if (d->export >= EXPORT_COUNT || word_at(d->address) != xmb_function(d->export)->code ||
		    word_at(d->address + 4) != toc) {
			VITALS_LOG("xmb: in place: not 4.92's or 4.93's XMB, a descriptor isn't there, at" " %08X", (unsigned)(d->address));
			return 0;
		}
	}
	VITALS_VERBOSE("xmb: in place: the block, its calls and descriptors are 4.92's or 4.93's; the XMB's TOC" " %08X", (unsigned)(toc));
	return 1;
}

/* 2. The image's own checksum, read through once */
static int image_intact(uint8_t *io)
{
	Reader reader;
	if (!reader_open(&reader)) {
		VITALS_LOG("xmb: in place: no image (system/xmb_image.bin)");
		return 0;
	}
	ImageHeader header;
	int ok = reader_read(&reader, &header, sizeof(header), 0);
	if (ok) {
		for (;;) {
			uint64_t got = 0;
			lv2syscall4(LV2_FS_READ, reader.fd, (uint64_t)(uintptr_t)io, IO_SIZE, (uint64_t)(uintptr_t)&got);
			if (p1 != 0) {
				ok = 0;
				break;
			}
			if (got == 0)
				break;
			reader.hash = fnv1a(reader.hash, io, (uint32_t)got);
		}
	}
	reader_close(&reader);
	if (!ok || header.magic != IMAGE_MAGIC || header.version != IMAGE_VERSION || reader.hash != header.body_fnv1a) {
		VITALS_LOG("xmb: in place: the image is damaged or of another version; its checksum" " %08X", (unsigned)(reader.hash));
		return 0;
	}
	return 1;
}

static int header_fits(const ImageHeader *h)
{
	if (h->block_start != XMB_BLOCK_START || h->block_size != XMB_BLOCK_END - XMB_BLOCK_START ||
	    h->block_fnv1a != XMB_BLOCK_FNV1A || h->keep_size != XMB_KEEP_SIZE) {
		VITALS_LOG("xmb: in place: the image was made for another XMB");
		return 0;
	}
	if (h->code_size > h->block_size || h->code_size % 4 != 0 || h->data_file_size > h->data_size ||
	    h->data_size > DATA_MAX || h->export_count != EXPORT_COUNT || h->start_count != START_COUNT ||
	    h->keep < h->block_start || h->keep + h->keep_size > h->block_start + h->code_size) {
		VITALS_LOG("xmb: in place: the image's sizes don't fit");
		return 0;
	}
	return 1;
}

/* Reads count rows of size bytes through io, handing each to row; 0 if one is refused */
typedef int (*RowFunction)(const uint8_t *row, void *context);

static int read_rows(Reader *reader, uint8_t *io, uint32_t count, uint32_t size, RowFunction row, void *context)
{
	uint32_t per_read = IO_SIZE / size;
	while (count > 0) {
		uint32_t rows = count < per_read ? count : per_read;
		if (!reader_read(reader, io, rows * size, 1))
			return 0;
		for (uint32_t i = 0; i < rows; ++i)
			if (!row(io + i * size, context))
				return 0;
		count -= rows;
	}
	return 1;
}

typedef struct Load {
	const ImageHeader *header;
	uint8_t *data;
	uint32_t data_address;
	Fixup *code_fixups;
	uint32_t code_fixup_count;
	Export *exports;
	uint32_t export_count;
	uint32_t starts[START_COUNT];
	uint32_t start_count;
	uint32_t failed_at;
} Load;

static int fixup_row(const uint8_t *row, void *context)
{
	Load *load = context;
	const Fixup *fixup = (const Fixup *)row;
	/* Any addend: a descriptor's TOC is 0x8000 into .toc, which can be past the data's end */
	load->failed_at = fixup->location;
	if (fixup->location & DATA_FLAG)
		return apply(load->data, load->header->data_size, fixup->location & ~DATA_FLAG, fixup->kind,
		             load->data_address + fixup->addend);
	/* The code's: kept for the stream, in order */
	if (load->code_fixup_count >= FIXUP_CAPACITY || fixup->location >= load->header->code_size || fixup->kind == ADDR64 ||
	    (load->code_fixup_count > 0 && fixup->location <= load->code_fixups[load->code_fixup_count - 1].location))
		return 0;
	load->code_fixups[load->code_fixup_count++] = *fixup;
	return 1;
}

static int import_row(const uint8_t *row, void *context)
{
	Load *load = context;
	const uint32_t *words = (const uint32_t *)row;
	uint32_t slot = words[0], library = words[1], nid = words[2];
	load->failed_at = nid;
	if (library >= sizeof(k_import_libraries) / sizeof(k_import_libraries[0]) || slot % 4 != 0 ||
	    slot + 4 > load->header->data_size)
		return 0;
	uint32_t descriptor = own_import(k_import_libraries[library], nid);
	if (descriptor == 0)
		return 0;
	*(uint32_t *)(load->data + slot) = descriptor;
	return 1;
}

static int export_row(const uint8_t *row, void *context)
{
	Load *load = context;
	const Export *e = (const Export *)row;
	uint32_t i = load->export_count;
	const XmbFunction *f = xmb_function(i);
	load->failed_at = i;
	if (f->library != e->library || f->nid != e->nid || e->descriptor + 8 > load->header->data_size ||
	    e->island < load->header->block_start || e->island >= load->header->block_start + load->header->code_size)
		return 0;
	load->exports[load->export_count++] = *e;
	return 1;
}

static int start_row(const uint8_t *row, void *context)
{
	Load *load = context;
	uint32_t descriptor = *(const uint32_t *)row;
	load->failed_at = descriptor;
	if (load->start_count >= START_COUNT || descriptor + 8 > load->header->data_size)
		return 0;
	load->starts[load->start_count++] = descriptor;
	return 1;
}

/* The turnoff marker the system writes a few seconds into each boot and deletes at a proper shutdown,
 * written now if it isn't there yet: a boot the writing takes down is one that "didn't end properly"
 * to the next, which leaves the XMB alone (vitals-boot/src/boot.c), however early it went down */
static int marked(const char *path)
{
	int fd = -1;
	lv2syscall6(LV2_FS_OPEN, (uint64_t)(uintptr_t)path, LV2_O_WRONLY | LV2_O_CREAT, (uint64_t)(uintptr_t)&fd, 0666, 0,
	            0);
	if (p1 != 0)
		return 0;
	{
		lv2syscall1(LV2_FS_CLOSE, fd);
	}
	return 1;
}

static int there(const char *path)
{
	int fd = -1;
	lv2syscall6(LV2_FS_OPEN, (uint64_t)(uintptr_t)path, 0, (uint64_t)(uintptr_t)&fd, 0, 0, 0);
	if (p1 != 0)
		return 0;
	{
		lv2syscall1(LV2_FS_CLOSE, fd);
	}
	return 1;
}

void vitals_xmb_pending_cleared(void)
{
	lv2syscall1(LV2_FS_UNLINK, (uint64_t)(uintptr_t)VITALS_XMB_IN_PLACE_PENDING);
}

int vitals_xmb_pending_found(void)
{
	if (!there(VITALS_XMB_IN_PLACE_PENDING))
		return 0;
	VITALS_LOG("xmb: in place: the last write over the XMB's code never got the XMB to its menu "
	           "(xmb-in-place.pending is there): xmb-tls.off from now on");
	if (there(VITALS_XMB_TLS_OFF)) {
		vitals_xmb_pending_cleared();
		return 1;
	}
	lv2syscall2(LV2_FS_RENAME, (uint64_t)(uintptr_t)VITALS_XMB_IN_PLACE_PENDING, (uint64_t)(uintptr_t)VITALS_XMB_TLS_OFF);
	if (p1 != 0) {
		/* The flag written anew, so it holds even if the rename didn't */
		(void)marked(VITALS_XMB_TLS_OFF);
		vitals_xmb_pending_cleared();
	}
	return 1;
}

static uint32_t branch_link(uint32_t site, uint32_t target)
{
	return 0x48000001u | ((target - site) & 0x03FFFFFCu);
}

/* What the XMB's memory holds at address, as size bytes at data */
static int reads_back(uint32_t address, const uint8_t *data, uint32_t size)
{
	for (uint32_t i = 0; i < size; ++i)
		if (*(volatile const uint8_t *)(uintptr_t)(address + i) != data[i])
			return 0;
	return 1;
}

static int write_checked(uint32_t address, const void *data, uint32_t size)
{
	return vitals_xmb_write_code(address, data, size) == 0 && reads_back(address, data, size);
}

/* The calls and descriptors put back as xmb_493.h has them, whatever was written of them */
static void redirects_undone(void)
{
	for (uint32_t i = 0; i < XMB_CALL_COUNT; ++i)
		(void)vitals_xmb_write_code(k_xmb_calls[i].site, &k_xmb_calls[i].instruction, 4);
	for (uint32_t i = 0; i < XMB_KEEP_CALL_COUNT; ++i)
		(void)vitals_xmb_write_code(k_xmb_keep_calls[i].site, &k_xmb_keep_calls[i].instruction, 4);
	for (uint32_t i = 0; i < XMB_KEEP_DESCRIPTOR_COUNT; ++i) {
		uint32_t keep = XMB_KEEP;
		(void)vitals_xmb_write_code(k_xmb_keep_descriptors[i], &keep, 4);
	}
	uint32_t toc = word_at(k_xmb_ssl[0].descriptor + 4);
	for (uint32_t i = 0; i < XMB_DESCRIPTOR_COUNT; ++i) {
		uint32_t words[2] = {xmb_function(k_xmb_descriptors[i].export)->code, toc};
		(void)vitals_xmb_write_code(k_xmb_descriptors[i].address, words, sizeof(words));
	}
}

/* The block as it was, from its copy */
static void block_restored(uint32_t backup)
{
	uint32_t size = XMB_BLOCK_END - XMB_BLOCK_START;
	int rc = vitals_xmb_write_code(XMB_BLOCK_START, (const void *)(uintptr_t)backup, size);
	if (rc != 0 || !reads_back(XMB_BLOCK_START, (const uint8_t *)(uintptr_t)backup, size))
		VITALS_LOG("xmb: in place: the XMB's own code couldn't be put back; it goes down when it next uses SSL or HTTP");
	else
		VITALS_LOG("xmb: in place: the XMB's own code put back");
}

/* 5. The XMB's callers to vitals': each export's descriptor gets vitals' function's (its code and
 * TOC), each call a bl to its island (which goes through the bridge, for the TOC), the binary search's
 * caller a bl to its copy */
static int redirected(const Load *load, const ImageHeader *header)
{
	for (uint32_t i = 0; i < XMB_DESCRIPTOR_COUNT; ++i) {
		const XmbDescriptor *d = &k_xmb_descriptors[i];
		const uint32_t *vitals = (const uint32_t *)(load->data + load->exports[d->export].descriptor);
		uint32_t words[2] = {vitals[0], vitals[1]};
		if (!write_checked(d->address, words, sizeof(words))) {
			VITALS_LOG("xmb: in place: a descriptor didn't take, at" " %08X", (unsigned)(d->address));
			return 0;
		}
	}
	for (uint32_t i = 0; i < XMB_CALL_COUNT; ++i) {
		const XmbCall *c = &k_xmb_calls[i];
		uint32_t word = branch_link(c->site, load->exports[c->export].island);
		if (!write_checked(c->site, &word, 4)) {
			VITALS_LOG("xmb: in place: a call didn't take, at" " %08X", (unsigned)(c->site));
			return 0;
		}
	}
	for (uint32_t i = 0; i < XMB_KEEP_CALL_COUNT; ++i) {
		const XmbCall *c = &k_xmb_keep_calls[i];
		uint32_t word = branch_link(c->site, header->keep);
		if (!write_checked(c->site, &word, 4)) {
			VITALS_LOG("xmb: in place: a call didn't take, at" " %08X", (unsigned)(c->site));
			return 0;
		}
	}
	/* The keep is the XMB's bsearch, which it exports (stdc) to the modules it loads: they call it
	 * through its descriptor, whose code word goes to the copy too (the TOC stays the XMB's). Missed,
	 * the XMB's UI plugins, loaded after this, called into vitals' code and the menu never came up */
	for (uint32_t i = 0; i < XMB_KEEP_DESCRIPTOR_COUNT; ++i) {
		uint32_t keep = header->keep;
		if (!write_checked(k_xmb_keep_descriptors[i], &keep, 4)) {
			VITALS_LOG("xmb: in place: bsearch's descriptor didn't take, at" " %08X", (unsigned)(k_xmb_keep_descriptors[i]));
			return 0;
		}
	}
	return 1;
}

#if defined(VITALS_XMB_DRY_RUN) && VITALS_DEBUG >= 1
/* The pointer scan (a dry run's, for why the XMB's menu never came up with the block written over):
 * every word of the XMB's memory, at the moment the write would be, that points into the block or
 * at a descriptor of a function in it, so the XMB's own pointers to its SSL-C and libhttp, those it
 * made at run time (callbacks, objects), can be told from what vsh.elf has (xmb_dry_run.py --scan) */
#define LV2_PAGE_ATTRIBUTE 351
/* 4.93 vsh.elf's data segment, its bss included (memsz), where its descriptors are */
#define XMB_DATA_START 0x006C0000u
#define XMB_DATA_END 0x00751548u
/* The user memory looked through, in 64 KB steps */
#define SCAN_END 0x40000000u
#define SCAN_PER_LINE 8u
#define SCAN_MAX_LINES 400u

static int mapped(uint32_t address)
{
	uint64_t attribute[4] __attribute__((aligned(16)));
	lv2syscall2(LV2_PAGE_ATTRIBUTE, (uint64_t)address, (uint64_t)(uintptr_t)attribute);
	return p1 == 0;
}

static int in_block(uint32_t word)
{
	return word >= XMB_BLOCK_START && word < XMB_BLOCK_END;
}

/* A descriptor of a function in the block: in the XMB's data, its code in the block and its TOC not */
static int block_descriptor(uint32_t word)
{
	/* Not word + 8 > the end: 0xFFFFFFF8 (at 0x6C3E58) wraps to 0 there, and its read stopped this thread */
	if (word < XMB_DATA_START || word > XMB_DATA_END - 8u || (word & 3u) != 0)
		return 0;
	return in_block(word_at(word)) && !in_block(word_at(word + 4u));
}

typedef struct {
	char line[16 + SCAN_PER_LINE * 18u];
	uint32_t used, in_line, lines, hits, dropped;
	char kind;
} Scan;

static void scan_flush(Scan *scan)
{
	if (scan->in_line == 0)
		return;
	scan->line[scan->used] = '\0';
	if (scan->lines < SCAN_MAX_LINES)
		VITALS_LOG("xmb: scan: %c%s", scan->kind, scan->line);
	else
		scan->dropped += scan->in_line;
	++scan->lines;
	scan->used = scan->in_line = 0;
}

static void scan_hex(Scan *scan, uint32_t value)
{
	static const char digits[] = "0123456789ABCDEF";
	for (int shift = 28; shift >= 0; shift -= 4)
		scan->line[scan->used++] = digits[(value >> shift) & 0xFu];
}

static void scan_hit(Scan *scan, uint32_t address, uint32_t word)
{
	scan->line[scan->used++] = ' ';
	scan_hex(scan, address);
	scan->line[scan->used++] = '=';
	scan_hex(scan, word);
	++scan->hits;
	if (++scan->in_line == SCAN_PER_LINE)
		scan_flush(scan);
}

static void scan_range(Scan *scan, uint32_t start, uint32_t end)
{
	for (uint32_t at = start; at < end; at += 4) {
		uint32_t word = word_at(at);
		if (in_block(word) || block_descriptor(word))
			scan_hit(scan, at, word);
	}
}

/* Lines "xmb: scan: e ADDRESS=WORD ..." for vsh.elf's data and "h ..." for the rest of user memory
 * (other modules, the heaps), skipping the XMB's code, this run's own pages and the pages being
 * written; then the counts */
static void pointer_scan(uint32_t skip_a, uint32_t skip_a_size, uint32_t skip_b, uint32_t skip_b_size)
{
	Scan scan = {{0}, 0, 0, 0, 0, 0, 'e'};
	VITALS_LOG("xmb: scan: this plugin at %08X (code %08X), its data at %08X; skipped %08X+%08X %08X+%08X",
	           (unsigned)(uintptr_t)pointer_scan, (unsigned)word_at((uint32_t)(uintptr_t)pointer_scan),
	           (unsigned)(uintptr_t)&scan_flush, (unsigned)skip_a, (unsigned)skip_a_size, (unsigned)skip_b,
	           (unsigned)skip_b_size);
	/* Where it got to, a line each 64 KB */
	for (uint32_t at = XMB_DATA_START; at < XMB_DATA_END; at += PAGE) {
		scan_flush(&scan);
		VITALS_LOG("xmb: scan: at %08X, %u hits", (unsigned)at, (unsigned)scan.hits);
		scan_range(&scan, at, at + PAGE < XMB_DATA_END ? at + PAGE : XMB_DATA_END);
	}
	scan_flush(&scan);
	uint32_t elf_hits = scan.hits, pages = 0, run = 0;
	scan.kind = 'h';
	for (uint32_t page = 0x00010000u; page < SCAN_END; page += PAGE) {
		if (page < XMB_DATA_END) /* vsh.elf: its code, and its data looked through above */
			continue;
		if ((page >= skip_a && page < skip_a + skip_a_size) || (page >= skip_b && page < skip_b + skip_b_size))
			continue;
		if (!mapped(page)) {
			if (run != 0)
				VITALS_LOG("xmb: scan: mapped %08X-%08X", (unsigned)run, (unsigned)page);
			run = 0;
			continue;
		}
		if (run == 0) {
			scan_flush(&scan);
			VITALS_LOG("xmb: scan: at %08X, %u hits", (unsigned)page, (unsigned)scan.hits);
			run = page;
		}
		++pages;
		scan_range(&scan, page, page + PAGE);
	}
	scan_flush(&scan);
	if (run != 0)
		VITALS_LOG("xmb: scan: mapped %08X-%08X", (unsigned)run, (unsigned)SCAN_END);
	VITALS_LOG("xmb: scan: done, %u in vsh.elf's data, %u elsewhere in %u pages of 64 KB, %u not logged",
	           (unsigned)elf_hits, (unsigned)(scan.hits - elf_hits), (unsigned)pages, (unsigned)scan.dropped);
}
#endif

int vitals_xmb_in_place(int dry)
{
	if (!xmb_ready())
		return XMB_OTHER;
	uint32_t before = free_memory();
	uint32_t scratch = allocate(PAGE);
	if (scratch == 0) {
		VITALS_LOG("xmb: in place: no memory for the scratch page");
		return XMB_FAILED;
	}
	uint8_t *io = (uint8_t *)(uintptr_t)scratch;
	int state = XMB_FAILED, written = 0, keep_data = 0, pending = 0;
	uint32_t data_address = 0, backup = 0;
	Reader reader = {-1, 0};
	ImageHeader header;
	if (!image_intact(io) || !reader_open(&reader) || !reader_read(&reader, &header, sizeof(header), 0) ||
	    !header_fits(&header))
		goto done;
	data_address = allocate((header.data_size + PAGE - 1) / PAGE * PAGE);
	if (data_address == 0) {
		VITALS_LOG("xmb: in place: no memory for vitals' data (bytes)" " %08X", (unsigned)(header.data_size));
		goto done;
	}
	VITALS_LOG("xmb: in place: vitals' data at" " %08X", (unsigned)(data_address));
	uint8_t *data = (uint8_t *)(uintptr_t)data_address;
	for (uint32_t i = 0; i < header.data_size; ++i)
		data[i] = 0;
	uint32_t data_padded = (header.data_file_size + 3u) & ~3u;
	if (data_padded > header.data_size || !reader_read(&reader, data, data_padded, 1)) {
		VITALS_LOG("xmb: in place: the image's data didn't read");
		goto done;
	}

	Load load = {&header, data, data_address, (Fixup *)(io + IO_SIZE), 0,
	             (Export *)(io + IO_SIZE + FIXUP_CAPACITY * sizeof(Fixup)), 0, {0, 0}, 0, 0};
	if (!read_rows(&reader, io, header.fixup_count, sizeof(Fixup), fixup_row, &load)) {
		VITALS_LOG("xmb: in place: a fixup doesn't fit, at" " %08X", (unsigned)(load.failed_at));
		goto done;
	}
	/* The data as the Mac makes it, before this console's own descriptors go in */
	uint32_t data_hash = fnv1a(0x811C9DC5u, data, header.data_size);
	if (!read_rows(&reader, io, header.import_count, 12, import_row, &load)) {
		VITALS_LOG("xmb: in place: an import this plugin doesn't have, NID" " %08X", (unsigned)(load.failed_at));
		goto done;
	}
	if (!read_rows(&reader, io, header.export_count, sizeof(Export), export_row, &load)) {
		VITALS_LOG("xmb: in place: the image's exports aren't the XMB's, at" " %08X", (unsigned)(load.failed_at));
		goto done;
	}
	if (!read_rows(&reader, io, header.start_count, 4, start_row, &load)) {
		VITALS_LOG("xmb: in place: a start doesn't fit");
		goto done;
	}
	VITALS_VERBOSE("xmb: in place: imports given" " %08X", (unsigned)(header.import_count));

	/* 3. The XMB's binary search, kept before anything goes over it */
	static uint8_t keep[XMB_KEEP_SIZE];
	for (uint32_t i = 0; i < XMB_KEEP_SIZE; ++i)
		keep[i] = *(volatile const uint8_t *)(uintptr_t)(XMB_KEEP + i);
	if (!dry) {
		/* 4. A copy of the block to put back if anything fails, the XMB checked once more (it may have
		 * started SSL or HTTP while the image loaded), and the turnoff marker in place */
		uint32_t block_size = XMB_BLOCK_END - XMB_BLOCK_START;
		backup = allocate((block_size + PAGE - 1) / PAGE * PAGE);
		if (backup == 0) {
			VITALS_LOG("xmb: in place: no memory for a copy of the XMB's own code; nothing written");
			goto done;
		}
		for (uint32_t i = 0; i < block_size; ++i)
			((uint8_t *)(uintptr_t)backup)[i] = *(volatile const uint8_t *)(uintptr_t)(XMB_BLOCK_START + i);
		if (!known_block(fnv1a(0x811C9DC5u, (const uint8_t *)(uintptr_t)backup, block_size))) {
			VITALS_LOG("xmb: in place: the XMB's code changed while the image loaded; nothing written");
			goto done;
		}
		if (!vitals_xmb_unstarted()) {
			VITALS_LOG("xmb: in place: the XMB started its SSL or libhttp while the image loaded; nothing written");
			state = XMB_TOO_LATE;
			goto done;
		}
		if (!marked(VITALS_SYSTEM_TURNOFF)) {
			VITALS_LOG("xmb: in place: the turnoff marker couldn't be written; nothing written");
			goto done;
		}
		/* vitals' own marker, which a restart of the XMB alone (the turnoff marker misses it) finds too:
		 * deleted once the XMB's menu is up (xmb.c), or here if the XMB is put back */
		if (!marked(VITALS_XMB_IN_PLACE_PENDING)) {
			VITALS_LOG("xmb: in place: xmb-in-place.pending couldn't be written; nothing written");
			goto done;
		}
		pending = 1;
		VITALS_LOG("xmb: in place: writing vitals' code over the XMB's SSL-C and libhttp");
		written = 1;
	}
	uint32_t keep_at = header.keep - header.block_start, next = 0, code_hash = 0x811C9DC5u;
	for (uint32_t offset = 0; offset < header.code_size; offset += IO_SIZE) {
		uint32_t size = header.code_size - offset < IO_SIZE ? header.code_size - offset : IO_SIZE;
		if (!reader_read(&reader, io, size, 1)) {
			VITALS_LOG("xmb: in place: the image's code didn't read, at" " %08X", (unsigned)(offset));
			goto done;
		}
		for (; next < load.code_fixup_count && load.code_fixups[next].location < offset + size; ++next) {
			const Fixup *fixup = &load.code_fixups[next];
			if (!apply(io, size, fixup->location - offset, fixup->kind, data_address + fixup->addend)) {
				VITALS_LOG("xmb: in place: a code fixup runs past a piece, at" " %08X", (unsigned)(fixup->location));
				goto done;
			}
		}
		for (uint32_t i = 0; i < XMB_KEEP_SIZE; ++i)
			if (keep_at + i >= offset && keep_at + i < offset + size)
				io[keep_at + i - offset] = keep[i];
		code_hash = fnv1a(code_hash, io, size);
		/* Where the code differs from the Mac's, if it does (xmb_dry_run.py compares each piece) */
		if (dry)
			VITALS_LOG("xmb: in place: piece" " %08X %08X", (unsigned)(offset), (unsigned)(fnv1a(0x811C9DC5u, io, size)));
		else if (!write_checked(header.block_start + offset, io, size)) {
			VITALS_LOG("xmb: in place: the code didn't take, at" " %08X", (unsigned)(header.block_start + offset));
			goto done;
		}
	}
	if (reader.hash != header.body_fnv1a) {
		VITALS_LOG("xmb: in place: the image changed while it was read");
		goto done;
	}
	VITALS_LOG("xmb: in place: data checksum (before imports)" " %08X", (unsigned)(data_hash));
	VITALS_LOG("xmb: in place: code checksum" " %08X", (unsigned)(code_hash));
	VITALS_VERBOSE("xmb: in place: code fixups" " %08X", (unsigned)(load.code_fixup_count));
	VITALS_VERBOSE("xmb: in place: keep checksum" " %08X", (unsigned)(fnv1a(0x811C9DC5u, keep, XMB_KEEP_SIZE)));
	VITALS_VERBOSE("xmb: in place: free before (bytes)" " %08X", (unsigned)(before));
	VITALS_VERBOSE("xmb: in place: free with the data and scratch pages (bytes)" " %08X", (unsigned)(free_memory()));
	if (dry) {
#if defined(VITALS_XMB_DRY_RUN) && VITALS_DEBUG >= 1
		pointer_scan(scratch, PAGE, data_address, (header.data_size + PAGE - 1) / PAGE * PAGE);
#endif
		VITALS_LOG("xmb: dry run: in place: 4.92's or 4.93's XMB, the image loaded with its 315 exports; nothing written");
		state = XMB_DRY_RUN;
		goto done;
	}

	/* The modules started, libssl first, as the system's loader starts a module: nothing calls them yet */
	for (uint32_t i = 0; i < START_COUNT; ++i) {
		int (*start)(size_t, void *) = (int (*)(size_t, void *))(uintptr_t)(data_address + load.starts[i]);
		int rc = start(0, NULL);
		if (rc != 0) {
			VITALS_LOG("xmb: in place: a module's start answered" " %08X", (unsigned)((uint32_t)rc));
			goto done;
		}
	}
	/* From here vitals' data is the XMB's, whatever happens */
	keep_data = 1;
	if (!redirected(&load, &header)) {
		redirects_undone();
		goto done;
	}
	written = 0;
	VITALS_LOG("xmb: in place: the XMB's 114 SSL and 201 HTTP functions are vitals'");
	VITALS_VERBOSE("xmb: in place: free now (bytes)" " %08X", (unsigned)(free_memory()));
	state = XMB_ON;

done:
	reader_close(&reader);
	/* Failed with the block written over: Sony's code back (nothing reaches vitals' code then) */
	if (written)
		block_restored(backup);
	/* Not written, or put back: the XMB is as it was, nothing for the next start to stay off for */
	if (pending && state != XMB_ON)
		vitals_xmb_pending_cleared();
	release(backup);
	if (state != XMB_ON && !keep_data)
		release(data_address);
	release(scratch);
	/* What the XMB pays for vitals, once this run's own pages are back: before less this (the XMB's
	 * own allocations meanwhile in it too), against the old way's "free before" less "free with it
	 * loaded" */
	if (state == XMB_ON)
		VITALS_LOG("xmb: in place: the XMB's memory free before %08X, after %08X (bytes)", (unsigned)before,
		           (unsigned)free_memory());
	return state;
}
