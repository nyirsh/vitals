/* The caches, as Sony's in memory only: the internal one (sceHttpInitCache) in a block of the pool,
 * the external one (sceHttpInitExternalCache) in the memory the app gives. Each keeps whole GET
 * responses of a known length by the request's URL, the least used giving way when room runs out;
 * http.c stores them as the app reads them, and serves them (sceHttpSendRequestInCacheFirstMode,
 * and a 304 to its If-Modified-Since or If-None-Match). See ../../docs/libhttp-browser.md, section 9 */

#include "vh.h"

#include <string.h>

/* An entry, in its cache's memory: its URL, response header and body follow it */
struct VhCacheEntry {
	VhCacheEntry *next; /* by address */
	unsigned int size;  /* the whole of it, this too */
	unsigned int used;  /* when last used, for the least used to go first */
	int pins, committed, doomed;
	unsigned int url_size, header_size, body_size, written;
};

typedef struct {
	int ready;
	unsigned char *base;
	unsigned int size;
	/* The size it was set up with: the largest body kept by default */
	unsigned int setup_size;
	/* The pool's block, for the internal one, taken at its first store */
	int owned;
	VhCacheEntry *entries;
	unsigned int generation;
} Cache;

/* VH_CACHE_INTERNAL - 1 and VH_CACHE_EXTERNAL - 1 */
static Cache caches[2];
static unsigned int clock;

#define ALIGN 8u
#define ROUND(n) (((n) + ALIGN - 1) & ~(ALIGN - 1))

static Cache *cache_of(int mode)
{
	return mode == VH_CACHE_INTERNAL || mode == VH_CACHE_EXTERNAL ? &caches[mode - 1] : NULL;
}

static char *url_of(VhCacheEntry *entry)
{
	return (char *)entry + ROUND(sizeof(*entry));
}

const char *vh_cache_header(VhCacheEntry *entry)
{
	return url_of(entry) + entry->url_size;
}

unsigned int vh_cache_header_size(VhCacheEntry *entry)
{
	return entry->header_size;
}

const unsigned char *vh_cache_body(VhCacheEntry *entry)
{
	return (const unsigned char *)vh_cache_header(entry) + entry->header_size + 1;
}

unsigned int vh_cache_body_size(VhCacheEntry *entry)
{
	return entry->body_size;
}

/* Unlinks an entry (the lock held) */
static void remove_entry(Cache *cache, VhCacheEntry *entry)
{
	for (VhCacheEntry **link = &cache->entries; *link != NULL; link = &(*link)->next)
		if (*link == entry) {
			*link = entry->next;
			return;
		}
}

/* Every entry not in use goes; those in use, once they aren't */
static void flush(Cache *cache)
{
	for (VhCacheEntry **link = &cache->entries; *link != NULL;) {
		VhCacheEntry *entry = *link;
		if (entry->pins > 0) {
			entry->doomed = 1;
			link = &entry->next;
		} else
			*link = entry->next;
	}
}

static void end(Cache *cache)
{
	if (cache->owned)
		vh_free(cache->base);
	memset(cache, 0, sizeof(*cache) - sizeof(cache->generation));
	++cache->generation;
}

/* Room for size bytes, the least used entries not in use giving way: its place, or NULL */
static void *room(Cache *cache, unsigned int size)
{
	for (;;) {
		unsigned char *at = cache->base;
		for (VhCacheEntry *entry = cache->entries;; entry = entry->next) {
			unsigned char *limit = entry != NULL ? (unsigned char *)entry : cache->base + cache->size;
			if ((unsigned int)(limit - at) >= size)
				return at;
			if (entry == NULL)
				break;
			at = (unsigned char *)entry + entry->size;
		}
		VhCacheEntry *oldest = NULL;
		for (VhCacheEntry *entry = cache->entries; entry != NULL; entry = entry->next)
			if (entry->pins == 0 && (oldest == NULL || entry->used < oldest->used))
				oldest = entry;
		if (oldest == NULL)
			return NULL;
		remove_entry(cache, oldest);
	}
}

/* ---- for http.c (the lock not held) ---- */

int vh_cache_ready(int mode)
{
	Cache *cache = cache_of(mode);
	return cache != NULL && cache->ready;
}

unsigned int vh_cache_default_max(int mode)
{
	Cache *cache = cache_of(mode);
	return cache != NULL ? cache->setup_size : 0;
}

VhCacheEntry *vh_cache_find(int mode, const char *url, unsigned int *generation)
{
	Cache *cache = cache_of(mode);
	VhCacheEntry *found = NULL;
	vh_lock();
	if (cache != NULL && cache->ready)
		for (VhCacheEntry *entry = cache->entries; entry != NULL; entry = entry->next)
			if (entry->committed && !entry->doomed && strcmp(url_of(entry), url) == 0) {
				found = entry;
				++found->pins;
				found->used = ++clock;
				*generation = cache->generation;
				break;
			}
	vh_unlock();
	return found;
}

int vh_cache_alive(int mode, unsigned int generation)
{
	Cache *cache = cache_of(mode);
	return cache != NULL && cache->ready && cache->generation == generation;
}

void vh_cache_unpin(int mode, VhCacheEntry *entry, unsigned int generation)
{
	Cache *cache = cache_of(mode);
	vh_lock();
	/* A cache set up anew since has none of the old entries */
	if (cache != NULL && cache->ready && cache->generation == generation && --entry->pins <= 0 &&
	    (entry->doomed || !entry->committed))
		remove_entry(cache, entry);
	vh_unlock();
}

VhCacheEntry *vh_cache_begin(int mode, const char *url, const char *header, unsigned int header_size,
                             unsigned int body_size, unsigned int *generation)
{
	Cache *cache = cache_of(mode);
	unsigned int url_size = (unsigned int)strlen(url) + 1;
	unsigned int size = ROUND(sizeof(VhCacheEntry)) + ROUND(url_size + header_size + 1 + body_size);
	VhCacheEntry *entry = NULL;
	vh_lock();
	if (cache != NULL && cache->ready) {
		if (cache->base == NULL && mode == VH_CACHE_INTERNAL) {
			/* At most a quarter of the pool, so requests keep their room */
			unsigned int pool, in_use, peak;
			vh_pool_stats(&pool, &in_use, &peak);
			unsigned int want = cache->setup_size < pool / 4 ? cache->setup_size : pool / 4;
			if (want >= 4096 && (cache->base = vh_alloc(want)) != NULL) {
				cache->size = want;
				cache->owned = 1;
			}
		}
		if (cache->base != NULL && size <= cache->size && (entry = room(cache, size)) != NULL) {
			memset(entry, 0, sizeof(*entry));
			entry->size = size;
			entry->pins = 1;
			entry->used = ++clock;
			entry->url_size = url_size;
			entry->header_size = header_size;
			entry->body_size = body_size;
			memcpy(url_of(entry), url, url_size);
			memcpy(url_of(entry) + url_size, header, header_size);
			url_of(entry)[url_size + header_size] = '\0';
			/* Into the list, by address */
			VhCacheEntry **link = &cache->entries;
			while (*link != NULL && *link < entry)
				link = &(*link)->next;
			entry->next = *link;
			*link = entry;
			*generation = cache->generation;
		}
	}
	vh_unlock();
	return entry;
}

void vh_cache_write(VhCacheEntry *entry, const void *data, unsigned int size)
{
	if (size > entry->body_size - entry->written)
		size = entry->body_size - entry->written;
	memcpy((unsigned char *)vh_cache_body(entry) + entry->written, data, size);
	entry->written += size;
}

/* The body written whole: the entry in place of the URL's older one. Unpins it either way */
void vh_cache_end(int mode, VhCacheEntry *entry, unsigned int generation)
{
	Cache *cache = cache_of(mode);
	vh_lock();
	if (cache != NULL && cache->ready && cache->generation == generation) {
		if (entry->written == entry->body_size && !entry->doomed) {
			for (VhCacheEntry *other = cache->entries; other != NULL; other = other->next)
				if (other != entry && other->committed && strcmp(url_of(other), url_of(entry)) == 0)
					other->doomed = 1;
			entry->committed = 1;
			for (VhCacheEntry **link = &cache->entries; *link != NULL;) {
				VhCacheEntry *other = *link;
				if (other->doomed && other->pins == 0)
					*link = other->next;
				else
					link = &other->next;
			}
		}
		if (--entry->pins <= 0 && (entry->doomed || !entry->committed))
			remove_entry(cache, entry);
	}
	vh_unlock();
}

void vh_cache_term(void)
{
	vh_lock();
	/* The pool goes with sceHttpEnd: the internal cache's block with it */
	if (caches[0].owned) {
		caches[0].base = NULL;
		caches[0].size = 0;
		caches[0].owned = 0;
		caches[0].entries = NULL;
		++caches[0].generation;
	}
	vh_unlock();
}

/* ---- the exports ---- */

/* As Sony's: no sceHttpInit needed; the block's taken at the first store */
int vh_sceHttpInitCache(unsigned int size)
{
	Cache *cache = &caches[0];
	if (cache->ready)
		return VH_ERROR_ALREADY_INITED;
	cache->ready = 1;
	cache->setup_size = size;
	VH_VERBOSE("sceHttpInitCache(%u)", size);
	return 0;
}

int vh_sceHttpEndCache(void)
{
	if (!caches[0].ready)
		return VH_ERROR_BEFORE_INIT;
	vh_lock();
	end(&caches[0]);
	vh_unlock();
	return 0;
}

int vh_sceHttpFlushCache(void)
{
	if (!caches[0].ready)
		return VH_ERROR_BEFORE_INIT;
	vh_lock();
	flush(&caches[0]);
	vh_unlock();
	return 0;
}

/* The app's memory, size bytes, which it frees after sceHttpEndExternalCache */
int vh_sceHttpInitExternalCache(void *memory, unsigned int size)
{
	Cache *cache = &caches[1];
	if (cache->ready)
		return VH_ERROR_ALREADY_INITED;
	if (memory != NULL && size != 0)
		memset(memory, 0, size);
	vh_lock();
	cache->ready = 1;
	cache->base = memory != NULL && size >= 4096 ? (unsigned char *)(((uintptr_t)memory + ALIGN - 1) & ~(uintptr_t)(ALIGN - 1)) : NULL;
	cache->size = cache->base != NULL ? size - (unsigned int)(cache->base - (unsigned char *)memory) : 0;
	cache->setup_size = size;
	cache->entries = NULL;
	vh_unlock();
	VH_VERBOSE("sceHttpInitExternalCache(%p, %u)", memory, size);
	return 0;
}

int vh_sceHttpEndExternalCache(void)
{
	if (!caches[1].ready)
		return VH_ERROR_BEFORE_INIT;
	vh_lock();
	end(&caches[1]);
	vh_unlock();
	VH_VERBOSE("sceHttpEndExternalCache");
	return 0;
}

int vh_sceHttpFlushExternalCache(void)
{
	if (!caches[1].ready)
		return VH_ERROR_BEFORE_INIT;
	vh_lock();
	flush(&caches[1]);
	vh_unlock();
	VH_VERBOSE("sceHttpFlushExternalCache");
	return 0;
}
