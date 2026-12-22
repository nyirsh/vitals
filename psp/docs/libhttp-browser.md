# Sony's PSP libhttp: cookies, authentication, proxies, redirects and the cache

What the 27 libhttp exports vitals answers without effect (http.c's `ACCEPTED(...)` block) do in
Sony's 6.61 libhttp, what the shallow ones around them do, and how the XMB's browser (netfront.prx,
htmlviewer_*.prx) and the other VSH modules call them. Read from 6.61's own modules
(`dumps/psp/6.61/flash0/kd/libhttp.prx`, `kd/http_storage.prx`, `vsh/module/*.prx`, decrypted).

Addresses are libhttp's: its first segment is at file offset 0xA0 and vaddr 0, so an address is the
disassembly's. Read-only data (strings) lies in the same segment past its stated file size, at
`address + 0xA0` in the file. Globals written `data+N` are in the second segment (vaddr 0x18D20,
memory size 0x3A20, nearly all bss). Callers' addresses are their own modules', also at 0xA0.
Arguments are in a0-a3, then t0-t3 (the PSP's EABI), then on the stack.

Confidence: everything here is read from the code unless it says *inferred* or *not determined*.

## Contents

1. Landmarks and the object model
2. Error codes
3. The settings block, and inheritance
4. Callback prototypes
5. Cookies: SetCookieSendCallback, SetCookieRecvCallback, AddCookie, GetCookie, FlushCookie,
   LoadSystemCookie, SaveSystemCookie, EnableCookie/DisableCookie
6. Authentication: SetAuthInfoCallback, SetAuthInfoCB, the auth list, LoadAuthList, SaveAuthList,
   FlushAuthList, EnableAuth/DisableAuth
7. Proxies: SetProxy, GetProxy, EnableProxyAuth/DisableProxyAuth
8. Redirects: SetRedirectCallback
9. The caches: InitCache, EndCache, FlushCache, EnableCache/DisableCache,
   SetCacheContentLengthMaxSize, InitExternalCache, EndExternalCache, FlushExternalCache,
   EnableExternalCache, IsRequestInCache, SendRequestInCacheFirstMode
10. The four unnamed exports: sceHttpEnableNagle, sceHttpDisableNagle, sceHttpEnableHttp0_9,
    sceHttpDisableHttp0_9
11. The persistent stores: flash1:/net/http/cookie.dat and auth.dat
12. How the XMB calls them
13. What vitals needs, and the simplest compatible behaviour
14. Not determined

## 1. Landmarks and the object model

- `0x101F0` returns whether sceHttpInit has run (`data+12132`, 1 when it has). Almost every export
  starts with it and fails with `0x80431001` otherwise.
- `0x17258` / `0x17274` are the lock: `sceKernelCpuSuspendIntr` / `sceKernelCpuResumeIntr`.
- `0xC894` / `0xC8F8` are libhttp's malloc / free (the sceHttpInit pool, or the app's functions).
- Every export first calls `sceKernelCheckThreadStack` and fails with `0x80431076` when less than
  a threshold is free. Most thresholds are about 2000 bytes; sceHttpSetProxy and
  sceHttpSendRequestInCacheFirstMode need 10192.
- Ids carry their kind in bits 24-27. `0x13BE0(id)` returns 0 for a template, `0x01000000` for a
  connection, `0x02000000` for a request, and `0x80431100` for anything else. The lookups are
  `0x12F34` (template), `0x12770` (connection) and `0x1181C` (request). Each takes a reference that
  the caller drops afterwards: +8 on templates and connections, +32 on requests. vitals has its own
  id space, so only the kind rules below matter to it.
- A template is a bare settings block (176 bytes). A connection holds its own copy at +176, and a
  request holds its copy at +136. So a setting at settings offset N is at template+N,
  connection+176+N and request+136+N.
- The request's connection pointer is at +932, or at +928 when +932 is NULL. The connection's
  host string is at +56, its port at +400, and its scheme at +4 (0 http, 1 https).
- The request's path is at +112. Its method index is at +28: 0 GET, 1 POST, 2 HEAD, 3 OPTIONS,
  4 PUT, 5 DELETE, 6 TRACE, 7 CONNECT.
- The request's last status code is at +860, and the response header is at +124 (length at +68).

The setter pattern, used by every per-object setter here: stack check; init check (`0x80431001`);
kind (`0x80431100` for a bad id); lock; look up; store into the settings block; drop the reference;
unlock; return 0. **None checks a callback or argument for NULL or range.** The kinds each accepts
are listed per function.

## 2. Error codes

| Code | Meaning, where it appears here |
|---|---|
| `0x80431001` | Before sceHttpInit. Also: the cache isn't initialised (Flush/End/Enable/DisableCache, the external ones), the auth list isn't (FlushAuthList), the cookie store isn't (FlushCookie). |
| `0x80431020` | InitCache / InitExternalCache a second time. |
| `0x80431021` | Busy: another Load/Save of a store is running. A single flag, `data+13852`, covers both files. |
| `0x80431022` | Out of memory. |
| `0x80431025` | Not found: GetCookie finds no cookie for the URL; also a 401/407 without its Authenticate header (internal). |
| `0x80431064` | Bad response (internal: a redirect without Location, a HTTP/0.9 probe failing). |
| `0x80431076` | Not enough thread stack. |
| `0x80431077` | LoadSystemCookie: the sceHttpInit pool is smaller than 0x20800 bytes (`0xCB10` gives the pool size, or 0xFFFFFFFF with sceHttpSetMallocFunction). |
| `0x80431078` | SaveSystemCookie before any LoadSystemCookie (the "system cookies loaded" flag, `data+4`). |
| `0x80431100` | Bad id, or a kind the function doesn't take. |
| `0x80431104` | Out of size (GetCookie's buffer, GetProxy's buffer < 128, SetProxy's host > 127 characters, a cookie larger than the store's limits). |
| `0x804311FE` | Invalid value (NULL where one is needed). |

vitals-http has both in vh.h (`VH_ERROR_POOL_TOO_SMALL`, `VH_ERROR_NOT_LOADED`).

## 3. The settings block, and inheritance

These are the offsets these functions use, of the 176-byte block. Set means a function in this doc
sets it.

| Offset | Setting | Default (CreateTemplate) | Set by |
|---|---|---|---|
| +16 | proxy in use (1/0) | 0 | SetProxy, and the network configuration (below) |
| +20 | cache mode: 0 off, 1 internal, 2 external | 0 | Enable/DisableCache, EnableExternalCache |
| +48 | cache: largest Content-Length kept | 0 | SetCacheContentLengthMaxSize; a cache's default when enabled with 0 here |
| +56 | redirects allowed (request +192) | 6 | |
| +60 | authentication retries allowed (request +196) | 6 | |
| +64 | proxy host (malloc'd string) | NULL | SetProxy, network configuration |
| +80 | redirect on | 1 | Enable/DisableRedirect |
| +84 | cookies on | **1** | Enable/DisableCookie |
| +88 | authentication on | **1** | Enable/DisableAuth |
| +92 | TCP_NODELAY value | 0 | sceHttpEnableNagle / DisableNagle (section 10) |
| +96 (u16) | proxy from the network configuration ("auto") | CreateTemplate's 3rd argument | SetProxy |
| +98 (u16) | accept HTTP/0.9 responses | 0 | sceHttpEnableHttp0_9 / DisableHttp0_9 |
| +108 | auth info callback, old form | NULL | SetAuthInfoCB |
| +112, +116 | auth info callback, argument | NULL | SetAuthInfoCallback |
| +120, +124 | redirect callback, argument | NULL | SetRedirectCallback |
| +128, +132 | cookie send callback, argument | NULL | SetCookieSendCallback |
| +136, +140 | cookie receive callback, argument | NULL | SetCookieRecvCallback |
| +172 (u16) | proxy port | 0 | SetProxy, network configuration |
| +174 (u16) | proxy authentication on | 0 | Enable/DisableProxyAuth |

Two of Sony's defaults differ from vitals': cookies and authentication are **on** for a new
template (`0x12C48`). vitals' `settings_default` leaves both 0. The template's proxy "auto" flag
is CreateTemplate's 3rd argument, which vitals ignores. netfront creates its template with 1.

**Inheritance is by copy at creation.** `0x130B8(dst, src)` copies every field, duplicating the
strings (+64 and two more at +68 and +72) and the extra header list (+152). It is used when a
connection is made from a template and a request from a connection (and by CloneTemplate). So a
setting changed on a template doesn't reach connections that already exist.

Proxy settings are the exception. When a connection's +96 ("auto") is 1, every send re-reads the
network configuration into the connection's block (`0x10B88`, called at `0xDB0` and `0x105C4`).

## 4. Callback prototypes

All are called on the thread that called the libhttp function that needs them (SendRequest,
usually), without the lock held. Sony moves `sp` before each call to leave the callback about
4 KB less than the thread's free stack (`addiu ... -4081; ins ...,0,0,4; subu sp,sp,...`). That
doesn't matter to a reimplementation.

```c
/* sceHttpSetCookieSendCallback: before a request is sent with cookies for it.
 * cookieHeader is the Cookie header's value ("a=1; b=2"), NUL-terminated.
 * < 0: the Cookie header isn't sent. >= 0: it is (added as an extra header, replacing any). */
typedef int (*SceHttpCookieSendCallback)(int request, const char *url, const char *cookieHeader,
                                         void *arg);

/* sceHttpSetCookieRecvCallback: once for each Set-Cookie (or Set-Cookie2) header of a response.
 * cookieHeader points into the response header at the header's value, NOT NUL-terminated;
 * headerLen is its length. < 0: this cookie isn't stored. >= 0: it is. */
typedef int (*SceHttpCookieRecvCallback)(int request, const char *url, const char *cookieHeader,
                                         unsigned int headerLen, void *arg);

/* sceHttpSetAuthInfoCallback: on a 401 (auth on) or 407 (proxy auth on).
 * authType: 0 Basic (server), 1 Digest (server), 2 Basic (proxy), 3 Digest (proxy).
 * realm: the challenge's realm, NUL-terminated.
 * username, password: 256-byte buffers. libhttp pre-fills them from a matching auth-list entry if
 *   there is one. Otherwise they hold what they held (zero, or the previous attempt's server
 *   Basic credentials); for a proxy challenge without an entry they are zeroed.
 * needEntity: always 0 in 6.61. entityBody / entitySize: point to locals set to NULL / 0. The
 *   callback may set them; they're used for Digest qop=auth-int.
 * save: pre-set to the entry's "save" flag when there is an entry, else not initialised. Whatever
 *   the callback leaves there becomes the entry's flag (SaveAuthList keeps entries whose flag is 1).
 * < 0: give up; the 401/407 response is what the app reads. >= 0: retry with username/password. */
typedef int (*SceHttpAuthInfoCallback)(int request, int authType, const char *realm, char *username,
                                       char *password, int needEntity, unsigned char **entityBody,
                                       unsigned int *entitySize, int *save, void *arg);

/* sceHttpSetAuthInfoCB (the older form): called the same way, but the 10th argument (stack+4) isn't
 * written. Used only when no SetAuthInfoCallback callback is set. */
typedef int (*SceHttpAuthInfoCB)(int request, int authType, const char *realm, char *username,
                                 char *password, int needEntity, unsigned char **entityBody,
                                 unsigned int *entitySize, int *save);

/* sceHttpSetRedirectCallback: before a redirect is followed.
 * statusCode: the 3xx (or 301 for a redirect served from the cache).
 * method: the request's method field (0 GET, 1 POST, 2 HEAD, ...), already changed to GET for a 303
 *   that wasn't HEAD; the callback may change it.
 * location: a NUL-terminated copy of the Location value; libhttp parses this same buffer afterwards.
 * < 0: don't follow; the 3xx response is what the app reads. >= 0: follow. */
typedef int (*SceHttpRedirectCallback)(int request, int statusCode, int *method, const char *location,
                                       void *arg);
```

**Callback arguments.**
- The request argument is the request's id (request +24), and arg is the value given with the callback.
- `url` is built by `0x119A0` from the request ("http://host:port/path", malloc'd and freed after the call).

**Which callback runs.** In each case, the request's own copy of the setting decides.

**Prototype sources.**
- The auth callback's 10 arguments match what dd_helper's callback reads (stack+0 save, stack+4 arg).
- The redirect prototype matches oneseg_core's callback.

## 5. Cookies

### The store

The store is in memory and is created by sceHttpInit (`0x64A0`). Its globals are at `data+0`:

| Offset | Contents |
|---|---|
| +0 | initialised |
| +4 | system cookies loaded |
| +8 | store limit, 0x14000 bytes |
| +12 | bytes used |
| +16 | 4096: a cookie's name plus value, including NULs |
| +20 | 512: the extra allowed for its other strings |
| +24 | 20: cookies stored per response |
| +28 | 300: cookies in the store |
| +32 | count |
| +36, +40 | a most-recently-used list of domains |
| +44 | 16 hash buckets of domains, hashed by `0x817C` |

**Domain entries.**
- +0 is the next entry in the bucket, +12 the next entry in the list, +16 the domain's cookie list and +32 the domain's name.
- +20 is a "deleted" flag and +24 a use count.
- `0x6624` takes a use, and fails when the entry is deleted.

**Cookies (`0x789C` makes them, 72 bytes).** Field names marked † are inferred from which Set-Cookie attribute feeds them. The rest are from the code.

| Offset | Field |
|---|---|
| +0 | name |
| +4 | value |
| +8 | Domain attribute |
| +12 | path, normalised by sceUriSweepPath |
| +16 | Comment † |
| +20 | CommentURL † |
| +24, +28, +32, +44, +60 | flags † |
| +36 | port list (u16s) |
| +40 | port count |
| +48 | expiry: an sceRtc tick (u64 µs), 0 for a session cookie |
| +56 | size counted against the limits |
| +64 | next cookie |

For +24 to +60 the inferred meanings are secure, discard/expired and version. SaveSystemCookie skips a cookie whose +28 or +32 is 1. Not determined exactly.

The store's rules are Netscape / RFC 2109 / RFC 2965. These were read only as far as the
interfaces need, and were not worked out in detail:
- domain match (`0x8688`, with the com/edu/net/org/gov/mil/int checks at `0x88F0`)
- path prefix
- secure cookies only over https
- not expired
- Max-Age and expires turned into ticks with sceRtcParseDateTime and sceRtcTickAddSeconds
- Set-Cookie2 too

### When a request is sent (`0x15C08`, called at `0x11C0` when request +220, cookies on, is 1)

1. Collect the cookies matching the connection's host (+56), the request's path (+112) and https
   (+4): `0x6898`. None matching: nothing is sent and **the callback isn't called**.
2. Render them as `name=value; name2=value2` (`0x6B74`, below).
3. If the request has a send callback (+264): `cb(request id, url, value, arg)`.
4. If the result is >= 0 (or there's no callback), add `Cookie: value` to the request's extra
   headers (`0xEB88`, mode 0, so it replaces an earlier one).

### When a response arrives (`0x6DC0`, called at `0x16F20`)

This runs only when cookies are on (request +220 == 1). For each `Set-Cookie` header, at most 20
(`data+24`) per response, and then for `Set-Cookie2` headers:

1. If there is a receive callback (request +272): `r = cb(request id, url, value, valueLen, arg)`.
2. r < 0: skip this header. Otherwise parse and store it: `0x70D4(value, len, host, path, port,
   version)`, where version is 0 for Set-Cookie and 2 for Set-Cookie2. This goes through `0x7CAC`
   (attributes), `0x7294` (checks), `0x789C` (create) and `0x6080` (insert or replace).

Without a callback every cookie is stored.

### sceHttpSetCookieSendCallback (0x06488A1C, `0xE8B0`), sceHttpSetCookieRecvCallback (0x3A67F306, `0xEA1C`)

`int (int id, callback, void *arg)`.
- Template, connection or request.
- Stores the callback and argument at settings +128/+132 (send) and +136/+140 (receive). Request
  offsets: +264/+268 and +272/+276.
- NULL clears the callback.
- Returns 0, or `0x80431076`, `0x80431001` or `0x80431100`.

### sceHttpEnableCookie (0x0DAFA58F, `0xD62C`), sceHttpDisableCookie (0x0B12ABFB, `0xD770`)

`int (int id)`.
- Template, connection or request.
- Sets settings +84 to 1 or 0. The default is 1.
- Returns 0 or the common errors.
- Doesn't depend on the store being loaded.

### sceHttpAddCookie (0x7774BF4C, `0x5E08`)

`int sceHttpAddCookie(const char *url, const char *cookie, unsigned int length)`.

**No sceHttpInit check.**
1. Parse `url` with sceUriParse (twice: size, then into a malloc'd buffer; errors are
   sceUriParse's, or `0x80431022`).
2. Parse and store `cookie` as a Set-Cookie value of `length` bytes (it needn't be NUL-terminated):
   `0x70D4(cookie, length, host, path, port, 0)`. No callback is involved.
3. Return a negative result as the error. Otherwise return 0 if the app's SDK version is
   > 0x03030010, else the parser's non-negative result.

netfront maps 0 to success, `0x80431104` and `0x80431022` to its -6, and anything else to -8.

### sceHttpGetCookie (0x96F16D3E, `0x5CA8`)

`int sceHttpGetCookie(const char *url, char *cookie, unsigned int *length, unsigned int size, int secure)`.

**No sceHttpInit check.**
1. Parse `url`. Find the cookies for its host and path, for https when `secure == 1`.
2. None: return `0x80431025`, writing nothing (not even `*length`).
3. Otherwise render with `0x6B74(cookie, list, length, size)`:
   - `cookie == NULL && length == NULL`: `0x804311FE`.
   - Expired cookies are left out. If they were the only ones: `0x80431025`.
   - If `cookie` isn't NULL: `cookie[0] = 0`, then for each cookie in turn append `name=value; `,
     or `value; ` when there's no name. If the total so far, including the NUL, exceeds `size`,
     return `0x80431104` (with what fit written). Finally cut the trailing `"; "`.
   - If `length` isn't NULL: `*length` = 1 + Σ(len(cookie) + 2) = **strlen(result) + 3**. This is
     the size the rendering needs, so a second call with `size = *length` succeeds. netfront does
     exactly that, with `length == NULL` the second time.
   - Return 0.

vitals' current GetCookie (empty string, `*length = 0`, return 0) is safe for netfront. netfront
checks `< 0` after the first call, so `0x80431025` is fine too.

### sceHttpFlushCookie (0x457D221D, `0x63B0`)

`int sceHttpFlushCookie(void)`.
- Store not initialised (`data+0 == 0`, before sceHttpInit): `0x80431001`.
- Otherwise, under the lock, every domain that isn't in use is marked deleted and freed with its
  cookies.
- Returns 0.
- Memory only. The file is untouched until SaveSystemCookie, which then writes the empty store
  (htmlviewer_ui's "delete cookies" does Flush then Save).

### sceHttpLoadSystemCookie (0xF1657B22, `0x572C`)

`int sceHttpLoadSystemCookie(void)`.
1. Not initialised: `0x80431001`.
2. Pool smaller than 0x20800 bytes: `0x80431077`.
3. Set "system cookies loaded" (`data+4 = 1`), even if what follows fails.
4. Read the time (sceRtcGetCurrentTick).
5. **Discard the whole in-memory store** and re-create it (`0x64F8`, `0x64A0`): Load replaces,
   it doesn't merge.
6. Take the busy flag (`0x80431021`).
7. Check cookie.dat (section 11). Missing or bad: return 0 with an empty store.
8. Read the records and make a cookie for each one that has a domain and a name or value, and
   isn't expired.
9. Return 0, or a storage / memory error that stopped the reading. The cookies already read stay.

Each result is returned only after the file is closed and the busy flag dropped.

### sceHttpSaveSystemCookie (0x76D1363B, `0x5200`)

`int sceHttpSaveSystemCookie(void)`.
1. Not initialised: `0x80431001`.
2. No Load since boot: `0x80431078`.
3. Take the busy flag. Open cookie.dat for writing at offset 20; if that fails, create it (empty
   header) and try once more.
4. Write a record for each cookie that:
   - isn't a session cookie (expiry 0),
   - isn't expired,
   - doesn't have +28 or +32 set,
   - and keeps the running total within 0x14000 bytes (else that cookie is skipped).
5. Finish the header: length and MD5 (section 11).
6. Return 0, or the storage error.

The file isn't truncated: the header's length says where the data ends.

## 6. Authentication

### The auth list

The list is created by sceHttpInit (`0x3C54`) and freed by sceHttpEnd (`0x3CF8`).

**Globals at `data+144`:**
- +0: initialised
- +4: a pool of **16 entries of 612 bytes**
- +9796: free list
- +9800: head
- +9804: tail

**An entry:**

| Offset | Field |
|---|---|
| +0 | use count |
| +4 | references |
| +8 | state: 0 new, 1 unconfirmed (loaded, or failed once), 2 confirmed |
| +12 | type (0-3, as authType) |
| +16 | scheme (0 http, 1 https) |
| +20 (u16) | port |
| +24 | host: the connection's, or the proxy's for types 2/3 |
| +28 | path: the request path up to and including its last `/` |
| +32 | MD5 of the realm (16 bytes; zero when the realm is empty) |
| +48 | username (256 bytes) |
| +304 | password (256 bytes) |
| +560 | save flag |
| +564 | deleted |
| +568 | Digest state (32 bytes; +592 the nonce count) |
| +596 | malloc'd Digest data |
| +600, +604 | previous, next |

When the pool is empty, a new entry takes the place of the oldest one that has no references.

### On a 401 / 407 (`0xB554`, called from `0xC584` after a response)

It returns 1 to resend the request, or 0 to let the app read the response.

1. **Preconditions.**
   - Act on 401 only if auth is on (request +224 == 1), and on 407 only if proxy auth is on
     (request +310 == 1).
   - Not when request +60 == 3 or request +104 == 1 (states not determined).
   - Not when the retry count (request +76) exceeds the limit (request +196, 6 by default).
2. **Parse the challenge.** Read `WWW-Authenticate` (401) or `Proxy-Authenticate` (407) with
   `0x26FC` and `0x27B4`. The scheme is Basic or Digest. The fields are realm, nonce, opaque, qop,
   algorithm, domain and stale. The type is 0/1 for 401 and 2/3 for 407.
3. **Credentials in the URL.** If the URL gave both a non-empty user and password (request +204
   and +208), use them: skip to step 7 without a callback or an entry.
4. **No callback.** If neither callback is set (request +248 and +244), return 0.
5. **Look for an entry** (`0x4204`) with the same type, the same realm MD5 and, for server types,
   the same scheme, host, port and path prefix (`0x5150`); for proxy types the proxy's host and
   port. The longest path wins. If found, copy its username and password into the request's
   buffers (+312, +568) and set `save` to its +560. If none and the type is a proxy type, zero the
   buffers. If the entry is confirmed (state 2), or the challenge says `stale=true` (which sets
   state 2), go to step 7 with its credentials **without calling the callback**.
6. **Call the callback.** Call the auth callback (+248 with +252 as arg, else +244), as in section 4.
   - `< 0`: drop the entry's reference and return 0.
   - `>= 0`: if there was no entry, make one (`0x4474`, state 0, not yet in the list). Copy the
     buffers into it, set its +560 to `save`, and keep it on the request (+944 for a server type,
     +948 for a proxy type).
7. **Rebuild and resend.**
   - Reset the request for resending (`0xC614`) and increment the retry count.
   - Basic: `Authorization: Basic base64(user ":" pass)`, or `Proxy-Authorization` for type 2
     (`0x15DB8` and `0x2D08`). Both are added as extra headers, replacing any. For type 2 the
     buffers are zeroed afterwards.
   - Digest (`0x32D0` and `0x15EBC`, the builder at `0x2F90`): RFC 2617 with MD5, MD5-sess, qop
     auth and auth-int (auth-int hashes entityBody). cnonce is `"%08x"` of
     sceKernelGetSystemTimeLow. The fields are written in this order: username, realm, nonce,
     uri, qop, nc, cnonce, response, opaque. Each one is written as `name="value", ` (`0x4E84`), so
     **qop and nc are quoted too** (high confidence). The state goes to the entry's +568 and the
     buffers are zeroed.
   - Return 1.

**After the response** (`0x16BC0`), with the entry kept on the request:
- **401 (or 407) again:** a new entry is freed. An existing one goes back to state 1.
- **Anything else:**
  - A new entry becomes state 2 and goes to the head of the list (`0x46C0`).
  - An existing entry becomes state 2.

Only entries that reach the list can be saved.

**Preemptive authentication** (`0x3E8C` and `0x3F34`, called at `0xDBC` and `0xDC4` before every
send): if auth is on and the request has no entry yet, the best confirmed (state 2) server entry for
the URL adds its Authorization up front. For Digest the nonce count is incremented. The proxy
equivalent applies when the connection uses a proxy and proxy auth is on.

### sceHttpSetAuthInfoCallback (0x267618F4, `0xE5D8`)

`int (int id, SceHttpAuthInfoCallback cb, void *arg)`.
- Template, connection or request.
- Stores the callback and argument at settings +112/+116 (request +248/+252).
- NULL is accepted (dd_helper passes NULL, NULL and checks for < 0).
- Returns 0 or the common errors.

### sceHttpSetAuthInfoCB (0x2A6C3296, `0xE48C`)

`int (int id, SceHttpAuthInfoCB cb)`.
- Template, connection or request.
- Stores the callback at settings +108 (request +244).
- No XMB module imports it.

### sceHttpEnableAuth (0x9FC5F10D, `0xD8A8`), sceHttpDisableAuth (0xAE948FEE, `0xD9EC`)

`int (int id)`.
- Template, connection or request.
- Sets settings +88 to 1 or 0. The default is 1.

### sceHttpLoadAuthList (0x77EE5319, `0x4718`)

`int sceHttpLoadAuthList(void)`.
1. Not initialised: `0x80431001`.
2. Busy: `0x80431021`.
3. Check auth.dat (section 11). Missing or bad: return 0.
4. For each record, take a free entry (or evict one). On the end tag, the entry gets state 1,
   save 1, and goes to the head of the list.
5. Return 0, whatever the reading met.

It adds to the list without clearing it first. netfront calls FlushAuthList first.

### sceHttpSaveAuthList (0xDD6E7857, `0x4AA0`)

`int sceHttpSaveAuthList(void)`.
1. Not initialised: `0x80431001`.
2. Busy: `0x80431021`.
3. Open auth.dat for writing at offset 20; on failure create it and retry once.
4. Write, from the tail to the head, every entry that has save == 1 and isn't deleted. The state
   doesn't matter.
5. Finish the header.
6. **Return 0 even when writing failed.**

### sceHttpFlushAuthList (0x2C3C82CF, `0x3BBC`)

`int sceHttpFlushAuthList(void)`.
- List not initialised: `0x80431001`.
- Otherwise every entry is removed (`0x3DB4`): marked deleted and unlinked. An entry with
  references is freed when its last reference is dropped.
- Returns 0.
- Memory only.

## 7. Proxies

### sceHttpSetProxy (0xF0F46C62, `0xEFC0`)

`int sceHttpSetProxy(int id, int activate, int mode, const char *host, unsigned short port)`
(port in t0).

1. Init check.
2. If `mode == 1`: host NULL → `0x804311FE`; `strlen(host) + 1 > 128` → `0x80431104`. Copy the
   host and normalise it (`0x133C4`, through sceUriParse; the exact rules are not determined).
3. The kind must be template or connection; a request gives `0x80431100`.
4. **Read the network configuration into the block** (`0x10B88`), whatever the arguments:
   `sceNetApctlGetInfo(13 USE_PROXY)` sets +16. If it's 1: `(15 PROXY_PORT)` sets +172 and
   `(14 PROXY_URL)` sets +64. Any apctl error is returned here, before anything else changes. For a
   connection it also zeroes connection +64 (not determined; likely a cached proxy address).
5. Then, under the lock:
   - `activate == 0`: +16 = 0, +96 = 0 (no proxy).
   - `activate != 0 && mode == 0`: +96 = 1, meaning **the network configuration's proxy**, re-read
     at every send.
   - `activate != 0 && mode == 1`: +64 = host (the old one freed), +172 = port, +16 = 1, +96 = 0,
     meaning **this proxy**.
   - Any other mode: nothing more.
6. Return 0.

(With `activate == 0 && mode == 1` the host copy is leaked, as Sony does.)

### sceHttpGetProxy (0xD70D4847, `0xF230`)

`int sceHttpGetProxy(int id, int *activate, int *mode, char *host, unsigned int size, unsigned short *port)`
(size in t0, port in t1).
- Init check.
- Any pointer NULL: `0x804311FE`. `size < 128`: `0x80431104`.
- Template, connection, or **request** (which reads its connection's block).
- `*activate` = +16. If that is 1 and +64 is set, `strncpy(host, +64, 128)` and `*port` = +172.
  Otherwise host and port are left as they were.
- `*mode` = (+96 != 1): **0 when the network configuration's proxy is used, 1 otherwise**.
- Returns 0.

### sceHttpEnableProxyAuth (0xCDB0DC58, `0xDB24`), sceHttpDisableProxyAuth (0x951D310E, `0xDC68`)

`int (int id)`.
- Template, connection or request.
- Sets settings +174 (u16) to 1 or 0. The default is 0.
- 407 handling and preemptive proxy authentication need it on.

### Requests through a proxy (`0x105C4`, `0x16240`)

When the connection's +16 is 1 and it has a proxy host, libhttp resolves and connects to the proxy
(+64 and +172) instead of the server.

**Request line.** The URI is built with sceUriBuild:
- **http**: absolute form, flags 207, `GET http://host:port/path HTTP/1.1`.
- **https**: origin form, flags 200, inside a **CONNECT tunnel**. The tunnel's request is method 7,
  `CONNECT host:port HTTP/1.x` (flags 6).

**Proxy-Authorization** extra header:
- sent on CONNECT and on plain-http requests to the proxy;
- **left out of requests inside the tunnel**.
- On CONNECT, only that header and one other, whose name is at `data+128` (not determined), are sent.

**Keep-alive header.** `Proxy-Connection: Keep-Alive` or `close` replaces `Connection:` when the
request goes to the proxy (http, or CONNECT).

The order of the tunnel's steps (CONNECT, its 407 retry, then TLS) is *inferred* from the method 7
paths and from `0x15A80`'s states. It wasn't traced step by step.

## 8. Redirects

### sceHttpSetRedirectCallback (0xA4496DE5, `0xE744`)

`int (int id, SceHttpRedirectCallback cb, void *arg)`.
- Template, connection or request.
- Stores the callback and argument at settings +120/+124 (request +256/+260).
- NULL is accepted (dd_helper passes NULL, NULL and checks for < 0).

### Following a redirect (`0xBBA0`)

1. **Preconditions.** All of these must hold:
   - Redirect is on (request +216 == 1).
   - The status is 300-303, 305 or 307.
   - Request +104 isn't the value at a0 (not determined).
   - The count (request +72) hasn't passed the limit (request +192, 6 by default).
2. **303:** the method becomes GET unless it is HEAD.
3. **Location.** Copy the Location value (request +904 and +908). Without one: `0x80431064`.
4. **Callback.** If there is a redirect callback, call it as in section 4. `< 0`: stop; the response
   stands (return 0).
5. **Follow.**
   - Parse the location. Credentials in it go to request +204 and +208.
   - Reset the request and increment the count.
   - Set Host.
   - Move to the new host or path, through a new connection if needed (`0x120C8`). 305 is handled
     separately.
   - Resend.

**Cached redirects** (`0x21E8`, used by IsRequestInCache and the cache-first send): a 301 kept in
the cache is followed within the cache, with the callback called as `(req, 301, &method, location,
arg)`. A result < 0 sets request +216 (redirect) to 0 and stops.

## 9. The caches

Both caches are in memory only; **neither touches flash or the Memory Stick**. A cached response is
kept per URL and method in entries listed on the cache's globals. The **internal** cache is
malloc'd. The **external** cache lives in memory the caller gives, split into 512-byte blocks.

- Internal cache globals, `data+13804`: +0 initialised, +4 the size given to InitCache (also the
  default largest Content-Length), +12 the entries, and a 64-byte table at `data+13676`.
- External cache globals, `data+13824`: +0 initialised, +4 the buffer, +8 its size, +16 the free
  block list, +20 and +24 the entries, and a table at `data+13740`.

A request uses the cache only when **all** of these hold:
- Its cache mode is not 0.
- The method is GET.
- There is no `Range` or `Content-Range` extra header.

Responses are stored when they fit within the request's +48 limit (settings +48). Cache
revalidation uses `If-Modified-Since`, `Pragma` and `Cache-Control` (`0x14354`, `0xC694`).
Storing and revalidation weren't traced further. They aren't needed for compatibility (below).

### sceHttpInitCache (0xA6800C34, `0x13D64`)

`int sceHttpInitCache(unsigned int size)`.
- **No sceHttpInit check.**
- Already initialised: `0x80431020`.
- Clears its table and stores `size` (+4).
- Returns 0.

oneseg_launcher calls it with 0x14000 and ignores the result.

### sceHttpEndCache (0x78B54C09, `0x13EA4`)

`int (void)`.
- Not initialised: `0x80431001`.
- Frees every entry (`0x14994`, then free twice), then clears the globals.
- Returns 0.

### sceHttpFlushCache (0x1CEDB9D4, `0x13E0C`)

`int (void)`.
- Not initialised: `0x80431001`.
- Under the lock, drops every entry (`0xFE94`).
- Returns 0.

### sceHttpEnableCache (0x59E6D16F, `0xF444`), sceHttpDisableCache (0xCCBD167A, `0xE33C`)

`int (int id)`.
- Either one: before sceHttpInit, or **before sceHttpInitCache**, `0x80431001`. This holds for
  DisableCache too, even when only the external cache was initialised.
- Template, connection or request.
- Enable (`0xF5FC(id, 1)`): sets the cache mode (+20) to 1. If +48 is 0, sets it to InitCache's size.
- Disable: sets +20 to 0.
- Return 0.

oneseg_core checks EnableCache for < 0, so an EnableCache after InitCache has to succeed.

### sceHttpSetCacheContentLengthMaxSize (0xB0C34B1D, `0xD30C`)

`int (int id, unsigned int size)`.
- Init check. No check that a cache exists.
- Template, connection or request.
- Sets +48.
- Returns 0.

No XMB module imports it.

### sceHttpInitExternalCache (0x739C2D79, `0x13F74`)

`int sceHttpInitExternalCache(void *memory, unsigned int size)`. **Two arguments**: a buffer the
caller owns, and its size. netfront leaves a2 and a3 unset, and libhttp doesn't read them.
- **No sceHttpInit check.**
- Already initialised: `0x80431020`.
- Sets initialised = 1, stores the buffer and size, and zeroes the counters.
- `memset(memory, 0, size)` (`NULL, 0` is fine).
- Threads `size / 512` blocks into the free list: each block's first word points to the previous one.
- Returns 0.
- **It calls nothing back, returns no handle, and keeps no pointer the caller reads.**

### sceHttpEndExternalCache (0xA461A167, `0x14104`)

`int (void)`.
- Not initialised: `0x80431001`.
- Clears the globals and table. The entries live in the caller's buffer, which the caller frees.
- Returns 0.

### sceHttpFlushExternalCache (0xB0257723, `0x1406C`)

`int (void)`.
- Not initialised: `0x80431001`.
- Under the lock, drops every entry (`0x14E54`: marks it, unlinks it and gives its blocks back).
- Returns 0.

### sceHttpEnableExternalCache (0x8046E250, `0xF4C0`)

`int sceHttpEnableExternalCache(int id)`. **One argument.** netfront's a1 is unset.
- Before sceHttpInit or before InitExternalCache: `0x80431001`.
- Then `0xF5FC(id, 2)`: template, connection or request.
- Sets the cache mode (+20) to 2. If +48 is 0, sets it to the external cache's size.
- Returns 0.

There is no "DisableExternalCache": DisableCache clears the mode (but needs the *internal* cache
initialised, see above).

### sceHttpIsRequestInCache (0x54E7DF75, `0x12F8`)

`int sceHttpIsRequestInCache(int request)`. Only a0 is read; netfront passes `(req, 0, 0)`.

Returns **1** when the request's state (+60) is 0 or 2, the cache conditions above hold, and an
entry exists for its URL (after following cached redirects if redirect is on). Otherwise **0**.

It returns **0, not an error,** before sceHttpInit and for a bad id. The only error is
`0x80431076` (stack).

### sceHttpSendRequestInCacheFirstMode (0x9AFC98B2, `0x14C0`)

`int (int request, const void *data, unsigned int size)`, as sceHttpSendRequest.
1. Init check. Request id only.
2. State: 1 becomes 0. A state other than 0, 2 or 4 gives `0x80431066`.
3. If the cache conditions hold and an entry exists, the response is set up from the entry
   (`0x15B30`): status, headers and body come from the cache and the network isn't used. Return 0.
4. Otherwise it is **exactly sceHttpSendRequest** (`0x2334`, which SendRequest also calls).

## 10. The four unnamed exports

Their names are confirmed by NID (first 4 bytes of SHA-1, little-endian). Each matches exactly.

| NID | Name | Address | Kinds | Effect |
|---|---|---|---|---|
| `0xCC920C12` | `sceHttpEnableNagle` | `0xCF68` | template, connection (request: `0x80431100`) | settings +92 = 1 |
| `0xD29163DA` | `sceHttpDisableNagle` | `0xD05C` | template, connection | settings +92 = 0 |
| `0xD80BE761` | `sceHttpEnableHttp0_9` | `0xDDA0` | template, connection, request | settings +98 = 1 |
| `0xC0E69162` | `sceHttpDisableHttp0_9` | `0xDEE4` | template, connection, request | settings +98 = 0 |

- `int (int id)`. Init check, kind check, store under the lock, return 0.
- **Nagle**: when the socket is set up (`0x11000`), setting +92 is passed to
  `sceNetInetSetsockopt(fd, IPPROTO_TCP 6, TCP_NODELAY 1, &settings[92], 4)`. So
  "EnableNagle" sets TCP_NODELAY = 1, which **turns Nagle's algorithm off**. That is Sony's naming,
  taken literally. The default 0 leaves Nagle on.
- **HTTP/0.9**: with +98 set (request +234), before parsing the status line (`0x137AC`), libhttp
  peeks at the first 5 bytes (`0x10CC0`).
  - If they aren't `HTTP/`, the response is taken as HTTP/0.9: the header becomes the text
    `HTTP/0.9 200 OK\r\n\r\n`, and everything received is the body.
  - Too little data to tell (`0x80431104` from the peek): parse normally.
  - A peek of 0 or an error: `0x80431064`.
- Callers: premo_plugin calls `sceHttpEnableNagle(connection)` and requires 0. radioshack_plugin
  calls `sceHttpEnableHttp0_9(template)` and ignores the result.

## 11. The persistent stores

**Files.** libhttp doesn't open the files itself. It goes through `sceHttpStorage`
(flash0:/kd/http_storage.prx, kernel module `sceHttpStorage_Service`), which libhttp imports with
attribute 0x4009 (like sceCertLoader, not 0x4001).
- htmlviewer_plugin loads http_storage.prx before LoadSystemCookie and unloads it after
  SaveSystemCookie.
- The first argument of each storage function is an index, not a descriptor: **0 =
  `flash1:/net/http/auth.dat`, 1 = `flash1:/net/http/cookie.dat`**.

**The storage interface.** The NIDs are confirmed by name.

| Function | Notes |
|---|---|
| `sceHttpStorageOpen(index, flags, mode)` | Index ≥ 2: `0x80000100`. Already open: `0x80000020`. Flags are masked with 0x02000603 and or'ed with 0x04000000; mode with 0x1A4. Returns 0. |
| `sceHttpStorageClose(index)` | |
| `sceHttpStorageRead(index, buf, n)` | |
| `sceHttpStorageWrite(index, buf, n)` | |
| `sceHttpStorageLseek(index, offset64, whence)` | |
| `sceHttpStorageGetstat(index, SceIoStat *)` | Takes the path, not the open file. |

libhttp opens with:
- create: `0x02000602, 0644` (write, create, truncate, plus Sony's 0x02000000 flag)
- write: `2, 0`
- read: `1, 0`
- read-write: `3, 0`

**File layout** (both files), little-endian:

```
u32  body_length
u8   md5[16]          MD5 of the body_length bytes after this header (sceKernelUtilsMd5Block*)
...  body             records: u8 tag, u16 length, length bytes of data
```

**Checking a file** (`0x17494`):
- getstat;
- `st_size - 20 ≥ body_length`;
- the MD5 is recomputed and must match.

A failure means "no file": Load returns 0 with nothing loaded.

**Writing a file.** The writer (`0x1742C`, then the records, then `0x17640`) does the following:
- opens the file at offset 20 and writes the records;
- reopens it read-write, recomputes the MD5 over the given length, and writes the length and MD5 at
  offset 0.

A missing file is first created by `0x1738C`, which writes length 0 and `d41d8cd98f00b204e9800998ecf8427e`
(the MD5 of nothing). Records go through a 1024-byte buffer at `data+9956`, length at `data+9952`.

An empty store is therefore 20 bytes: `00000000` followed by the MD5 of nothing.

**cookie.dat records.** Each cookie is written as these records in this order. Strings have no NUL.

| Tag | Length | Data |
|---|---|---|
| 1 | 8 | expiry, an sceRtc tick (u64) |
| 2 | n | the domain (the store's domain key) |
| 3 | n | name (if any) |
| 4 | n | value (if any) |
| 5 | n | path (always) |
| 6 | n | comment † (if any) |
| 7 | n | comment URL † (if any) |
| 8 | 2·count | port list, u16 each (if any) |
| 9 | 4 | port count, u32 (with 8) |
| 255 | 0 | end of cookie |

**Reading cookie.dat.** The reader takes tags in any order and skips unknown tags. On tag 255 it
makes the cookie, unless it is expired, has no domain, or has neither name nor value. † as in
section 5.

**A Sony length bug.** Sony adds `3 + 4·count` to the body length for tag 9 instead of `3 + 4`.
With more than one port, the header then claims more bytes than were written, and the file fails
its check on the next Load. vitals should count correctly.

**auth.dat records.** Each saved entry is written as these records. Strings include the NUL.

| Tag | Length | Data |
|---|---|---|
| 1 | 4 | type (u32: 0/1 server Basic/Digest, 2/3 proxy) |
| 2 | 4 | scheme (u32: 0 http, 1 https) |
| 3 | 2 | port (u16) |
| 4 | n | host, NUL-terminated |
| 5 | n | path, NUL-terminated, ending in `/` |
| 6 | 16 | MD5 of the realm |
| 7 | 256 | username |
| 8 | 256 | password, in clear |
| 255 | 0 | end of entry |

**Reading auth.dat.** The reader checks the lengths of tags 1, 2, 3, 6, 7 and 8 and stops at a
mismatch. It skips unknown tags.

## 12. How the XMB calls them

The callers' notes, with addresses, are in the scratch file `callers/callers.md` of the
investigation. The ones that matter:

**netfront.prx**
- **Startup (`0xA254`):**
  1. FlushAuthList(); LoadAuthList().
  2. CreateTemplate(agent, 1, 1).
  3. EnableAuth, EnableCookie, DisableRedirect: each checked for < 0. netfront follows redirects itself.
  4. The timeouts and SslCallback.
  5. SetCookieRecvCallback(tmpl, `0x18D64`, ctx), SetCookieSendCallback(tmpl, `0x18DF0`, ctx),
     SetAuthInfoCallback(tmpl, `0x187C0`, ctx). None is checked.
  6. InitExternalCache(NULL, 0); EnableExternalCache(tmpl). Neither is checked.
- **Shutdown:** DeleteTemplate; EndExternalCache; free its buffer; SaveAuthList; FlushAuthList.
- **Settings change:**
  - Flush/End/InitExternalCache(malloc'd buffer, size), then EnableExternalCache and FlushExternalCache.
  - SetProxy(tmpl, activate, mode, host or NULL, port), using 0 → (0, 0), 1 → (1, 1) and 2 → (1, 0).
    A non-zero result stops there. Otherwise EnableProxyAuth for (1, 1) and DisableProxyAuth for the
    rest.
- **Per request:**
  - `IsRequestInCache(req, 0, 0) == 1` → SendRequestInCacheFirstMode, else SendRequest.
  - After some failures it retries with SendRequestInCacheFirstMode(req, NULL, 0).
- **Callbacks:**
  - Receive (`0x18D64`): returns 0 (accept) or -1 (reject or refused), by the user's setting or a
    prompt, and ignores its arguments.
  - Send (`0x18DF0`): always returns 0.
  - Auth (`0x187C0`):
    - It takes up to 255 characters each into username and password.
    - For types 0/1 it uses its own saved logins or a dialog. If username is already filled (by
      libhttp from the auth list), it returns 0 without asking.
    - For types 2/3 it uses the network settings' proxy login.
    - It sets `*save`.
    - It returns -1 on cancel or at the 5th try for a URL.
- **Cookie API (netfront exports):** AddCookie(url, cookie, length), and GetCookie twice: (buf of
  8192, &len) then (exact buffer, NULL, len). See section 5.

**htmlviewer_plugin.prx**
- Loads http_storage.prx, then LoadSystemCookie(); later SaveSystemCookie(), then unloads it.
  Results are ignored.
- Its own template does DisableAuth and DisableCookie (checked).
- GetProxy(id, &a, &m, host, 256, &port) with outputs pre-set. It checks the result != 0 and
  compares host and port with "px.ifilter.jp":80 (i-FILTER detection).
- `sceHttp_A909F2AE(0xAA60, 0)`: a debug-log callback. Sony rejects it with `0x804311FE`.

**htmlviewer_ui.prx (the delete menu)**
- FlushExternalCache().
- FlushAuthList(); SaveAuthList().
- FlushCookie(); SaveSystemCookie().
- Nothing is checked.

**dd_helper.prx**
- On a **connection**, each checked for < 0: EnableAuth; SetAuthInfoCallback(conn, cb or **NULL**,
  ctx); EnableRedirect; SetRedirectCallback(conn, **NULL, NULL**); EnableCookie;
  SetCookieSendCallback(conn, NULL, NULL); SetCookieRecvCallback(conn, NULL, NULL).
- Its auth callback hands (type, ., realm, user, pass, .) to its own app's callback and sets `*save = 0`.

**Others**
- store_browser: SetAuthInfoCallback(tmpl, a callback that copies a fixed login, NULL).
- oneseg_core: EnableCache(tmpl), checked; SetRedirectCallback(tmpl, a callback that saves the
  location, returns 0).
- oneseg_launcher: InitCache(0x14000).
- premo: sceHttpEnableNagle(conn) must return 0.
- radioshack: sceHttpEnableHttp0_9(tmpl).

**What breaks if a function returns 0 and does nothing.** No crash comes from the calls
themselves, provided the out-parameters are written as vitals does now:
- GetCookie: `*length` and the buffer.
- GetProxy: its outputs.
- IsRequestInCache: returns 0.

What doesn't work in that case:
- No cookie is ever sent: netfront's send callback adds nothing. libhttp has to keep cookies itself.
- No 401/407 is retried.
- No proxy is used.
- The cookie and auth files are never read or written.
- dd_helper's and oneseg's redirect expectations are met only because redirect itself works.

## 13. What vitals needs, and the simplest compatible behaviour

- **Every setter**: accept the kinds listed above, accept NULL callbacks, store into the settings
  (inherited by copy), and return 0. Sony's errors are only for init and bad id.
  - The Nagle pair must reject request ids.
  - SetProxy must reject request ids.
- **Defaults**: cookies and authentication **on**. The template's 3rd argument is the proxy "auto" flag.
- **Caches**: never caching is compatible.
  - Init/End/Flush need only the initialised flags and their `0x80431020` / `0x80431001` results.
  - EnableCache needs InitCache first (oneseg checks it).
  - EnableExternalCache needs InitExternalCache first.
  - IsRequestInCache returns 0 always.
  - SendRequestInCacheFirstMode is SendRequest, with its own state rule (1 → 0; not 0/2/4 →
    `0x80431066`).
  - SetCacheContentLengthMaxSize stores +48.
  - Don't write into the caller's buffer beyond what InitExternalCache's memset does. Even the memset
    is optional, since nobody reads it.
- **Cookies**: needed for the browser to log in anywhere.
  - An in-memory store with the rules in section 5.
  - The send and receive callbacks as specified.
  - GetCookie's length rule (strlen + 3), and its `length == NULL` and `size == length` uses.
  - Load replaces the store; Save needs a prior Load.
  - The file format in section 11, written through sceHttpStorage (weak import) or with the same
    paths and format.
- **Authentication**: Basic is enough for most sites today; Digest as RFC 2617.
  - The 16-entry list, the callback's pre-filling, the state 0/1/2 rules and the retry limit of 6.
  - auth.dat as in section 11.
  - SaveAuthList returns 0 even on failure.
- **Proxies**: manual (mode 1) and system (mode 0, from sceNetApctlGetInfo 13/14/15).
  - Absolute-URI requests for http; CONNECT for https.
  - The `Proxy-Connection` headers.
  - GetProxy's mode inversion (+96 == 1 → 0).
- **Redirect callback**: call it before following, with a pointer to the method. A result < 0 leaves
  the 3xx for the app.
- **HTTP/0.9**: optional. Without it, a 0.9 server gives a bad-response error, as with it off.

## 14. Not determined

- The exact meaning of the cookie flags at +24, +28, +32, +44 and +60. Comment and CommentURL for
  tags 6/7 are inferred.
- The full cookie acceptance rules (domain-dot checks, Port and Version handling in `0x7294`).
- The proxy host normalisation in `0x133C4`.
- Connection +64, zeroed by SetProxy.
- Which header besides Proxy-Authorization is kept on CONNECT (`data+128`).
- The request states at +60 and the field at +104 that stop authentication and redirects.
- The cache's storage and revalidation rules: how entries are keyed and replaced, and when
  If-Modified-Since is sent. vitals doesn't need them if it never caches.
- Whether a Digest entry's `stale=true` path sends the new nonce. It sets state 2 and reuses the
  credentials, but the nonce handling wasn't traced.
- sceHttp_A909F2AE's name. Debug-log candidates didn't match its NID.
