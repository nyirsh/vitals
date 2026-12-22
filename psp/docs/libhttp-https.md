# Sony's PSP libhttp: HTTPS setup, the SSL callback, and keep-alive

What Sony's 6.61 libhttp does in the HTTPS setup exports (sceHttpsInit, sceHttpsInitWithPath,
sceHttpsLoadDefaultCert, sceHttpsGetCaList, sceHttpsEnd), the certificate check and its callback
(sceHttpsSetSslCallback, the option bits, sceHttpsGetSslError), and in keep-alive (the
CreateConnection argument, sceHttpEnable/DisableKeepAlive, socket reuse, pipelining). It also covers
how the XMB and kd modules call them. Read from 6.61's own modules
(`dumps/psp/6.61/flash0/kd/libhttp.prx`, `kd/cert_loader.prx`, `vsh/module/*.prx`, `kd/*.prx`, all
decrypted).

Read [libhttp-browser.md](libhttp-browser.md) sections 1-4 first. This document uses its
conventions: addresses, `data+N` globals, the object model, the settings block, the lock and the
id kinds. libssl's side is in [libssl-internal.md](libssl-internal.md): `SSL_CTX_new`,
`SSL_CTX_set_verify`, the certificate verify callback, `d2i_X509`, the CA list, the client
certificate callback, `PEM_ASN1_read_bio`, `d2i_PrivateKey`.

Confidence: everything here is read from the code unless it says *inferred* or *not
determined*.

## Contents

1. Globals, offsets and errors
2. sceHttpsInit, sceHttpsInitWithPath, sceHttpsEnd
3. sceHttpsLoadDefaultCert and cert_loader
4. sceHttpsGetCaList
5. The HTTPS options: sceHttpsEnable/DisableOption, sceHttpsEnable/DisableOptionPrivate
6. The TLS connect, and Sony's certificate check
7. sceHttpsSetSslCallback, and the callback
8. sceHttpsGetSslError
9. The client certificate
10. Keep-alive: settings and the Connection header
11. Keep-alive: socket reuse, liveness, pipelining and closing
12. How the XMB and kd modules call these
13. What vitals needs
14. Not determined

## 1. Globals, offsets and errors

### HTTPS globals

| Global | Contents |
|---|---|
| `data+108` | Global HTTPS option bits. Initial value **0x3D** (in the initialised data). |
| `data+10980` | HTTPS initialised (1/0). |
| `data+10984` | Number of CA certificates in the list. |
| `data+10988` | The CA list: a libhttp-malloc'd array of `X509 *` (libssl objects). |
| `data+10992`, `data+10996` | Client certificate: DER bytes (CRYPTO_malloc'd), and their length. |
| `data+11000` | Private key: a CRYPTO_malloc'd, NUL-terminated copy of the app's PEM text. |

### Settings-block offsets used here

These add to libhttp-browser.md §3. Offsets are in the 176-byte block, at template+N,
connection+176+N and request+136+N.

| Offset | Setting | Default (CreateTemplate) | Set by |
|---|---|---|---|
| +76 | keep-alive (1/0) | 0 | Enable/DisableKeepAlive; CreateConnection's argument (§10) |
| +100 | per-object HTTPS options; 0 means "use the global `data+108`" | 0 | sceHttpsEnable/DisableOptionPrivate |
| +104 | TLS protocol mode: 0 SSLv3, 1 TLSv1 with one SSLv3 retry, 2 TLSv1 only | 1 if the game's SDK version ≤ 0x060600FF, else 2 | not set by any export |
| +144, +148 | SSL callback, argument | NULL | sceHttpsSetSslCallback |

### Connection fields (404 bytes)

| Offset | Field |
|---|---|
| +4 | scheme: 0 http, 1 https |
| +8 | reference count (each request on it holds one) |
| +12 | requests in flight on the socket (pipelined) |
| +16, +20 | id of the request at the head of the pipeline (its response is being read), and of the tail |
| +24 | id of the request sending a body (state 6) |
| +32, +36 | errno and PSP error of the last socket failure |
| +40, +44 | SSL error code and detail flags (§6), moved to the request by `0x13BB0` |
| +48 | socket |
| +52 | socket state (§11) |
| +56 | host; +64 resolved flag |
| +72 | "the last response said close" |
| +76, +80 | `SSL *`, `SSL_CTX *` |
| +84 | the verify callback ran (makes teardown send close_notify) |
| +176 | settings: +252 keep-alive, +276 HTTPS options, +280 TLS mode, +320/+324 SSL callback/arg |
| +352 | sockaddr; +368 receive buffer; +400 port |
| +388 | chain of connections made internally for redirects/requests to other hosts (§11) |

### Request fields

| Offset | Field |
|---|---|
| +44, +48 | next and previous request ids in the connection's pipeline |
| +52, +56 | SSL error code and detail flags, for sceHttpsGetSslError |
| +60 | phase: 0 not sent, 2 body still to send, 3 sent, 4 headers received, 5 done, 6 SSL error, 7 network error, 8 connection lost under it |
| +96 | close the socket once this body is read (set when a later pipelined request is deleted) |
| +104 | this request is re-sending on a connection it already holds |
| +212 | keep-alive (its settings +76) |
| +832, +836 | Content-Length (64-bit); +840 Content-Length known; +844 chunked |
| +848 | the response asked to close |
| +852, +856 | the response's HTTP major and minor version |
| +928, +932 | its connection; a redirect/other-host connection, used instead when set |

### Errors met here

These add to libhttp-browser.md §2.

| Code | Where |
|---|---|
| `0x80431004` | sceHttpsInitWithPath with any argument non-zero |
| `0x80431020` | sceHttpsInit / InitWithPath while HTTPS is initialised |
| `0x80431021` | SendRequest when the connection's socket is busy (§11) |
| `0x80431022` | out of memory (Init, LoadDefaultCert) |
| `0x80431067` | DeleteConnection while requests still reference it; DeleteRequest while the request is in use |
| `0x8043106C` | ReadData on a request whose connection was lost under it (phase 8) |
| `0x8043106E` | ReadData/headers of a pipelined request before the requests ahead of it are done |
| `0x80431075` | an SSL failure; also a bad PEM, a PEM that doesn't decode, or d2i_X509 failing in Init/LoadDefaultCert |
| `0x80431079` | SendRequest on an https connection while HTTPS isn't initialised |
| `0x8002013A` | libssl isn't loaded (Init and InitWithPath probe it) |
| `0x80435022` | SSL error code: out of memory during the certificate check |
| `0x80435060` | SSL error code: the certificate check failed (detail flags say why) |
| `0x80435061` | SSL error code: SSL_ERROR_SSL from the handshake (any other handshake failure) |
| `0x80435062` | SSL error code: SSL_ERROR_SYSCALL (I/O) |
| `0x80435064` | SSL error code: the proxy refused CONNECT (status not 200) |

## 2. sceHttpsInit, sceHttpsInitWithPath, sceHttpsEnd

```c
typedef struct SceHttpsData {
	const char *ptr;     /* PEM text; needn't be NUL-terminated */
	unsigned int size;   /* its length in bytes */
} SceHttpsData;

int sceHttpsInit(int rootCertNum, SceHttpsData **rootCerts, SceHttpsData *clientCert,
                 SceHttpsData *privateKey);
int sceHttpsInitWithPath(int a0, int a1, int a2);
int sceHttpsEnd(void);
```

The structure name is *inferred*. The layout (pointer at +0, size at +4) and every use are read
from the code. `rootCerts` is an array of `rootCertNum` **pointers** to SceHttpsData, not an array
of structures.

### sceHttpsInit (0xE4D21302, `0x9B88`)

1. If less than 1968 bytes of stack are free, return `0x80431076`.
2. **There is no sceHttpInit check.**
3. If HTTPS is already initialised (`data+10980`), return `0x80431020`. Nothing is changed or
   freed.
4. Call libssl's `0x9266C0D5` (used-memory-max) to see whether libssl is loaded. If it returns
   `0x8002013A`, return that.
5. Set count and list to 0 (`data+10984`, `data+10988`).
6. **CA list.** This step runs only when `rootCerts != NULL && rootCertNum > 0`. If either is
   missing, the list stays empty.
   1. Set the count to `rootCertNum`.
   2. Allocate the list with libhttp's malloc (`0xC894`): `rootCertNum * 4` bytes, zeroed.
   3. For each `rootCerts[i]`:
      1. Copy `size` bytes into a CRYPTO_malloc'd buffer of `size+1` and NUL-terminate it.
      2. Decode it with the PEM reader `0x9A00` (below): once to get the size, then into a
         CRYPTO_malloc'd DER buffer.
      3. `d2i_X509(NULL, &p, derLen)`.
      4. Free the text and the DER buffer, and store the `X509 *` in `list[i]`.
   4. Any decode or d2i failure returns `0x80431075`. An allocation failure returns `0x80431022`.
7. **Client certificate** (if `clientCert != NULL`). Copy and NUL-terminate it as above, and decode
   the PEM to DER. Keep the DER buffer in `data+10992` and its length in `data+10996`. **It isn't
   parsed now.** It is d2i'd at every handshake that asks for it (§9). A decode failure returns
   `0x80431075`.
8. **Private key** (if `privateKey != NULL`). Keep a CRYPTO_malloc'd NUL-terminated copy of the
   PEM **text** in `data+11000`. It isn't decoded now.
9. Set `data+10980 = 1` and return 0.
10. On any failure after step 4, run the End cleanup (`0xA270`, below) before returning. That
    cleanup frees what was built so far and clears the initialised flag. The cleanup is skipped for
    `0x80431020` and `0x8002013A`.

**The PEM reader** is `0x9A00(text, out, &outLen, outSize)`. It reads only the **first** PEM block
in the buffer:

- It finds the first `-`, the end of that line (`\n`), and the next `-` after it (the END line).
- It base64-decodes each line between them. Every line must end in `\n`; a `\r` before the `\n` is
  dropped. The base64 decoder is at `0x0`.
- With `out == NULL` it returns the decoded size + 1 in `*outLen`. With a buffer it returns the
  exact size and fails with `0x80431104` if `outSize` is too small.
- A missing marker or newline is `0x80431025`. The callers map every failure to `0x80431075`.

DER input isn't accepted, and the BEGIN/END labels aren't checked.

### sceHttpsInitWithPath (0x68AB0F86, `0x9EEC`)

1. Stack check (1968), then return `0x80431020` if HTTPS is already initialised. Probe libssl as
   in sceHttpsInit.
2. **If any of the three arguments is non-zero, return `0x80431004`.** No path is ever opened.
   6.61 has no file-loading code behind this export.
3. With all three 0: initialise with an empty CA list (`data+10980 = 1`, count = 0, list = NULL)
   and return 0. The client certificate and key globals aren't touched.

What the three arguments were meant to be can't be determined from 6.61. They are probably paths
for a CA file, a client certificate and a key (*inferred* from the name only).

### sceHttpsEnd (0xF9D8EB63, `0xADCC`) → `0xA270`

1. Stack check (2032). No sceHttpInit check.
2. If HTTPS isn't initialised, return `0x80431001`.
3. `X509_free` every non-NULL list entry, free the list (libhttp free), and set the list pointer to
   NULL. **The count `data+10984` is not reset.** Init and InitWithPath reset it.
4. `CRYPTO_free` the client certificate DER (both globals become 0) and the private key text.
5. Set `data+10980 = 0` and return 0.

Existing connections keep their `SSL_CTX` and `SSL` objects; nothing per-connection is touched.
A later SendRequest on an https connection fails with `0x80431079` (§6).

## 3. sceHttpsLoadDefaultCert and cert_loader

```c
int sceHttpsLoadDefaultCert(int group, unsigned int mask);
```

### sceHttpsLoadDefaultCert (0x87797BDD, `0x9FA4`)

It loads certificates from the flash list through `sceCertLoader` and **appends** them to the CA
list.

1. Stack check (1984).
2. If sceHttpInit hasn't run, run the End cleanup (`0xA270`) and return `0x80431001`. **This tears
   HTTPS down.**
3. **It doesn't check that HTTPS is initialised.** Called before sceHttpsInit, it appends to the
   globals, and sceHttpsInit's step 5 then drops them (a leak). Called after sceHttpsEnd, it uses
   the stale count with a NULL list and reads through it (a Sony bug).
4. Ask for the size:
   `n = sceCertLoader_DD629A24(group, mask, NULL, NULL, 0, &size)`. If `n < 0`, run the End cleanup
   and return n.
5. `buf = CRYPTO_malloc(size)`. On failure, run the cleanup and return `0x80431022`.
6. `n = sceCertLoader_DD629A24(group, mask, &head, buf, size, &used)`. If `n < 0`, run the cleanup
   and return n.
7. If `n > 0` and `head != NULL`:
   1. Make a new list of `count + n` pointers (libhttp malloc, zeroed) and copy the old entries in.
   2. For each node of the loader's list, PEM-decode its text (DER buffer with libhttp malloc),
      `d2i_X509`, and append the result.
   3. Free the old list and set `count += nodes`.
8. Free `buf` and return 0 if the game's SDK version ≤ 0x02050010, else `n`.
9. If a decode fails, return `0x80431075`. Every negative return first runs the End cleanup, so a
   failed LoadDefaultCert leaves HTTPS **uninitialised**.

So Init's list and the default certificates are **merged** into one list. Calling it twice loads the
same certificates twice; nothing removes duplicates.

### cert_loader's export (sceCertLoader 0xDD629A24, `cert_loader.prx` `0x0`)

```c
int sceCertLoader_DD629A24(int group, unsigned int mask, CertNode **list, void *buf,
                           unsigned int bufSize, unsigned int *size);
typedef struct CertNode { char *pem; struct CertNode *next; } CertNode;
```

It reads `flash0:/data/cert/CA_LIST.cer`, which holds PEM certificates at fixed offsets coded per
group and bit.

- The certificates are in **groups 1-14**. `mask` selects certificates within a group, one bit per
  certificate.
- Group 0 means every group the caller's SDK version allows, each with its full mask. A group with
  `mask == 0xFFFFFFFF` means that group's full mask.
- Several groups and bits exist only for newer SDK versions (thresholds 0x02000010, 0x02060010,
  0x03030010, 0x04010010, 0x05050510, 0x0605FFFF, 0x060600FF), read through
  `SysMemForKernel 0xB4F00CB5`.
- Bits outside the group's (SDK-limited) size, a group ≥ 15, or no certificate selected:
  `0x80000025`. A bad user pointer: `0x80000023`. `bufSize` too small: `0x80000022`.
- **Output.** It returns the number of certificates and writes the bytes needed to `*size`.
  - With `buf`, it fills `buf` with 8-byte nodes, each followed by its NUL-terminated PEM text,
    4-aligned. `*list` points to the first node.
  - With `list == NULL && buf == NULL` it only sizes.

The exact certificate per group and bit wasn't mapped. The structure is from the code; group
meanings are *not determined*.

libhttp's on-demand lookup (§6, option 0x40) walks the same export certificate by certificate.

## 4. sceHttpsGetCaList (0xD11DAB01, `0xAD2C`)

```c
int sceHttpsGetCaList(void ***caList, int *caNum);   /* *caList: the X509 * array */
```

- Stack check (2032).
- If HTTPS isn't initialised, return `0x80431001`.
- If either pointer is NULL, return `0x804311FE`.
- Otherwise `*caList` gets **libhttp's own array** of `X509 *` (not a copy), and `*caNum` gets the
  count. Return 0.

The entries are libssl X509 objects, usable with the sceSsl certificate getters (sceSslGetSubjectName
...). They stay valid until sceHttpsEnd or the next LoadDefaultCert, which frees the array. An
empty list gives NULL and 0.

## 5. The HTTPS options

### The bits

| Bit | Meaning (from the check in §6) | Name in the SDKs |
|---|---|---|
| 0x01 | verify the server at all. Without it nothing is checked, and the SSL callback is called with flags 0. | SERVER_VERIFY |
| 0x02 | send a client certificate (registers the client cert callback) | CLIENT_VERIFY |
| 0x04 | host name check (subjectAltName dNSName, else CN) → detail 0x04 | CN_CHECK |
| 0x08 | notAfter of every chain certificate → detail 0x08 | NOT_AFTER_CHECK |
| 0x10 | notBefore of every chain certificate → detail 0x10 | NOT_BEFORE_CHECK |
| 0x20 | flag an unknown CA → detail 0x20. Without it, an untrusted chain isn't flagged. | KNOWN_CA_CHECK |
| 0x40 | look the issuer up in the flash list on demand (cert_loader), and fail hard when nothing trusts it | private |
| 0x80 | don't search the loaded CA list (sceHttpsInit / LoadDefaultCert) | private |
| 0x100 | don't search the loaded list, and limit the on-demand lookup to cert_loader group 3 | private |

The names in the last column are the SDK's public flag names. The meanings of 0x40, 0x80 and 0x100
are read from the code; their names are *inferred*.

**Which options apply.** The connection's settings +100 (`conn+276`) is used if it is non-zero.
Otherwise the global `data+108` is used. The two are **not** merged. An object whose private
options are non-zero ignores sceHttpsEnable/DisableOption completely.

### sceHttpsEnableOption (0xBAC31BF1, `0xAE00`), sceHttpsDisableOption (0xB3FAF831, `0xAE48`)

`int (unsigned int bits)`.

- Stack check (2032). **No init checks at all** (neither sceHttpInit nor sceHttpsInit).
- Enable does `data+108 |= bits`; Disable does `data+108 &= ~bits`. Return 0.
- The setting is global, takes effect at the next handshake, and isn't reset by sceHttpsEnd or
  sceHttpEnd.

### sceHttpsEnableOptionPrivate (0x87F1E666, `0xA374`), sceHttpsDisableOptionPrivate (0x3C478044, `0xA4A4`)

`int (int id, unsigned int bits)`.

- Stack check (2000), sceHttpInit check (`0x80431001`).
- Kinds: template or connection. A request gets `0x80431100`.
- OR (or AND-NOT) the bits into settings +100: template+100, connection+276.
- A connection copies its template's value when it is created.

## 6. The TLS connect, and Sony's certificate check

### Where it runs

1. SendRequest (`0xCB0`) first rejects an https connection when HTTPS isn't initialised
   (`0x80431079`).
2. The connect path (`0x10720`) then works on a new socket:
   1. `socket(AF_INET, SOCK_STREAM)`.
   2. Socket options (`0x11018`: SO_RCVTIMEO, SO_SNDTIMEO, TCP_NODELAY).
   3. A non-blocking connect with the timeout.
   4. For https through a proxy, the CONNECT tunnel (`0xA5DC`).
   5. Then `0xA718(request, fd)`.

`0xA718`:

1. If HTTPS isn't initialised: `0x80431079`.
2. Choose the options (§5).
3. If the connection still holds an `SSL *`, keep it if `SSL_session_reused` is 1 and return 0.
   Otherwise shut it down, `SSL_clear`, `SSL_set_session(NULL)`, `SSL_set_bio(0,0)` and `SSL_free`
   it. Teardown always frees the SSL first (below), so in practice this branch doesn't run.
4. If there's no `SSL_CTX` yet, create one:
   1. `SSL_CTX_new(TLSv1_client_method())` when the TLS mode (settings +104) is 1 or 2, else
      `SSLv3_client_method()`.
   2. `SSL_CTX_ctrl(ctx, 32 /*SET_OPTIONS*/, 0x2000FFFF, 0)`. That value is OpenSSL's bug
      workarounds plus 0x20000000 (`SSL_OP_NETSCAPE_CA_DN_BUG` in 0.9.8; *inferred*).
   3. `SSL_CTX_set_verify(ctx, 5, NULL)`.
   4. `SSL_CTX_set_cert_verify_callback(ctx, 0x8F68, connection)`.
   5. If option 0x02 is set: `SSL_CTX_set_client_cert_cb(ctx, 0x983C)`.
   6. Set the shutdown-during-handshake flag to 1 (`0xD5ABC603`).
5. `SSL_new`, `BIO_new_socket(fd, 0)`, `SSL_set_bio`, `SSL_set_connect_state`,
   `SSL_do_handshake`.
6. Switch on `SSL_get_error`:
   - NONE (or anything but SSL and SYSCALL) with a result ≥ 0 is success.
   - SSL_ERROR_SSL: `conn+40 = 0x80435061` unless already set.
   - SSL_ERROR_SYSCALL: `conn+40 = 0x80435062` unless already set.
   - A failure tears the SSL down (`0xB174`) and returns `0x80431075`.
7. Back in `0x10720`:
   - **One SSLv3 retry.** The handshake failed, `conn+40 == 0x80435061` and the mode is 1. Close
     the socket, set the mode to 0 and clear the error, and connect again with SSLv3. This applies
     to games built with SDK ≤ 6.06.
   - Any other failure: copy the connection's +40/+44 into the request's +52/+56 (`0x13BB0`, which
     clears the connection's copy) and close the socket.

**Teardown** (`0xB174`):

1. If the verify callback ran (`conn+84`), `SSL_shutdown` (close_notify).
2. `SSL_clear`, `SSL_set_session(NULL)`, `SSL_set_bio(0,0)`, `SSL_free`.
3. `SSL_CTX_free`.

It runs whenever the socket closes. **There is no TLS session resumption.** Each new TCP connection
gets a new `SSL_CTX` and a full handshake. Keep-alive reuses the TLS connection itself on the same
socket.

### The check (verify callback `0x8F68`)

Called by libssl as `cb(ssl, X509 *chain[], int n, conn, int *verifyResult)`, leaf first (see
libssl-internal.md). It returns 1 to continue the handshake and 0 to fail it. It always sets
`conn+84 = 1`.

1. **Option 0x01 is clear.** `*verifyResult = 0`, nothing else is checked, and the flags are 0. Go
   to step 6.
2. **No certificates.** If `n == 0`, return 0.
3. **For every certificate in the chain:**
   1. No issuer name: detail 0x02 and `*verifyResult = 2`.
   2. With 0x10: notBefore later than now → detail 0x10, result 9.
   3. With 0x08: now later than notAfter → detail 0x08, result 10. Times come from the sceSsl time
      helpers.
   4. A memory failure: `conn+40 = 0x80435022`, result 17, return 0.
4. **Host name** (with 0x04).
   1. Read chain[0]'s subjectAltName (`55 1D 11`). Walk its GeneralNames and compare each against
      the connection's host (`0xAF60`).
   2. If none matches (or there is no SAN), find the subject's `commonName` entries and compare
      them (`0xB20C` → `0xAF60`).
   3. No match: detail 0x04.
   4. The comparison's wildcard rules weren't worked out (*not determined*).
5. **Finding a trust anchor.** For i = 0, 1, ... take `issuer = X509_get_issuer_name(chain[i])`.
   1. **Loaded list** (only when `(options & 0x180) == 0`). If a CA's subject equals the issuer
      (`X509_NAME_cmp`), the chain is anchored at i. **The CA's signature on chain[i] is not
      checked.**
   2. **On-demand flash lookup** (when 0x40 is set and the list had no match). Walk cert_loader's
      certificates one at a time (`0xB32C`):
      - Normally groups 1, 2, ... with mask 1, 2, 4, ..., moving to the next group when a mask
        isn't found and stopping at the first group without a certificate 1.
      - With 0x100, group 3 only.
      - A certificate whose subject equals the issuer and whose key verifies chain[i]
        (`X509_verify`) anchors the chain. A failed load returns its error, and the callback
        returns 0.
   3. If not anchored and `i+1 < n`: `subject(chain[i+1])` must equal `issuer(chain[i])`.
      Otherwise return 0 (a wrongly ordered chain is a hard failure). Continue with i+1.
   4. **Anchored at i.**
      - If the game's SDK version > 0x060600FF, verify each chain certificate's signature with the
        next one's key, from i down to 1. A failure returns 0. Older games skip this.
      - Then basicConstraints for chain[i] .. chain[1]. Present with cA false: detail 0x02.
        `pathLen + 1 < depth`: return 0.
   5. **Never anchored.** With 0x20: detail 0x20.
6. **The result.**
   1. If the detail flags are non-zero: `conn+44 = flags`, `conn+40 = 0x80435060`, verdict "fail".
   2. If the connection has an SSL callback (`conn+320`), call it (§7). A result ≥ 0 clears
      `conn+40/+44` and accepts. A negative result fails.
   3. On "fail", the handshake is failed (return 0) **only if the CA list is non-empty or option
      0x40 is set**.
   4. Otherwise it is **accepted anyway** (return 1, `*verifyResult = 0`). `conn+40/+44` stay set:
      they never reach the request, because only failure paths copy them.

So a game that calls `sceHttpsInit(0, NULL, NULL, NULL)` and nothing else, with the default options
0x3D, accepts every server. sceHttpsGetSslError then reports nothing. With certificates loaded, an
unknown CA, a bad date or a host mismatch fails the handshake (`0x80431075`), and GetSslError gives
`0x80435060` with the detail flags.

A failure that isn't flagged (bad chain order, bad signature, path length) fails the handshake with
`conn+40` still 0. The SSL_ERROR_SSL path then makes it `0x80435061`, and for mode-1 games that
triggers the SSLv3 retry (*read from the code; the retry then fails the same way*).

## 7. sceHttpsSetSslCallback (0x569A1481, `0xABFC`)

```c
/* verifyErr: the detail flags (0x02 issuer not a CA / no issuer, 0x04 host, 0x08 expired,
 *   0x10 not yet valid, 0x20 unknown CA); 0 when everything passed or 0x01 was off.
 * sslCert: the server's chain as libssl X509 pointers, leaf first; certNum: how many.
 * Return >= 0 to accept (the SSL error is cleared), < 0 to reject (the handshake fails, unless the
 *   accept-anyway rule of §6 step 6 applies: empty CA list and no 0x40). */
typedef int (*SceHttpsCallback)(unsigned int verifyErr, void *const sslCert[], int certNum,
                                void *userArg);
int sceHttpsSetSslCallback(int id, SceHttpsCallback callback, void *userArg);
```

- Stack check (2000) and sceHttpInit check.
- Kinds: **template or connection only**. A request gets `0x80431100`.
- Store at settings +144/+148: template+144, connection+320. No NULL check; NULL removes it.
- Return 0.

A connection copies the template's callback when it is created. Setting it on a template afterwards
doesn't reach existing connections.

**When it is called.** Once per handshake, inside the verify callback, after all the checks: always
when the connection has one, **even when the flags are 0**, and also when option 0x01 is off (flags
0). It runs on the thread doing SendRequest, without the lock held, with the usual 4 KB stack
margin (libhttp-browser.md §4).

The prototype matches dd_helper's forwarder `0x191CC`: it passes its own four arguments on to the
app's callback and returns -1 when there is none. netfront's two forwarders agree too.

**sceHttpsEnable/DisableOption interact only through the flags.** The callback sees the detail bits
of the checks the options enabled. Its result overrides the verdict either way.

## 8. sceHttpsGetSslError (0xAB1540D5, `0xAB0C`)

```c
int sceHttpsGetSslError(int request, int *sslErr, unsigned int *detail);
```

- Stack check (2016).
- If **HTTPS** isn't initialised, return `0x80431001` (not sceHttpInit: `data+10980`). Sony's code
  then also decrements a reference through an uninitialised stack slot; a reimplementation just
  returns.
- If either pointer is NULL, return `0x804311FE`.
- Kind: request only. Otherwise the lookup's error, `0x80431100`.
- `*sslErr = request+52` and `*detail = request+56`. Return 0.

The values are those of the request's last SSL failure:

- `0x80435060` with the flags of §6.
- `0x80435061` or `0x80435062` with whatever detail was left.
- `0x80435022`.
- `0x80435064` for a refused CONNECT.

They are copied from the connection only on failure paths (`0x13BB0`, called by the handshake
failure in `0x10720` and by SSL read/write failures in SendRequest), and only when non-zero. Nothing
clears them on the request: they are 0 for a new request and stay after a later success. A handshake
accepted by the callback or by the accept-anyway rule leaves them 0.

## 9. The client certificate

Registered only when option **0x02** is set. The default 0x3D lacks it, so a certificate passed to
sceHttpsInit is **never sent** unless the app enables 0x02.

The callback `0x983C(SSL *ssl, X509 **x509, EVP_PKEY **pkey)`:

1. Set `*x509 = *pkey = NULL`.
2. If no certificate was loaded (`data+10992 == 0`), return 0 (none).
3. `cert = d2i_X509(NULL, &der, len)`.
4. Create a memory BIO, write the key text into it with `BIO_printf(bio, "%s", key)`, and read the
   key with `PEM_ASN1_read_bio(d2i_PrivateKey, "PRIVATE KEY", bio, NULL, NULL, NULL)`.
5. Send the certificate only if its issuer name equals one of the CA names in the server's
   CertificateRequest (`0x92FA8B34` count, `0x7BDAF864` i-th, `X509_NAME_cmp`). An empty CA list in
   the request means **not sent**.
   - Match: `*x509 = cert`, `*pkey = key`, return 1.
   - Otherwise (or on any failure): free both, return 0.
6. Free the BIO.

The key is parsed from text at every handshake that asks for it. Which PEM labels the libssl reader
accepts for "PRIVATE KEY" is libssl's concern (libssl-internal.md).

## 10. Keep-alive: settings and the Connection header

### sceHttpEnableKeepAlive (0x78A0D3EC, `0xD44C`), sceHttpDisableKeepAlive (0xC7EF2559, `0xD540`)

`int (int id)`.

- Stack check (2016) and sceHttpInit check.
- Kinds: template (+76) or connection (+252). A request gets `0x80431100`.
- Store 1 or 0 and return 0.

### sceHttpCreateConnection's keep_alive

```c
int sceHttpCreateConnection(int tmpl, const char *host, const char *scheme, unsigned short port,
                            int keepAlive);
int sceHttpCreateConnectionWithURL(int tmpl, const char *url, int keepAlive);
```

The connection copies the template's settings. Then `keepAlive` **overwrites** settings +76
(`conn+252`), whatever the template had. The value is stored as given: any non-zero counts as on for
the header and the read path, but the SendRequest check compares with 1 (§11).

So **the template's EnableKeepAlive has no effect on connections made with these exports**. It only
reaches connections libhttp makes internally: those take the request's +212.

The template default is 0.

### The header (request builder `0x16204`)

The **connection's** setting (`conn+252`) decides, not the request's.

| Keep-alive | Proxy in use (+192) | Scheme / method | Header sent |
|---|---|---|---|
| on | no | any | `Connection: Keep-Alive` |
| on | yes | http | `Proxy-Connection: Keep-Alive` |
| on | yes | https, not CONNECT | `Connection: Keep-Alive` (inside the tunnel) |
| on | yes | CONNECT (method 7) | `Proxy-Connection: Keep-Alive` |
| off | as above | as above | the same rows with `close` |

The request line uses `HTTP/1.1` or `HTTP/1.0` per settings +4.

## 11. Keep-alive: socket reuse, liveness, pipelining and closing

### Scope

**A socket belongs to one connection object and is reused only by requests on that connection.**
There is no pool shared between connections, no lookup by host:port across them, and no limit on or
reaping of idle sockets.

One exception: the connections libhttp creates internally for a request or redirect to another host
(`0x120C8` with mode 1) are chained on the request's connection (+388). They are reused when host
(case-insensitive), scheme and port match (`0x12974`).

### Socket states (connection +52)

| State | Meaning |
|---|---|
| 0 | no socket |
| 1 | resolving |
| 2 | connecting |
| 3 | proxy CONNECT sent |
| 4 | open: requests sent, or idle |
| 5 | taken by a request without a body |
| 6 | taken by a request with a body (POST/PUT) |
| 7 | closing |

### SendRequest's decision, under the lock (`0xD14`)

1. State 3 first closes the socket.
2. States 1, 2, 5 and 7 are busy: `0x80431021`.
3. `conn+72 == 1` (the last response said close) is busy.
4. State 6 is allowed only for the request that holds it (it sets request +104), or when no request
   holds it.
5. State 0 takes the connection: state 2, connect.
6. State 4:
   - With keep-alive **== 1**: take it, state 5 (or 6 for POST/PUT), reuse the socket.
   - **Otherwise busy (`0x80431021`).** This holds even when the earlier response is complete but
     the socket was left open (see "Closing").

### Liveness on reuse (`0x10720` with state 5/6 → `0x10A34`)

1. `getsockname` gives the local port.
2. `sceNetInetGetTcpcbstat` lists the stack's TCP control blocks. Find the one with that local port;
   its state must be 4 (ESTABLISHED).
3. Anything else counts as dead: a failure, no entry, CLOSE_WAIT after the server's FIN. Close the
   socket (with TLS teardown), set state 2, and connect again (a new TLS handshake).
4. If alive, re-apply the socket options and send on the existing socket and TLS session.
5. Request +104 (the same request re-sending) skips the check.

**Nothing retries a request that fails on a reused socket.** A send failure is `0x80431063` (or
`0x80431068` when errno is 11) and closes the socket. The only automatic reconnects are the liveness
check above and the SSLv3 retry.

### Pipelining

**Sony pipelines.** Taking a state-4 socket doesn't wait for the previous response.

- Each sent request is counted in `conn+12` and chained: `conn+16` is the head and `conn+20` the
  tail, with request +44 (next) and +48 (previous).
- SendRequest reads the response headers at once only for the head (`0x16D34`).
- A later request's headers are read when the app first asks for them. ReadData then fails with
  `0x8043106E` until the requests ahead of it are done.
- A response that asks to close (`conn+72`) stops further requests from joining (busy).

### What marks a response as the last on the socket (`0x16A3C`)

The response header parser resets the close flag (`conn+72 = 0`, request +848 = 0), then sets both
to 1 when:

- **`Connection: close`.** The value is compared case-insensitively over its own length with
  "close". The header is `Proxy-Connection` instead for plain http through a proxy, and for CONNECT.
- **No Connection header, and:**
  - plain http through a proxy; or
  - the response isn't HTTP/1.1 (major 1, minor 1). HTTP/1.0 without the header closes, and
    `Connection: keep-alive` on HTTP/1.0 keeps.

1xx responses are skipped and the next headers read.

### The end of a body, and closing

These are in sceHttpReadData (`0x183C`), the chunked reader `0x10238`, and the header reader for
bodiless responses.

1. **A response is complete** in any of these cases:
   - HEAD;
   - a known Content-Length of 0;
   - the Content-Length bytes have been read;
   - the last chunk and trailer have been read.
2. On completion:
   1. `conn+12 -= 1` and `conn+16 = request+44`: the next request becomes the head.
   2. If the response asked to close, close the socket.
   3. The phase becomes 5.
3. **After a Content-Length body is read in full:** with the connection's keep-alive == 0, close the
   socket. With keep-alive on, keep it in state 4 for the next request.
4. **recv returns 0 (EOF)** while reading a body: close the socket. This is the end of a body with
   no length.
5. **A chunked body with keep-alive off** isn't closed by libhttp unless the server asked to close.
   Servers do, since `Connection: close` was sent. If one doesn't, the socket stays in state 4 and
   the next SendRequest on that connection gets `0x80431021` (*read from the code*).
6. **The body must be read to its end before the socket is reused.** No one drains it.
   - Deleting the head request before its body ends (DeleteRequest `0x11404`) closes the socket.
     Pipelined requests behind it get phase 8 (ReadData `0x8043106C`), and the pipeline is cleared.
   - Deleting a request further back unchains it and sets request +96 on the one before it, so that
     one closes the socket once its body is read. Requests behind it get phase 8.
   - A request that never sent (phase 0), or one that finished (phase 5) and is no longer in
     flight, is deleted without touching the socket.
7. **Closing** (`0x12838`):
   1. Set state 7.
   2. If ≥ 2 requests are still in flight, mark the chained ones phase 8.
   3. TLS teardown (close_notify if the handshake ran), `sceNetInetClose`, clear the buffer.
   4. Reset the fields: state 0, `conn+12 = 0`, `conn+72 = 0`.
8. **sceHttpDeleteConnection** (`0x1256C`, stack 10224):
   - If requests still reference the connection (refcount > 1), return **`0x80431067`**. Delete
     the requests first.
   - Otherwise unlink it, and close and free it and every chained connection: host, settings,
     socket and TLS, buffer.
   - Kind check: an id that isn't a connection gets `0x80431100`.
9. **sceHttpAbortRequest** is `sceNetInetSocketAbort` on the socket. During resolution it is
   `sceNetResolverStop` first.

## 12. How the XMB and kd modules call these

Import scan of 6.61's `vsh/module` and `kd` (the users list in the scratch notes). No firmware
module imports **sceHttpsInitWithPath, sceHttpsLoadDefaultCert, sceHttpsGetCaList,
sceHttpEnableKeepAlive or sceHttpDisableKeepAlive**. They are for games.

| Module | Calls (address: arguments) |
|---|---|
| vshmain.prx | `0x36EE4`, reference-counted "net up": `sceSslInit(0x40000)` (elsewhere), HTTP init, then `0x36F5C` **sceHttpsInit(0, NULL, NULL, NULL)**, `0x36F70` **sceHttpsEnableOption(0x40)**. Teardown at the last reference: `0x36FC8` sceHttpsEnd, HTTP end, sceSslEnd. **No one in the firmware passes certificates.** The global options become 0x7D, and trust comes from cert_loader on demand. |
| pspnet_wispr.prx (hotspot login) | `0x12E0` **sceHttpsDisableOption(0x3A)** right after creating its template. This is global: options become 0x05/0x45 (no date or CA checks) for everyone. On `0x80431075` it calls GetSslError and returns the SSL error code. CreateConnectionWithURL keep-alive not read. |
| netfront.prx (browser) | Template: `0xA314` sceHttpsSetSslCallback(tmpl, `0xA24C` = return 0, ctx). Per connection: `0x3DBA0` CreateConnectionWithURL(tmpl, url, **1**), then `0x3E028` sceHttpsSetSslCallback(conn, `0x3BCA0`, ctx). `0x3BCA0` passes (flags, chain, count) to the browser's certificate handling and returns its verdict (-1 when there's none; *inferred* from the call shape). GetSslError after failed sends (`0x3CCD4`, `0x3E318`, `0x3E3E0`). |
| dd_helper.prx | `0x19468` CreateConnectionWithURL(tmpl, url, **1**), `0x19484` SetSslCallback(conn, `0x191CC`, ctx). `0x191CC` calls the user's ctx+56 `(flags, certs, n, ctx+60)`, or returns -1. Second path: `0x1F37C` CreateConnectionWithURL(..., **0**), `0x1F3A0` SetSslCallback(conn, `0x1FC30`, ctx). GetSslError wrapper `0x1FB88`. |
| dd_helper_utility.prx | `0xDC2C` CreateConnectionWithURL(..., **0**), `0xDC50` SetSslCallback, `0xE2E8` GetSslError. |
| np_auth, np_campaign, np_commerce2, npinstaller_plugin, marlindownloader (kd/vsh) | Template options, two variants chosen by `sceNp 0xE24DA399` (*inferred*: a test or debug environment). If > 0: EnableOptionPrivate(tmpl, **0x40**) then DisableOptionPrivate(tmpl, **0x01**), giving 0x40: **no server verification**. Otherwise np_auth, npinstaller_plugin and marlindownloader use EnableOptionPrivate(tmpl, **0xE5**) then DisableOptionPrivate(tmpl, **0x1A**), giving 0xE5: verify, CN, known CA, flash-only lookup, no dates. np_campaign and np_commerce2 use EnableOptionPrivate(tmpl, **0x165**) instead: flash group 3 only. np_auth `0x1E40`: on `0x80431075`, GetSslError; if `0x80435060`, maps detail 0x04/0x20/0x02/0x01 to `0x80550385..389`. |
| libgameupdate.prx | EnableOptionPrivate(tmpl, **0x165**), DisableOptionPrivate(tmpl, **0x1A**), giving 0x165: like 0xE5 but flash group 3 only. CreateConnectionWithURL(tmpl, url, **0**). |
| np_service.prx | Also EnableOptionPrivate(0x165) / Disable(0x1A) at `0xA1A4`, `0xE034`. CreateConnection(..., keep-alive **0**) at `0xA924`. CreateConnectionWithURL(..., **0**). |
| np_commerce2, np_campaign | CreateConnection(tmpl, host, "https", **443**, **1**). |
| store_browser_plugin.prx | EnableOptionPrivate(tmpl, **0x65**), DisableOptionPrivate(tmpl, **0x18**): verify, CN, known CA, on-demand flash. CreateConnection(..., keep-alive **1**). |
| htmlviewer_plugin.prx | CreateConnection(tmpl, host, "http", 80, **1**). |
| libupdown.prx | CreateConnectionWithURL(..., **0**) three times. |
| npinstaller_plugin.prx | CreateConnectionWithURL with 0 (`0xAA1C`) and 1 (`0xCC2C`, `0xE174`, `0xED10`). |

No firmware module calls sceHttpsInit with certificates or uses the client certificate path, so §9
has no firmware caller to compare against.

## 13. What vitals needs

1. **Init.**
   - Keep the CA list as parsed X509 (or Mbed TLS) certificates, decoded from the first PEM block of
     each `rootCerts[i]`. Keep the client certificate (DER) and the key (PEM text).
   - Second call: `0x80431020`. Bad PEM: `0x80431075`. Libssl missing: `0x8002013A`.
   - On failure, clean up and leave HTTPS uninitialised.
   - InitWithPath: `0x80431004` unless all three arguments are 0.
2. **End** frees all three and clears the flag, but not the count (only GetCaList and
   LoadDefaultCert can see that).
3. **LoadDefaultCert.**
   - Sony appends cert_loader's PEMs and returns the count (or 0 for SDK ≤ 0x02050010).
   - vitals deliberately keeps its own store. The compatible behaviour is to return what Sony would
     on success (0 or a count) without loading flash certificates.
   - A game that relies on the count to iterate GetCaList would see only its own certificates.
4. **GetCaList** returns pointers to certificate objects the game can pass to the sceSsl getters.
   They must be vitals-ssl objects those getters accept, not copies.
5. **Verification.**
   - Reproduce the options (global vs per-object, default 0x3D) and the detail bits.
   - Reproduce the "empty list and no 0x40 → accept anyway" rule if Sony-exact behaviour is wanted.
     vitals' own store makes the list never empty in practice, which is safer. That divergence is
     deliberate.
   - The callback is called on every handshake of a connection that has one, with (flags, chain,
     count, arg). A result ≥ 0 accepts and clears the error.
6. **The client certificate** is offered only with option 0x02, and only when the server's
   CertificateRequest names its issuer.
7. **Keep-alive.**
   - One socket per connection object.
   - Reuse needs keep-alive == 1 on the **connection**. CreateConnection's argument overrides the
     template.
   - Send `Connection: Keep-Alive`/`close` per §10.
   - Mark close on `Connection: close`, or on a non-1.1 response without the header.
   - Close after the body when the connection's keep-alive is 0 (Content-Length bodies), on EOF, or
     when the response asked.
   - Check liveness before reuse and reconnect silently if dead. Don't retry a failed send.
   - Deleting a request before its body ends closes the socket.
   - DeleteConnection fails with `0x80431067` while requests exist.
   - Keep the TLS session with the socket; no session resumption across sockets.
   - Pipelining is Sony's, but no firmware caller is known to depend on it. Returning
     `0x80431021` for a second request while the first is in flight is simpler. That diverges only
     for apps that pipeline.
8. vitals' `settings_default` sets keep_alive = 1; Sony's template default is 0. It only matters
   for internally created connections, because CreateConnection overrides it.

## 14. Not determined

- The real argument meanings of sceHttpsInitWithPath. 6.61 rejects any non-zero argument.
- What each cert_loader group and bit holds, and the exact SDK gating per group (the table is in
  cert_loader's `0x934` and the offsets at `0xAF4+`).
- The host name comparison rules of `0xAF60` (wildcards, case).
- netfront's certificate decision logic past `0x3BCA0` (it goes into the browser engine).
- Which libssl PEM labels the "PRIVATE KEY" read accepts.
- premo_plugin's CreateConnection keep-alive argument and pspnet_wispr's CreateConnectionWithURL
  argument weren't read.
- What `sceNp 0xE24DA399` reports (it selects the 0x40-only "no verification" variant).
- The behaviour when exactly one pipelined request remains after a forced close: `0x12838` marks
  phase 8 only when ≥ 2 are in flight. The remaining one probably fails on its own recv
  (*inferred*).
