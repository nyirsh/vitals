# Sony's PSP libssl, as DNAS and NP matching use it

What vitals-ssl has to be for the PSP's two other `sceSsl_lib` importers, `libdnas.prx`
(`sceDNAS_Library`) and `np_matching2.prx` (`sceNpMatching2`), read from 6.61's own modules
(`dumps/psp/6.61/flash0/kd/`, decrypted). The companion of [libssl-internal.md](libssl-internal.md),
which has libssl itself and libhttp's use of it; addresses here are, as there, each module's first
segment's (libssl's: file offset + 0xC0; libdnas's and np_matching2's: file offset + 0xA0).

## Who imports what

Every module of 6.61's `kd/` and `vsh/module/` was read with `tools/prx_tables.py`; only these
import libssl:

| Module | Library | Functions |
|---|---|---|
| `libhttp.prx` | `sceSsl_lib` | 54 (libssl-internal.md) |
| `libdnas.prx` | `sceSsl_lib` | 37 |
| `np_matching2.prx` | `sceSsl_lib` | 39 |
| `netfront.prx` | `sceSsl` | the 7 certificate getters |
| `vshmain.prx` | `sceSsl` | `sceSslInit`, `sceSslEnd` |

`libdnas_core.prx` imports nothing of libssl. Neither DNAS nor NP matching imports
`PEM_ASN1_read_bio`, `d2i_PrivateKey`, `EVP_PKEY_free`, any BIO but the socket one,
`SSL_do_handshake`, `SSL_session_reused`, or the time and extension helpers: all of those are
libhttp's alone. vitals-ssl exports every NID all five import.

Besides libhttp's, DNAS imports `SSL_get_session`, `SSL_SESSION_free` and `0x86D0771E`; NP matching
those three, `SSL_get_rbio`, `0xEC4A18D7` and `0xECE07B61`.

## The three unknown exports

Two are named by NID: Sony turned OpenSSL 0.9.x's BIO macros into functions under their own
names (`BIO_set_retry_write`, `BIO_should_retry`, `BIO_method_name`... already name by NID at
`0x11D70`-`0x11E24`), and a brute force over `BIO_{set,get}_<word>` gives the callback-argument
pair. The third is not named by any candidate tried (OpenSSL 3.5's, 0.9.8's and the Vita SDK's
headers, and ~45,000 `SSL_SESSION_`/`SSL_` + verb/noun combinations: `up_ref`, `add_ref`,
`get1`, `incref`, `reference`...).

| NID | Address | Name | Prototype | What it does |
|---|---|---|---|---|
| `0xECE07B61` | `0x11DF8` | `BIO_set_cb_arg` (NID match) | `void BIO_set_cb_arg(BIO *b, void *arg)` | `b->cb_arg = arg` (BIO+8). Returns nothing meaningful (the store is in the delay slot; v0 is whatever it was). |
| `0xEC4A18D7` | `0x11E00` | `BIO_get_cb_arg` (NID match) | `void *BIO_get_cb_arg(BIO *b)` | `return b->cb_arg` (BIO+8). |
| `0x86D0771E` | `0x23430` | unnamed: an `SSL_SESSION` reference | `int f(SSL_SESSION *sess)` | `return CRYPTO_add_lock(&sess->references, 1, CRYPTO_LOCK_SSL_SESSION (14), file, 391)`: one more reference, the new count returned. No NULL check. It is OpenSSL 1.1's `SSL_SESSION_up_ref`, which 0.9.x lacks (its users wrote `CRYPTO_add` themselves). |

Their neighbours, exported and imported by nobody: `0x26A7CF72` at `0x11DF0` is `BIO_set_cb`
(BIO+4 = callback) and `0x558CAA41` at `0x11E08` is `BIO_get_cb` (returns BIO+4).

Sony's BIO is OpenSSL 0.9.x's: method +0, callback +4, cb_arg +8, init +12, shutdown +16, flags +20
(what the retry functions test). `BIO_new` zeroes cb_arg. No caller reads a BIO field itself.

Confidence: names of the two BIO functions high (exact SHA-1 match, and they sit with the other
macro functions, in bio.h's order); what all three do, certain (each is a few instructions).

### NP matching: the BIO's argument is its connection

NP matching makes one connection per server (`0x21758`, given `conn`, where `conn+0` is the socket,
`conn+4` the SSL, `conn+12` an error code, `conn+16` a pointer to the server's host name):

```
ssl = SSL_new(ctx); conn->ssl = ssl
bio = BIO_new_socket(conn->fd, 0)
SSL_set_bio(ssl, bio, bio)
BIO_set_cb_arg(bio, conn)            // 0xECE07B61
SSL_set_connect_state(ssl)
```

and its certificate check (`0x219FC`, registered with `SSL_CTX_set_cert_verify_callback(ctx,
0x219FC, NULL)`) finds `conn` again from the SSL it is given:

```
conn = BIO_get_cb_arg(SSL_get_rbio(ssl))    // 0x2E2E2B09, then 0xEC4A18D7
```

It reads `conn+16` (the host name, compared with the subject's commonName) and writes its failure
reason to `conn+12` (`0x80550CB1`...`0x80550CB5`, `0x80550C03`, `0x80550C10`), which NP's
`SSL_read`/`SSL_write` wrappers return when `SSL_get_error` is 1. **Both dereferences are
unconditional**: with `BIO_get_cb_arg` returning NULL (vitals today) the callback reads address 16,
or on its error path writes address 12, and NP matching crashes on every HTTPS connection.

What `BIO_get_cb_arg(SSL_get_rbio(ssl))` needs: `SSL_get_rbio` of the SSL handed to the verify
callback is the BIO the caller gave `SSL_set_bio`, and that BIO keeps whatever `BIO_set_cb_arg`
stored until it is freed (NULL before).

DNAS doesn't use the BIO argument: its callback's argument (the fourth) is its own context.

## Sessions

### Sony's SSL_SESSION

OpenSSL 0.9.8's, 200 bytes, without `verify_result` (from `SSL_SESSION_new` at `0x22F38`,
`SSL_SESSION_free` at `0x23360`, `ssl_clear_bad_session` at `0x23724`, `SSL_set_session`):

| Offset | Field | Evidence |
|---|---|---|
| 0 | ssl_version | |
| 4 | key_arg_length | |
| 8 | key_arg[8] | zeroed by SSL_SESSION_free |
| 16 | master_key_length | |
| 20 | master_key[48] | cleansed (48) |
| 68 | session_id_length | |
| 72 | session_id[32] | cleansed (32) |
| 104 | sid_ctx_length, sid_ctx[32] | (by position) |
| 140 | not_resumable | set by ssl_clear_bad_session |
| 144 | sess_cert | freed |
| 148 | peer (X509 *) | X509_free'd |
| 152 | references | 1 when new; CRYPTO_add'ed by `0x86D0771E`, SSL_set_session, SSL_SESSION_free |
| 156 | timeout | 304 when new; SSL_set_session sets the method's default when 0 |
| 160 | time (Sony's 12-byte time) | `0xA7BED83B`, current time |
| 172, 176 | cipher, cipher_id (probably) | not checked |
| 180 | ciphers (stack) | freed |
| 184 | ex_data | CRYPTO_free_ex_data |
| 192, 196 | prev, next | zeroed when new |

**No caller reads any of it.** DNAS keeps the pointer and hands it back; NP matching never calls
a session function at all (the imports are there, no `jal`, no address load, no pointer in data to
their stubs). vitals can make its session any opaque object.

In the SSL: `ssl+184` is `s->session`, `ssl+100` `s->hit`, `ssl+228` the SSL_CTX, `ssl+8` the method.
No caller reads those either.

### What each does in Sony's libssl

- `SSL_get_session(ssl)` (`0x22F30`): `return s->session`. No reference taken (OpenSSL's
  `SSL_get0_session` semantics); NULL before the first handshake.
- `0x86D0771E(sess)`: takes a reference (above).
- `SSL_SESSION_free(sess)` (`0x23360`): drops one; at 0 frees it (ex_data, sess_cert, peer, cipher
  stack; cleansing the key and id). No NULL check: Sony's crashes on NULL (callers never pass it).
- `SSL_set_session(ssl, sess)` (`0x23460`), returns int:
  - `sess` non-NULL: the method for `sess->ssl_version` (the context's method's, else the SSL's;
    neither: `ERR_put_error(20, 196, 240)` and 0); `SSL_set_ssl_method` when it differs from the
    SSL's (0 if that fails); timeout defaulted if 0; one reference taken on `sess`, the old
    `s->session` freed (a no-op net when they are the same session); `s->session = sess`; 1.
  - NULL: frees `s->session`, sets it NULL, puts the context's method back; 1 (0 only if that fails).
  - It does nothing to the connection's state: the next handshake offers the session (its id in
    the ClientHello) and the server resumes it or not.
- `SSL_session_reused(ssl)` (`0x278CC`): `s->hit` (ssl+100). Only libhttp calls it.
- `SSL_clear(ssl)` (`0x263BC`): OpenSSL 0.9.8's. 0 without a method; drops a "bad" session
  (`ssl_clear_bad_session`: when a session is set, close_notify wasn't sent, and the connection is
  neither in nor before a handshake, the session is marked not_resumable, taken out of the
  context's cache and freed); state = before|connect (or accept), version from the method, rwstate
  nothing, read state header, frees init_buf, clears the cipher contexts, first_packet 0; `hit`
  and `shutdown` 0; resets the method (or calls its `ssl_clear`). The BIOs and a good session stay.
  1. `ssl3_connect` calls it itself when a handshake starts from the "before" state, which is how a
  connection object is reused (below).

### DNAS: one SSL object, resumed across requests

DNAS's context (`ctx`) has the SSL_CTX at +200, the SSL at +196, its kept session at +204, the
socket at +24, the host name inline at +46 (128 bytes), its sockaddr at +174, an error code at +40.

After each request DNAS closes its socket (`0x1D7C`, from the request function at `0x324C`), and
keeps the SSL object. A function of its state machine (`0xEC8`) then either tears the SSL down
(`0x1910`) or keeps its session (`0x19F4`):

```
0x19F4 (keep):     if (ctx->sess) SSL_SESSION_free(ctx->sess), ctx->sess = NULL
                   ctx->sess = SSL_get_session(ctx->ssl)
                   if (ctx->sess) 0x86D0771E(ctx->sess)          // its own reference
0x1910 (teardown): SSL_shutdown(ssl); SSL_clear(ssl); SSL_set_session(ssl, NULL);
                   SSL_set_bio(ssl, NULL, NULL); SSL_free(ssl); ctx->ssl = NULL
                   if (ctx->sess) SSL_SESSION_free(ctx->sess), ctx->sess = NULL
```

The next request makes a new socket and connects it, then (`0x1AA0`):

```
if (ctx->ssl && ctx->sess) {
    if (SSL_set_session(ctx->ssl, ctx->sess) != 1) { 0x1910(ctx); ctx->ssl = SSL_new(ctx->sslctx) }
    // == 1: the same SSL object goes on, its old connection never shut down
} else {
    0x1910(ctx); ctx->ssl = SSL_new(ctx->sslctx)       // (0x1910 does nothing without an SSL)
}
bio = BIO_new_socket(ctx->fd, 0); SSL_set_bio(ctx->ssl, bio, bio); SSL_set_connect_state(ctx->ssl)
```

and then `SSL_write`, which runs the handshake (DNAS has no `SSL_do_handshake`). With Sony's
libssl, `SSL_set_bio` frees the old socket BIO (close flag 0: no I/O), `SSL_set_connect_state`
puts the SSL back before its handshake, and `ssl3_connect` clears it (`SSL_clear`, keeping the
session, which is not "bad" in the before state) and offers the session: the server resumes it or
makes a new one (then `s->session` is replaced, DNAS's reference keeping the old one alive until
its next `0x19F4` frees it). Nothing checks whether it resumed: an abbreviated handshake simply
doesn't call the certificate callback.

References, in Sony's: a session is born with 1 (the SSL's); DNAS's `0x86D0771E` makes 2; each
`SSL_set_session` of the same session is +1 -1; `SSL_free` and DNAS's `SSL_SESSION_free` drop the
last two.

So DNAS needs from vitals, if `SSL_get_session` returns non-NULL after a handshake:
- `0x86D0771E` and `SSL_SESSION_free` as a reference count on it;
- `SSL_set_session` returning 1 on an SSL whose connection is done (and whose socket is closed);
- `SSL_set_bio` replacing the BIOs without touching the old socket;
- `SSL_set_connect_state` (or the next `SSL_write`) starting a fresh handshake on that SSL, offering
  the session; and the connection's verify callback and errors working as on a new SSL.

**What happens today** (vitals' `SSL_get_session` returns NULL): `0x19F4` keeps nothing, so the next
request takes the teardown branch, and `0x1910` calls `SSL_shutdown` on the old SSL, whose
handshake is done: vitals sends a close_notify through the old BIO's socket number, which DNAS has
closed and (if SceNet hands out the lowest free descriptor, as BSD stacks do) just reused for the
**new, connected** socket. The server would then get an alert record before the ClientHello. Sony's
libssl never reaches that branch after a completed handshake. Confidence: the sequence is certain
from the code; whether the descriptor number is reused is not verified on hardware.

### NP matching

Imports `SSL_get_session`, `SSL_SESSION_free`, `0x86D0771E`, `SSL_set_session`, `SSL_clear` and
`SSL_shutdown`, and calls none of them. It also never frees a connection that connected:
`SSL_free` is called only when setting one up fails (`0x217E8`); `0x21960` (its end) frees the CA
certificates and `SSL_CTX_free`s the context while its SSLs are still alive. Sony's SSL_CTX is
reference-counted (SSL_new takes one), so the context isn't really freed; vitals' is too.

## SSL_CTX_set_verify's callback

`SSL_CTX_set_verify` (`0x27134`; `0xC6ED5C87` is exported at the same address) stores the mode at
ctx+152 and the callback at ctx+156, and passes the callback to the context's certificate store
through Sony's certificate table (slot 39, `X509_STORE_set_verify_cb_func`). `SSL_new` copies both
to the SSL (+188, +196).

**Every caller in the firmware passes NULL**, all with mode 5 (`SSL_VERIFY_PEER |
SSL_VERIFY_FAIL_IF_NO_PEER_CERT`): libhttp (`0xA7D8`), DNAS (`0x2CD0`), NP matching (`0x216D4`).
It would be OpenSSL's `int (*)(int preverify_ok, X509_STORE_CTX *)`, but Sony's libssl never calls
it: of the table's 59 slots libssl fills 38 at start-up (`0x18DA4`), and neither slot 39 (the store's
setter; empty, so it is a no-op) nor slot 30 (the default chain check, which
`ssl_verify_cert_chain` at `0x26234` calls when no certificate verify callback is set: empty, so
that check always fails with `ERR_put_error(26, 100, 14)`) is one of them. Ignoring the callback is
exactly Sony's behaviour. Confidence: high.

What decides is the **certificate verify callback** (`SSL_CTX_set_cert_verify_callback`,
`0x529A9477`, ctx+132/+136), which all three set. `ssl_verify_cert_chain` calls it through slot 29
(`0x18D38`) as

```
int callback(SSL *ssl, X509 **chain, int count, void *arg, int *verify_result)
```

with the chain as the server sent it (`sk->data`, `sk->num`) and `&s->verify_result` (ssl+236); 1
accepts. A refusal fails the handshake; `SSL_get_error` is then 1 (SSL_ERROR_SSL), and both callers
take their own error code from their context when it is 1 (NP: also 5, with `sceNetInetGetPspError`;
DNAS: 1 and 5). vitals' `VsVerifyCallback` is this prototype.

The callers' callbacks (neither reads an `X509_STORE_CTX`, which they never get, nor any X509 or
SSL field by offset: everything goes through Sony's accessor functions):

| | DNAS `0x2098` | NP matching `0x219FC` |
|---|---|---|
| arg | its context (reads +40 to write its error; a global "initialised" flag) | NULL; finds its connection with `BIO_get_cb_arg(SSL_get_rbio(ssl))` |
| per certificate | serial number (`0x9299C6CE`, the copy `CRYPTO_free`d), issuer name, MD5 fingerprint (16 bytes into a stack buffer; debug, unused) | the same |
| host | the subject's commonName (via `0x4C75B8E9`, `0x5040E836`, `0x8D484361`, `0x2B7BD166` = "commonName"), against its host name (`0x1E90`) | the same against `conn+16`, comparing only from the first dot on (`*.example.com` style: the first labels are not compared), the value shorter than 255 |
| chain | order by `X509_NAME_cmp` of each issuer and the next subject; the top issuer among its CA list (`sceCertLoader` 0xDD629A24 (3, 31, ...) → `d2i_X509`); each signature with `X509_verify(cert, X509_get_pubkey(issuer))` (the key isn't freed: no `EVP_PKEY_free` import) | the same, the CA list kept in a 5-entry array |
| basicConstraints | `0xCFA2F8EB` for each certificate above the server's: not a CA is `0x8053018A`; path length against the depth | not checked |
| fails | returns 0, `*verify_result` = 2 (no issuer) or 17; ctx+40 = `0x80530182`..`0x8053018B`, `0x80530104` | returns 0, `*verify_result` = 17 (or 2); `conn+12` = its code |
| accepts | `*verify_result` = 0, returns 1 | the same |

## PEM_ASN1_read_bio

Only libhttp imports it, as libssl-internal.md says: `PEM_ASN1_read_bio(d2i_PrivateKey, "PRIVATE
KEY", memory BIO, NULL, NULL, u)`. Sony's (`0x1A828`) is OpenSSL 0.9.7's:

```
void *PEM_ASN1_read_bio(void *(*d2i)(), const char *name, BIO *bp, void **x, pem_password_cb *cb, void *u)
```

It reads PEM blocks until one whose label fits `name` (equal, or for "PRIVATE KEY" also "RSA
PRIVATE KEY" / "DSA PRIVATE KEY", for "CERTIFICATE" also "X509 CERTIFICATE", for "CERTIFICATE
REQUEST" also "NEW CERTIFICATE REQUEST"), decrypts it with `PEM_do_header(cipher, data, &len, cb, u)`
(cb NULL: the default password callback), then for name "PRIVATE KEY" calls `d2i(EVP_PKEY_RSA (6) or
EVP_PKEY_DSA (116), x, &p, len)` by the block's label (a PKCS#8 "PRIVATE KEY" block itself matches the
name but then is refused: `ERR_put_error(9, 103)`, NULL), otherwise `d2i(x, &p, len)`. libssl also
calls it itself (`0x18D64`: `d2i_X509`, "CERTIFICATE", a PEM certificate reader in its table).

DNAS and NP matching read their certificates as DER (`d2i_X509` of `sceCertLoader`'s), never PEM,
and have no client key: vitals' PEM_ASN1_read_bio (key only, from vitals' memory BIO) is all any
firmware caller needs. A game can't call it (sceSsl_lib is the firmware's own modules' library).

## Gaps in vitals-ssl (psp/vitals-ssl/src/psp_ssl.c), for DNAS and NP matching

Each of the two modules' imports against vitals:

| NID | vitals | DNAS / NP need | Gap |
|---|---|---|---|
| `0xECE07B61` `BIO_set_cb_arg` | returns 0, stores nothing | NP: store per BIO | **Yes, crash**: NP's verify callback dereferences the NULL argument (above). VsBio needs a cb_arg field. |
| `0xEC4A18D7` `BIO_get_cb_arg` | returns 0 | NP: give it back | **Yes**, with the above. |
| `0x86D0771E` session reference | returns 0 | DNAS: +1 reference | Only reached once `SSL_get_session` returns non-NULL. |
| `0xEF5A4BD4` `SSL_get_session` | NULL | DNAS: the connection's session, no reference | Leads DNAS to the `SSL_shutdown` on a stale socket number (above). |
| `0xBDAD0841` `SSL_SESSION_free` | no-op | DNAS: -1 reference | With the above. Must take NULL harmlessly. |
| `0x69F1B678` `SSL_set_session` | 1, ignored | DNAS: 1 and reuse of a finished SSL (next row) | With `SSL_get_session` NULL never called with non-NULL. |
| `0x80608663` `SSL_set_connect_state` | `connecting = 1` | DNAS's reuse: start over (reset Mbed TLS, `handshake_done`, `close_notify`, `close_sent`, `failure`), offering the session | **Yes**, once sessions come back: `SSL_write` would write on the old TLS state. |
| `0x54A7D8F3` `SSL_clear` | 1, nothing | DNAS and libhttp clear only to free next | None for them; a real one is the same reset. |
| `0xA8F0AD39` `SSL_session_reused` | 0 | libhttp only | None for DNAS/NP. |
| `0xAEBF278B` `SSL_CTX_set_verify` | mode kept, callback ignored | NULL from everyone | None (Sony never calls it either). |
| `0x529A9477` cert verify callback | as Sony's prototype | DNAS: arg = its context; NP: arg NULL | **Yes, DNAS**: `vs_platform_verify_host` (platform_psp.c) reads every argument as libhttp's connection: its +56 as a host name pointer, its +276 as flags. DNAS's +56 is bytes 10-13 of its inline host name ("gate1.us.dnas..." gives a pointer like 0x2E73616E), which `setup` then gives `strlen` and `mbedtls_ssl_set_hostname`: a crash or a bogus SNI. It must only read libhttp's argument (e.g. only when the callback is in Sony's libhttp's text, or when the BIO has no host and the context was made by libhttp). |
| `0x2E2E2B09` `SSL_get_rbio` | `ssl->rbio` | NP: the BIO it set, from the SSL the callback is given | None, if the callback is given the VsSsl (it is). |
| `0xE7C29542`, `0xB7CA8717` read, write | connect first | no `SSL_do_handshake`: the handshake runs in the first `SSL_write` | None. |
| `0xB3B04C58` `SSL_get_error` | 1 for a refused certificate | 1 (and 5) take the callback's code | None. |
| `0x3E3133D6` `SSL_shutdown` | close_notify when the handshake is done | DNAS's teardown | Hazard above; Sony's would do the same, but never on a stale socket. |
| `0x84833472`, `0x588F2FE8` SSL_free, SSL_CTX_free | context reference-counted | NP leaks SSLs and frees the context first | None (memory stays used until sceSslEnd). |
| `0xBF55C31C` client cert callback | kept | both pass NULL | None. |
| `0xB4D78E98` `SSL_CTX_ctrl` | options kept | both: options (32) `0x2000FFFF`, as libhttp | None. |
| `0xB40D11EA` `SSLv3_client_method` | TLS 1.2-1.3 | both use SSLv3's | Deliberate (servers no longer speak SSLv3). |
| certificate calls (`0x9299C6CE`, `0x4BE9030A`, `0x12C7718F`, `0x37C7B76C`, `0x4C75B8E9`, `0x5040E836`, `0x8D484361`, `0x2B7BD166`, `0x7D0E41F4`, `0xB87FFE37`, `0x0FF7BA68`, `0xCFA2F8EB`, `0x6038DEDE`, `0xC1A2E14B`) | as libhttp's | the same uses (serial copy `CRYPTO_free`d, the key not freed, 16-byte MD5 into the caller's buffer) | None found. |
| `CRYPTO_malloc`, `CRYPTO_free`, `BIO_new_socket`, `SSL_new`, `SSL_set_bio`, `SSL_CTX_new` | | | None. |

Neither DNAS nor NP matching reads any field of an SSL, SSL_CTX, SSL_SESSION, BIO or X509 by
offset; only their own structures.

The smallest change that matches Sony for DNAS: a refcounted session object (holding Mbed TLS's
`mbedtls_ssl_session`, taken with `mbedtls_ssl_get_session` once the handshake is done) from
`SSL_get_session`; `SSL_set_session` keeping it on the SSL and returning 1; `SSL_set_connect_state`
on an SSL whose handshake was done resetting it (`mbedtls_ssl_session_reset`, the flags) and setting
the session (`mbedtls_ssl_set_session`) for the next handshake. Without resumption it is still
correct as long as the reset happens: the old SSL is never shut down.

## Tools

As libssl-internal.md: `tools/prx_tables.py` for each module's tables; `tools/prx_annotate.py` with
names from OpenSSL's headers (OpenSSL 3.5's, Homebrew's; the Vita SDK's; node's) for the
disassembly. Two of the three NIDs came from a generated list: prefixes (`BIO_`, `SSL_`,
`SSL_SESSION_`...) × verbs × nouns.
