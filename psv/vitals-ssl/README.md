# vitals-ssl

Sony's SSL library (`SceLibSsl`, the `sceSsl` API) being written from scratch, as a user module
exported under libssl's own library and function NIDs ([libssl_api.yml.in](libssl_api.yml.in)),
all 109 of them, with TLS 1.2 and 1.3 from Mbed TLS 4.2 ([vitals-ssl/crypto](../vitals-ssl/crypto/)),
the only copy of it on the console: vitals-http and the browser provider do their TLS through
this module.

Every export is written: all 11 `SceSsl` functions and all 98 `SceSslInternal` ones. That is the
69 Sony's libhttp uses (below: connections, its certificate check and its client certificate
callback), `SSL_pending`, which the NetCheck dialog's own TLS adds, the 25 nothing seen calls,
worked out from Sony's code ([the rest](#the-rest-what-nothing-seen-calls)), and three that do
nothing in Sony's either. The app installs it as the system's
libssl, in place of the copy of Sony's it used to install ([docs/libssl.md](../docs/libssl.md)),
vitals-http imports it, as Sony's libhttp imports Sony's libssl, and the browser provider does its
TLS on it, in the browser engine's process, where the kernel plugin loads it.

## Building

```bash
make            # build/vitals-ssl/libssl.suprx
make DEBUG=1    # build/vitals-ssl-debug1/: connections, failures and every call to an export that isn't written yet
make DEBUG=2    # also Mbed TLS's own messages
make PQ=ON      # build/vitals-ssl-pq/: TLS 1.3's post-quantum key exchange (X25519MLKEM768) too
make CRYPTO=FULL PQ=ON DEBUG=1  # build/vitals-ssl-full-pq-debug1/: each crypto has its own folders
make test PQ=ON TEST_DIR=../build/vitals-ssl-tests-pq  # the host tests with it
make test       # host tests (needs VITASDK for <psp2/libssl.h>; skipped without it)
```

The app carries every build, `CRYPTO=LITE` or `FULL` with `PQ=OFF` or `ON` at each debug level (its
`make modules`), and installs the one its Options choose ([docs/libssl.md](../docs/libssl.md)); the
default crypto's build keeps `build/vitals-ssl/`, whose stubs vitals-http and the browser provider link.

The host tests build the library for this machine ([tests/platform_posix.c](tests/platform_posix.c)
in place of the Vita's) and call it as Sony's libhttp does, against a local TLS server
([shared/tests/server.py](../../shared/tests/server.py)): connecting, reading and writing, the server's close_notify or a
dropped socket, a receive timeout, the certificate and host name checks, and the error codes; and
the certificate functions on a CA and a server certificate it signed: names, extensions, keys and
signatures, dates, the CA store, and a verify callback that checks the chain with them, as
libhttp's does.

### On a console

vitals-app installs it as the system's libssl, and vitals-http uses it, so vitals-app's connection
test runs on it: BrowserLeaks TLS 1.0 to 1.3 and the badssl.com battery. `sceHttpsLoadCert`,
loaded CA certificates and client certificates are covered by vitals-http's host tests.

The NIDs are those of the Sony libssl earlier versions of the app bundled (`lssl.suprx`, SHA-256
`850148bad6771619004835caf056f2303d8d77c99623ce247b07958391f72ae5`; no longer in the repository),
read from its export table, and so is the module NID (`0xB1620F91`; the NID database's 3.60
entry gives `0x9CD6CA85`). Each function's comment gives its NID and the address of Sony's
function in that copy, whose code is mapped at `0x81000000`, as the starting point for working out
what it does.

| Library | NID | Functions | Named |
| --- | --- | --- | --- |
| `SceSsl` | `0xCAF5F2E9` | 11 | all, as `<psp2/libssl.h>` declares them ([src/core.c](src/core.c), [src/ssl.c](src/ssl.c)) |
| `SceSslInternal` | `0x68D6C3FF` | 98 | 3 from the NID database: `sceSslInternalGetCertificateAuthority`, `sceSslInternalIsInitalized` (its spelling) and `sceSslInternalWrite`; the others after what they do ([src/core.c](src/core.c), [src/connection.c](src/connection.c), [src/certificate.c](src/certificate.c)), but for the three that do nothing, `sceSslInternal<NID>` ([src/internal.c](src/internal.c)) |

`SceSslInternal` is the part Sony's own modules use for their TLS: Sony's libhttp alone imports 69
of its functions, and the NetCheck dialog one more.

## How the written part behaves

- **The pool**: as Sony's, everything comes from one memory block of the size `sceSslInit` is
  given (`SceLibsslGlobalHeap`), Mbed TLS's allocations included; `sceSslGetMemoryPoolStats`
  reports its size, peak and current use. A size the kernel refuses (not a multiple of 4 KiB, or
  more than the process has) fails with the kernel's error; 0 is `SCE_SSL_ERROR_INVALID_VALUE`, a
  second `sceSslInit` `SCE_SSL_ERROR_ALREADY_INITED` (whatever its size, checked first as Sony's).
- **Errors of the `SceSsl` functions**, in Sony's order: `SCE_SSL_ERROR_BEFORE_INIT` before
  `sceSslInit` (`sceSslGetSubjectName`/`IssuerName` return NULL), then
  `SCE_SSL_ERROR_INVALID_VALUE` for a NULL argument (`sceSslGetNameEntryInfo` needs all four of
  its pointers), then what Sony's gives when its lookup fails: `SCE_SSL_ERROR_INVALID_FORMAT` for
  the serial number, the entry count and an entry past the last, `SCE_SSL_ERROR_INTERNAL` for the
  dates and for freeing a name.
- **The internal functions' edges**, as Sony's (checked against its code): its SSL side is OpenSSL
  0.9.8's, which mostly doesn't check its arguments, so the edges are OpenSSL's: `SSL_shutdown` is
  1 without a connection and -1 before the handshake (unless option `0x40000`), a read after the
  server's close_notify ends at once with 0 (`SSL_get_error` 6) and a write after this side's
  fails as TLS; the memory buffer is OpenSSL's memory BIO (`BIO_write` 0 without a buffer, -1
  without data; `BIO_free` 1, or 0 without one), and freeing no key is 0. Its Cert-C side checks
  them, with `R_NULL_ARG` (10017): the Cert-C context for certificates and keys from bytes and
  for the time provider, the provider for a time object, the resource list for a library context.
  An OID object copies its bytes in mode 0, points at them in 1 and 2, and refuses other modes
  (10018).
- **Returns**: connect, read and write return what the socket returned when it failed (a negative
  SceNet error: a receive timeout is `0x80410123`, which libhttp checks for), 0 when the server
  closed the connection, and -1 when the TLS failed. `SSL_get_error` then says which, as Sony's: 1
  for TLS, 2 after any failed receive (Sony's socket BIO asks for a retry on each), 3 after a send
  that sent nothing, 6 for 0 after the server's close_notify, 5 otherwise (libhttp then reads
  SceNet's errno).
- **The host name**: libhttp gives it with `BIO_ctrl(bio, 100, 0, host)`, and Sony's ClientHello
  reads it back (command 123) as SNI, unless it's an IPv4 address. The firmware's libhttp on a
  console doesn't (the copy read for this was another build); there the name comes from its verify
  callback's argument, which holds the host name its check compares. Here too: a name is sent as SNI
  and checked against the certificate; an IPv4 address isn't sent, and is checked against the
  certificate's IP address entries.
- **Certificates**: while a context's verify mode is on (libhttp always turns it on), the server is
  checked. When the context has a verify callback (`SSL_CTX_set_cert_verify_callback`, which libhttp
  sets), it decides, as in Sony's: it's called once Mbed TLS has the server's chain, with the
  certificates in the order the server sent them, and whatever Mbed TLS found is dropped. libhttp's
  does the whole check itself with the certificate functions (below), so `sceHttpsDisableOption`
  and `sceHttpsSetSslCallback` work as on Sony's. Without one, Mbed TLS checks the server against
  the CA bundle (`sony-certs.pem` and `mozilla-certs.pem` in `ux0:data/vitals/system`, then
  `ux0:data/vitals/custom-certs.pem`, read as one through the kernel plugin's `vitals_ca_read` and
  indexed on the first connection that needs it), with SHA-1 signatures allowed and a self-signed certificate in the bundle trusted, as
  vitals-http does.
- **The CA store**: Sony's libssl has its roots built in, served as PEM text by number
  (`064DFC99`) and, from 3.65, by name (`3746501F`); here they are the CA bundle's. Where Sony's has one root
  per name, the bundle can have several (cross-signed roots), so asking again for a name on the
  same thread gives the next, then none: libhttp asks again when the root it got doesn't verify the
  certificate, and with the same answer would ask forever. A version 3 certificate without
  basicConstraints is not a CA here (RFC 5280, Mbed TLS), where libhttp would skip the check.
- **Client certificates**: when the server asks for one, the context's client certificate callback
  (`SSL_CTX_set_client_cert_cb`) runs with the CA names the server gave, as in Sony's, and the
  certificate and key it gives are sent. libhttp's gives the ones `sceHttpsLoadCert` loaded, and
  only when one of those names is the certificate's issuer. Mbed TLS doesn't pass those names on or
  let a client pick its certificate then, so a patch adds that
  ([shared/mbedtls/certificate-request-callback.patch](../../shared/mbedtls/certificate-request-callback.patch)),
  for TLS 1.2's CertificateRequest and TLS 1.3's `certificate_authorities`; a TLS 1.3 server that
  sends no names gets no certificate from libhttp's callback.
- **Not yet**: session resumption (libhttp turns Sony's cache off anyway); the option masks are
  kept, with no effect.
- **The handshake** runs on a thread with a 64 KiB stack, as vitals-http's does: a TLS 1.3
  handshake with elliptic curves needs more than some apps' network threads have.

## What Sony's libhttp uses

Sony's libhttp imports 69 of the 98 `SceSslInternal` functions. Read from its call sites, they are
an OpenSSL-like API: BSAFE SSL-C comes from SSLeay, as OpenSSL does. On top of that, certificates,
keys and names are handled through RSA's Cert-C object calls (create an object, read an item by
number, free it), which have no OpenSSL equivalent and need reading in libssl itself.

What each one does is worked out from how libhttp calls it (the addresses are in Sony's libhttp,
also mapped at `0x81000000`) and, for the connection functions, from Sony's libssl itself. The
arguments come from the registers libhttp sets before the call.

### Connection setup, handshake, reading, writing and closing

| NID | Called from | Arguments | What it is | Here |
| --- | --- | --- | --- | --- |
| `4B4A2307` | every entry point | `()` → 0, or `SCE_SSL_ERROR_BEFORE_INIT` | 0, or `SCE_SSL_ERROR_BEFORE_INIT` before `sceSslInit` | `sceSslInternalIsInitalized` |
| `2185BB05` | setup | `(void **out)` → 0 | hands out the library object `sceSslInit` made; `SCE_SSL_ERROR_BEFORE_INIT` before it | `sceSslInternalGetLibrary` |
| `A374CD7B` | setup | `()` → method | a client method (a static table in Sony's) | `sceSslInternalClientMethod` |
| `AC1DBE40` | second setup path (`0x81015B08`) | `()` → method | another client method | `sceSslInternalClientMethod2` |
| `E746465E` | setup | `(library, method)` → ctx | `SSL_CTX_new` | `sceSslInternalCtxNew` |
| `EF9EBAC7` | close | `(ctx)` | `SSL_CTX_free` | `sceSslInternalCtxFree` |
| `67FB1CD3` | setup | `(ctx, bytes, 8)` → 0 or a reason | adds the bytes to the context's random generator; Sony's reason 32 without any | `sceSslInternalCtxSeedRandom` |
| `FBEB1FD7` | setup | `(ctx, 0x20001FFB or 0x22001FFB)` | `SSL_CTX_set_options`: ORs the mask in; the second mask for apps built with SDK 3.50 or later and SSL version option 3 | `sceSslInternalCtxSetOptions` |
| `9E38815D` | setup | `(ctx, callback)` | `SSL_CTX_set_client_cert_cb`: the callback gets `(ssl, X509 **, EVP_PKEY **)` | `sceSslInternalCtxSetClientCertCallback` |
| `260F5A85` | `sceHttpPrivateSslContextAddCertCheck` | `(ctx, 1)` | `SSL_CTX_set_verify`'s mode: 1 checks the server | `sceSslInternalCtxSetVerify` |
| `AF50B945` | `sceHttpPrivateSslContextAddCertCheck` | `(ctx, callback, argument)` | `SSL_CTX_set_cert_verify_callback`: libhttp's `0x81014592`, which does the whole check (below) | `sceSslInternalCtxSetCertVerifyCallback` |
| `CC7F4211` | setup | `(ctx, 44, 0, NULL)` | `SSL_CTX_ctrl`; 44 and 45 set and get the session cache mode (OpenSSL's numbers), here turning it off | `sceSslInternalCtxCtrl` |
| `D28834E6` | setup | `(ctx)` → ssl | `SSL_new` | `sceSslInternalNew` |
| `19B2BB58` | setup, close | `(ssl)` | `SSL_free` | `sceSslInternalFree` |
| `0DB6C206` | setup | `(ssl, 0x40000)` | `SSL_set_options`: ORs the bits in | `sceSslInternalSetOptions` |
| `FFE2ED51` | setup | `(socket, 0)` → bio | `BIO_new_socket(fd, BIO_NOCLOSE)` | `sceSslInternalBioNewSocket` |
| `16D7C7CA` | setup | `(bio, 100, 0, pointer)` | `BIO_ctrl`; Sony's command 100 keeps the host name on the BIO, which the ClientHello reads back (123) for SNI | `sceSslInternalBioCtrl` |
| `4A1557A7` | setup | `(ssl, bio, bio)` | `SSL_set_bio` | `sceSslInternalSetBio` |
| `F2C9B744` | setup | `(ssl, callback)` | `SSL_set_info_callback`; libhttp's logs alerts (`SSL_CB_ALERT` with the read or write bit) | `sceSslInternalSetInfoCallback` |
| `F71DB06F` | setup | `(ssl, callback, NULL)` | keeps a callback and its argument; libhttp's does nothing | `sceSslInternalSetCallback` |
| `CEE46B33` | setup | `(ssl)` | `SSL_set_connect_state` | `sceSslInternalSetConnectState` |
| `E5EDD91B` | handshake | `(ssl)` → rc | `SSL_connect` | `sceSslInternalConnect` |
| `2F0FC3CD` | handshake, I/O | `(ssl, rc)` → kind | `SSL_get_error` | `sceSslInternalGetError` |
| `D776E2F8` | not libhttp: the NetCheck dialog's own TLS | `(ssl)` → bytes | `SSL_pending`, through the method (SSLeay's slot 64): what a read can return without the socket | `sceSslInternalPending` |
| `4F781BB6` | read | `(ssl, buffer, length ≤ 1500)` → rc | `SSL_read` | `sceSslInternalRead` |
| `F39A49C6` | write | `(ssl, buffer, length ≤ 1500)` → rc | `SSL_write` | `sceSslInternalWrite` |
| `EC9FAF42` | close, failed setup | `(ssl)` | `SSL_shutdown` | `sceSslInternalShutdown` |
| `461C5990` | 38 calls, after failures | `(kind, reason)` → `0x8043xxxx` | turns an internal failure into an SCE error code: kind 0 a certificate function's reason (most of 10001 to 10037 become `0x80432AF0` + reason, 10005 out of memory), kind 1 the given code unless an allocation failed | `sceSslInternalErrorCode` |

### Certificate verification (`0x81014592`): libhttp's own check of the server's chain

Sony's libssl calls it from its chain check (`0x810166A7`) in place of its own verifier, as
`int callback(SSL *ssl, X509 *certificates[], int count, void *argument, int *reason)`, the server's
certificates as it sent them, and `reason` the connection's verify result. 1 accepts; on 0 Sony's
refuses the connection (when the verify mode is on) with the alert for the reason: 2 → 51
(decrypt_error), 3 → 42 (bad_certificate), 4 → 45 (certificate_expired), 8 → 44
(certificate_revoked), 10 → 40 (handshake_failure), 11 → 80 (internal_error). The argument is the
structure libhttp gave `sceHttpPrivateSslContextAddCertCheck`:

| Offset | What |
| --- | --- |
| 0 | the `SCE_HTTPS_FLAG_*` bits (101 when 0: server verify, CN check, known CA check and 0x40); 0x40 looks issuers up in the CA store; 0x100 only the store's first group; 0x40000000 takes the lock at 20, 40 and 44 around it |
| 4 | the host name the CN check compares |
| 8 | where the SCE result goes: `0x80435806` when refused, `0x80435804` when out of memory, 0 when accepted |
| 12 | where the `SCE_HTTPS_ERROR_SSL_*` bits go: 1 a certificate function failed, 2 an invalid certificate or chain, 4 the CN check, 8 expired, 16 not yet valid, 32 an unknown CA |
| 16, 20 | the app's `sceHttpsSetSslCallback` and its argument, called last as `(bits, certificates, count, argument)`; a negative return refuses |

For each certificate it reads the serial number, subject and issuer, compares the current time with
the validity dates when `NOT_AFTER_CHECK` or `NOT_BEFORE_CHECK` is set, and takes the DER
encoding. The host check (`0x81013EFA`) then runs on the first certificate when `CN_CHECK` is set:
the subjectAltName's value, which libhttp parses itself, and only without one the subject's CN
(the entry whose attribute is `2.5.4.3`). Then the chain is ordered: each issuer is looked for among
the certificates and, with 0x40, in the certificates `sceHttpsLoadCert` loaded and the CA store
(libhttp's `0x81014292`, which decodes the PEM text and parses it with `29AAC768`); a root found is
checked against its group's refused serial numbers, its key must verify the signature below it, and
up the chain each issuer must be a CA with room in its path length and must have made the
signature below; MD2, MD4 and MD5 signatures are refused. Without a known root, bit 32.

What each function is comes from how libhttp uses what it returns and from Sony's libssl, where
they are RSA Cert-C's object calls (an object's info by number through its type's table). The
objects are only ever reached through these functions, so here they are vitals-ssl's own, over
Mbed TLS ([src/certificate.c](src/certificate.c)); only the items libhttp reads directly keep
Sony's layout: an item is `{length, bytes}`, an entry's info `{tag, length, bytes}`.

| NID | Arguments | What it is | Here |
| --- | --- | --- | --- |
| `24C6257F` | `(ssl, item, &out)` | an item of the connection: 1 the Cert-C context, 3, 5 and 6 other Cert-C objects, 7 another of the connection; `10017` without a connection or out, `10011` for another number | `sceSslInternalGetItem`: one Cert-C object for 1, 5 and 6, nothing for the others |
| `B0E4CB2F` | `(ssl, result)` | `SSL_set_verify_result`; libhttp sets the reason again | `sceSslInternalSetVerifyResult` |
| `29AAC768` | `(cert_c, 0, 1, length, der, &consumed, &certificate)` | a certificate from DER | `sceSslInternalCertFromBinary` |
| `144FA354` | `(certificate)` | frees one | `sceSslInternalCertFree`; the server's stay the connection's |
| `64BDF1BB` | `(certificate, item, out)` | a certificate's info: 2 the serial number (an item), `0x4003` subjectAltName and `0x4005` basicConstraints into an extension object, `0x8007` the signature's algorithm (7 and 8 refused), `0x8009` the public key, `0x800A` and `0x800B` the issuer's and subject's names; `10008` without the extension | `sceSslInternalCertInfo`; 8 for MD5; a version 3 certificate without basicConstraints gets one with cA false |
| `08ED1B25` | `(certificate, 4, size, buffer, &length)` | the DER encoding; its length with no buffer | `sceSslInternalCertToBinary` |
| `2074A6EB` | `(certificate, time)` | the notAfter into a time object | `sceSslInternalCertNotAfter` |
| `2464F9D0` | `(certificate, time)` | the notBefore | `sceSslInternalCertNotBefore` |
| `170D595D` | `(certificate, 1, &key)` | the public key, freed with `46358909` | `sceSslInternalCertPublicKey` |
| `306E2A22` | `(certificate, key, &valid)` | whether the key made the certificate's signature | `sceSslInternalCertVerifySignature` |
| `46358909` | `(key)` | frees a key | `sceSslInternalKeyFree` |
| `08179EBD` | `(certificate, 1, &name)` | the subject's name, freed with `CE37B69E` | `sceSslInternalCertSubject` |
| `81FA5DBE` | `(certificate, 1, &name)` | the issuer's | `sceSslInternalCertIssuer` |
| `CE37B69E` | `(name)` | frees a name | `sceSslInternalNameFree` |
| `568F0E80` | `(name, name)` → 1 when the same | compares two names | `sceSslInternalNameEqual`, as Mbed TLS compares them |
| `91C2531C` | `(name, 10, &count)`, `(name, 11, &{index, entry})` | the number of entries, an entry, freed with `17BF2367` | `sceSslInternalNameInfo` |
| `B5A099D2` | `(entry, 1 or 2, &{tag, length, bytes})` | an entry's attribute (the OID's bytes) or value | `sceSslInternalEntryInfo` |
| `17BF2367` | `(entry)` | frees an entry | `sceSslInternalEntryFree` |
| `4D80D3F7` | `(&oid, 1, bytes, length)` | points an OID object (16 bytes, libhttp's stack) at bytes | `sceSslInternalOidSet` |
| `3DE4F3DB` | `(oid, 0, 24, text)` | the OID as dotted text | `sceSslInternalOidText` |
| `BF99D664` | `(cert_c, -1, &extension)` | an empty extension object | `sceSslInternalExtensionNew` |
| `93EAE08A` | `(extension, item, out)` | `0x8001` critical, `0x8002` the value (an item), for basicConstraints `0x8007` cA and `0x8008` the path length | `sceSslInternalExtensionInfo`; no path length is `INT_MAX` |
| `F030A0DE` | `(extension)` | frees it | `sceSslInternalExtensionFree` |
| `D3C049B9` | `(cert_c, 0, &provider)` | the context's time provider | `sceSslInternalTimeProvider` |
| `D4ADF069` | `(provider)` | frees it | `sceSslInternalTimeProviderFree` |
| `5E50CB55` | `(provider, &time)` | a time object, freed with `6CDB4EE8` | `sceSslInternalTimeNew` |
| `6CDB4EE8` | `(time)` | frees it | `sceSslInternalTimeFree` |
| `4AAF0D45` | `(&now)` | the current time (Sony's calls a hook) | `sceSslInternalTimeNow`: 8 bytes of seconds |
| `6D2A86F0` | `(&now, 3, &value, 8)` | that time as a value of format 3 | `sceSslInternalTimeExport` |
| `88391E03` | `(time, 3, &value, 8)` | sets a time object from one | `sceSslInternalTimeImport` |
| `04BAED82` | `(time, time, &order)` | -1, 0 or 1 as the first is before, at or after the second | `sceSslInternalTimeCompare` |
| `D1A82B1A` | `(time, 6, text, &length, 20)` | a time as text, for libhttp's log | `sceSslInternalTimeText`: `YYYYMMDDHHMMSSZ` |
| `3746501F` | `(name, &entries, buffer, size, &total, flag)` → 1, or 0 | the store's root with the name, `entries[0]` its PEM text; with no buffer the size needed | `sceSslInternalGetCertificateAuthorityByName`, from the CA bundle |
| `064DFC99` | `(group, mask, &entries, buffer, size, &total)` → count, or `0x80010086` | the store's roots by number: a group from 1 and a bit each, group 0 with mask `0xFFFFFFFF` all of them | `sceSslInternalGetCertificateAuthority`: the bundle's roots in groups of 32 |
| `349B0E73` | `(group, mask, &entries, &count)` | the serial numbers a root refuses, as items; Sony's has ten, for one root | `sceSslInternalCaRevoked`: none |

### Client certificate callback (`0x81009088`): the certificate and key `sceHttpsLoadCert` loaded

Called as `int callback(SSL *ssl, X509 **certificate, EVP_PKEY **key)`: it parses the loaded
certificate (`29AAC768`, with `24C6257F`'s item 5) and writes the loaded key to a buffer to parse it
(with item 6), checks they belong together, then looks for the certificate's issuer among the
server's CA names. When one is the issuer it gives both and returns 1, which hands them to the
connection; otherwise it frees them and returns 0, and no certificate is sent.

| NID | Arguments | What it is | Here |
| --- | --- | --- | --- |
| `A4EA9DE0` | `(ssl)` → count | how many CA names the server's certificate request gave | `sceSslInternalGetCaNameCount`; 0 outside the callback |
| `243DE290` | `(ssl, index, &name)` | one of them, a name object the connection keeps | `sceSslInternalGetCaName` |
| `B8E6E249` | `()` → buffer | a memory buffer (a memory BIO) | `sceSslInternalBufferNew` |
| `33AC7A16` | `(buffer, data, length)` → written | appends to it; libhttp loops until all is written | `sceSslInternalBufferWrite` |
| `7D30F0A6` | `(buffer, cert_c, &key, 6, 0x1100)` | a private key from it, freed with `46358909` | `sceSslInternalKeyFromBuffer`: PEM or DER |
| `C4D984C2` | `(buffer)` | frees it | `sceSslInternalBufferFree` |
| `D68D8421` | `(certificate, key)` → 1 when they match | whether the key is the certificate's | `sceSslInternalKeyMatches` |

`29AAC768` takes PEM text here too, as an app may load its certificate that way.

`sceHttpPrivateSslContextAddCertCheck` sets the verify mode (`260F5A85`, `(ctx, 1)`) and the
callback (`AF50B945`), both in the connection table above.

### The rest: what nothing seen calls

Nothing on the console was seen calling these, so what they do comes from Sony's code alone: the
error codes each one reports are OpenSSL's (`SSL_new` reports 186, `SSL_F_SSL_NEW`, with OpenSSL's
reasons), its object layouts are SSLeay's, and the rest is what it reads and writes.

| NID | Arguments | What it is | Here |
| --- | --- | --- | --- |
| `3EF42454` | `(ssl)` | `SSL_version` (`ssl[0]`) | `sceSslInternalVersion`: the negotiated `0x0303` or `0x0304`; before, its method's (`0x0303`, `0x0300`, `0x0301`), as Sony's |
| `6F3B9809` | `(ssl)` | `SSL_state` (`ssl[48]`) | `sceSslInternalState`: 3 (`SSL_ST_OK`) once connected, `0x5000` before |
| `D6D32A2F` | `(ssl)` | `SSL_want` (`ssl[24]`) | `sceSslInternalWant`: 3 after a failed receive, 2 after a failed send, 1 otherwise |
| `B1745DAD` | `(ssl)` | `SSL_get_quiet_shutdown` (`ssl[44]`), which nothing exported sets | `sceSslInternalGetQuietShutdown`: 0 |
| `0C693D36` | `(ssl)` | `SSL_get_current_cipher`, NULL before the handshake | `sceSslInternalGetCurrentCipher` |
| `2B90012E` | `(cipher)` | `SSL_CIPHER_get_name`, `"(NONE)"` without one | `sceSslInternalCipherGetName`: Mbed TLS's name of the suite |
| `92560B8D` | `(ssl)` | `SSL_connect` through the method (slot 20), the connect state set first | `sceSslInternalDoConnect` |
| `CBEC7D13` | `(ssl, item 1 to 12, value)` | sets an item `24C6257F` reads; only item 7 may be NULL | `sceSslInternalSetItem`: kept, and given back for 2, 3, 4 and 7 |
| `F4007DBE` | `(ssl)` | `SSL_get_client_CA_list`: on a client the server's CA names | `sceSslInternalGetClientCaList`: while the client certificate callback runs, NULL otherwise |
| `CB83EA07` | `(bio, format, ...)` | `BIO_printf` (error library 32, BIO), up to 1 KiB | `sceSslInternalBioPrintf` |
| `133ED36D` | `()` | `TLSv1_client_method` (Sony's TLS 1.0 table; `A374CD7B` is its TLS 1.2 one, `AC1DBE40` its SSLv3 one) | `sceSslInternalClientMethodTls10`: TLS 1.2 to 1.3, as the others here |
| `D419451B` | `(ctx, certificate)` | `SSL_CTX_use_certificate` (171) | `sceSslInternalCtxUseCertificate`: a copy, sent with the key to a server that asks |
| `26CBEEB6` | `(ctx, key)` | `SSL_CTX_use_PrivateKey` (174) | `sceSslInternalCtxUsePrivateKey`: a copy |
| `05F6A292` | `(ctx, certificate, type 0 to 2)` | adds a certificate to the context's own trusted ones (234); 10018 for another type | `sceSslInternalCtxAddTrustedCertificate`: trusted besides the bundle, also without a verify callback |
| `00ABEBC3` | `(ctx, certificate)` | `SSL_CTX_add_client_CA`: the subject's name, which a server sends | `sceSslInternalCtxAddClientCa`: kept |
| `6046C1F3` | `(ctx, rules)` | `SSL_CTX_set_cipher_list`, OpenSSL's rules for Sony's suites | `sceSslInternalCtxSetCipherList`: 1, Mbed TLS's suites kept |
| `FB51AE89` | `()` | Cert-C's default resource list | `sceSslInternalDefaultResources` |
| `09657E15` | `(resources, flags, &context)` | a Cert-C library context from it | `sceSslInternalLibraryContextNew`: the one Cert-C object here |
| `4725F9E7` | `(context)` | frees it (counted) | `sceSslInternalLibraryContextFree` |
| `DABB61EE` | `(object, cert_c, &copy)` | an object's copy, through its type's table | `sceSslInternalObjectDuplicate`: certificates and names |
| `FEFE761C` | `(cert_c, flags, format, length, data, &consumed, &key)` | a key from binary, as `29AAC768` makes a certificate | `sceSslInternalKeyFromBinary`: a private or public key, DER or PEM |
| `6D0D3B11` | `(object, buffer, type, format, ...)` | writes an object as text: `CERTIFICATE` or `WTLS CERTIFICATE` for format `0x1100` | `sceSslInternalObjectWrite`: certificates, PEM or DER, with `&written` last (Likely) |
| `DEC6DD27` | `()` | `SSL_library_init`: its parts' set-ups | `sceSslInternalLibraryInit`: 1 |
| `422DFE70` | `(thread)` | `ERR_remove_state` | `sceSslInternalErrRemoveState`: no queue per thread here |
| `C1299FB6` | `(allocate, reallocate, free)` | the allocator, all three or none | `sceSslInternalSetMemoryFunctions`: kept unused, as memory is the pool |

## VitalsSsl: vitals' additions

vitals-http does its TLS through this module, as Sony's libhttp does through Sony's, and so does
the browser provider ([vitals-browser](../vitals-browser/)). They use Sony's functions and a
few more, which
the module exports as its own library, `VitalsSsl` (NID `0x6D89DA35`; each function's NID is the
first word of the SHA-1 of its name, as Sony's are made). [include/vitals_ssl.h](include/vitals_ssl.h)
declares both, with every object opaque:

| Functions | What for |
| --- | --- |
| `vitalsSslInitShared` | the library without a pool of its own, its memory the caller's, for a caller that builds vitals-ssl in |
| `vitalsSslBioNew` | a BIO over the caller's transport (its timeouts, aborts and proxy tunnels); a transport that doesn't block answers `VITALS_SSL_WOULD_BLOCK`, and `SSL_get_error` then says to wait to read or write |
| `vitalsSslHandshake`, `vitalsSslCheckPending` | one pass of the handshake on the caller's own stack, for such a transport (the browser's curl socket), and whether a record is waiting to be decrypted |
| `vitalsSslCtxSetCiphersuites`, `vitalsSslCtxSetAlpn` | the suites offered (only the TLS versions they are for) and the ALPN names, as the browser's curl asks |
| `vitalsSslCtxSetTrustBundle` | only the store trusted, not the bundle: a page's own CA file |
| `vitalsSslCtxSetProfile` | the console's ClientHello for Sony's private HTTPS option `0x40` (PSN sign-in) |
| `vitalsSslCtxSetDeferredVerify`, `vitalsSslGetCertificateFlags`, `vitalsSslGetVerifyResult` | the handshake goes on whatever the check finds, and the caller decides from it (its HTTPS options, the app's callback) |
| `vitalsSslStoreNew`, `vitalsSslStoreAdd`, `vitalsSslStoreRelease`, `vitalsSslCtxSetStore` | CA certificates trusted besides the bundle (an app's `sceHttpsLoadCert` ones), also as exact self-signed certificates |
| `vitalsSslCtxSetIdentity`, `vitalsSslCheckCertificate`, `vitalsSslCheckKey` | a client certificate sent to any server that asks, as vitals-http does |
| `vitalsSslCheckChain` | checks a chain a verify callback was given, for vitals-http's version of libhttp's certificate check (on a context the NetCheck dialog makes in the libssl module) |
| `vitalsSslGetTlsError`, `vitalsSslTlsErrorIsMemory`, `vitalsSslGetVersion`, `vitalsSslGetCiphersuite`, `vitalsSslCertificateRequested` | what a connection did, for errors and logs |

The build also makes the import stubs (`stubs/libSceLibSsl_stub.a` and `_stub_weak.a`) vitals-http
links. Its host tests build vitals-ssl in, with their own platform
([vitals-http/tests/ssl_platform.c](../vitals-http/tests/ssl_platform.c)).

## Layout

| File | Role |
|---|---|
| [src/core.c](src/core.c) | `sceSslInit`, `sceSslTerm`, the pool's stats, the library object, the error translator and the CA bundle's index (random numbers are TF-PSA-Crypto's) |
| [src/connection.c](src/connection.c) | methods, contexts, connections, the socket BIO, connect, read, write, shutdown, `SSL_get_error`, and calling the verify callback |
| [src/certificate.c](src/certificate.c) | the certificate objects: certificates, names and entries, extensions, keys, times and the CA store |
| [src/ssl.c](src/ssl.c) | `SceSsl`'s certificate getters, and the stub every unwritten export calls |
| [src/internal.c](src/internal.c) | the three `SceSslInternal` exports that do nothing in Sony's either |
| [src/vitals.c](src/vitals.c), [include/vitals_ssl.h](include/vitals_ssl.h) | VitalsSsl, vitals' additions, and the header vitals' own callers include |
| [src/platform_vita.c](src/platform_vita.c) | module start and stop, the lock, the pool, SceNet and the handshake's thread |
| [tests/](tests/) | host tests: `platform_posix.c` in place of the Vita's, against `server.py` |

It builds Mbed TLS itself (`crypto/`), with its certificate index (`src/ca_index.c`) and
`src/platform_shims.c` (Mbed TLS's mutexes, entropy and time), and links `../common/runtime/user_runtime.c`
(the pool, and the C library the module is linked without).
