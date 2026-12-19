# Sony's PSP libssl, as Sony's libhttp uses it

What vitals-ssl has to be for the PSP's libhttp, Sony's or vitals': the interface between the two,
read from 6.61's own modules (`dumps/psp/6.61/flash0/kd/`, decrypted; see `dumps/psp/SOURCE.txt`).

## The modules

- `libssl.prx` is `sceSsl_Module` 2.1. It exports `sceSsl` (12 functions: `sceSslInit`, `sceSslEnd`,
  memory statistics and certificate accessors) and `sceSsl_lib` (171 functions), and has no
  `module_start`.
- `libhttp.prx` is `SceHttp_Library` 2.1. It imports **54** of `sceSsl_lib`'s functions, nothing
  of `sceSsl`, and `sceCertLoader`'s `0xDD629A24` (the flash's CA list), with sceParseUri,
  sceParseHttp, sceHttpStorage, sceNet, sceNetInet, sceNetResolver and sceNetApctl.

`sceSsl_lib` is **OpenSSL** (0.9.7/0.9.8 era: `TLSv1_client_method`, `SSLv3_client_method`,
`BIO_new_socket`, `SSL_CTX_set_client_cert_cb`...): PSP NIDs are the SHA-1 of the name, so names from
OpenSSL's export lists (`util/libeay.num` and `ssleay.num` of 0.9.6, 0.9.7 and 0.9.8, and OpenSSL
3.5's) name 92 of libssl's 183 exports and 26 of the 54 libhttp uses.

The other 28 are Sony's, all worked out from the two modules' code (below, named after what they
do where no OpenSSL name fits). Most are certificate functions that call through a table of 59
function pointers that one function of libssl's fills at start-up (`0x19090` sets slot N to F; the
caller at `0x18DA4` registers 38), raising `ERR_put_error(26, ...)` when the slot is empty; the
public `sceSslGet*` certificate functions call the same wrappers. Behind them is Sony's own
certificate parser, not OpenSSL's ASN.1 code (a name's entries are parsed on first use into
20-byte records). The rest are small: accessors on Sony's fields, the time helpers libhttp's date
check uses, the client certificate's CA list, a memory BIO.

How libhttp uses them, in short: one SSL_CTX per connection (`TLSv1_client_method`, or
`SSLv3_client_method` when the app asks for SSLv3), `SSL_CTX_set_options`, verify mode 5,
`SSL_CTX_set_cert_verify_callback` with its own check, the shutdown flag, a client certificate
callback when the app loaded one; then `SSL_new`, `BIO_new_socket(fd, 0)`, `SSL_set_bio`,
`SSL_set_connect_state`, `SSL_do_handshake`, `SSL_read` / `SSL_write` with `SSL_get_error`, and
`SSL_shutdown`, `SSL_clear`, `SSL_set_session(NULL)`, `SSL_free`, `SSL_CTX_free`. Its own check
fails a connection with `0x80435060` and these detail flags: 0x02 an issuer that isn't a CA, 0x04
host name, 0x08 expired, 0x10 not yet valid, 0x20 unknown CA (the last issuer isn't in the CA list).

Landmarks in libssl's code: `ERR_put_error` is at `0x1CF5C` (183 calls, library and function code
in `a0` and `a1`, which name the function per OpenSSL 0.9.8's `*_F_*` codes), `CRYPTO_free` at
`0x138C0`, `CRYPTO_add_lock` at `0x1A754`.

## The 54

Address is the function's in libssl's first segment (file offset + 0xC0).

| NID | Address | Name | Notes |
|---|---|---|---|
| `0x0217E73C` | `0x1A828` | `PEM_ASN1_read_bio` |  |
| `0x047AB6BB` | `0xF620` | compare times | `(a, b)`: 1 when a is later. libhttp: (now, notAfter) 1 is expired (detail 0x08); notBefore likewise (0x10). |
| `0x05E019A4` | `0x197A8` | notAfter | `(X509 *, &type, &text, &len)`: nonzero with a copy of the time string (freed with CRYPTO_free). `sceSslGetNotAfter`. |
| `0x0861D934` | `0x13878` | `CRYPTO_malloc` |  |
| `0x0FF7BA68` | `0x19448` | X509_verify | `(X509 *, EVP_PKEY *)`: 1 when the signature checks. Slot 3. Only for games built with SDK > 6.06 (`sceKernelGetCompiledSdkVersion`): each chain certificate against the next one's key. |
| `0x12C7718F` | `0x19688` | X509_get_subject_name | `(X509 *)`: the subject name. Slot 11; what `sceSslGetSubjectName` returns. |
| `0x28B4DE33` | `0x122B8` | `BIO_new_socket` |  |
| `0x2B7BD166` | `0x1A488` | attribute name | `(oid, oid_length, short)`: a 2.5.4.x attribute's long name ("commonName") for 0, its short one ("CN") otherwise; NULL when Sony's table hasn't it (libhttp shows "<UNKNOWN>"). The host check's CN fallback compares it with "commonName". |
| `0x341843AB` | `0x19840` | notBefore | As notAfter. `sceSslGetNotBefore`. |
| `0x3454E622` | `0x11318` | `BIO_printf` |  |
| `0x37C7B76C` | `0x1A628` | MD5 fingerprint | `(X509 *, out, &len)`: X509_digest with MD5 (EVP_MD type 4, 16 bytes). Debug output only, compiled out. |
| `0x3E040FD4` | `0x186C8` | `BIO_free` |  |
| `0x3E3133D6` | `0x26A10` | `SSL_shutdown` |  |
| `0x42FFA860` | `0x20D5C` | `TLSv1_client_method` |  |
| `0x4BE9030A` | `0x19640` | X509_get_issuer_name | `(X509 *)`: the issuer name. Slot 10; what `sceSslGetIssuerName` returns. |
| `0x4C75B8E9` | `0x19AD4` | X509_NAME_entry_count | `(name)`: entries in the name (parsed on first use). Slot 24; `sceSslGetNameEntryCount`. |
| `0x5040E836` | `0x19B1C` | X509_NAME_get_entry | `(name, i)`: the i-th entry, NULL past the end. Slot 25. |
| `0x529A9477` | `0x27128` | SSL_CTX_set_cert_verify_callback | `(ctx, callback, arg)`: stores both (ctx+132, +136). libhttp's callback (its 0x8F68) is Sony's whole check: chain order, CA list, signatures, dates, basicConstraints, host name, then the app's sceHttpsSetSslCallback. |
| `0x54A7D8F3` | `0x263BC` | `SSL_clear` |  |
| `0x58352068` | `0x11E34` | memory BIO | `()`: a new memory BIO. libhttp BIO_printf's the PEM key into it for PEM_ASN1_read_bio(d2i_PrivateKey, "PRIVATE KEY", ...). |
| `0x588F2FE8` | `0x27028` | `SSL_CTX_free` |  |
| `0x5E5C873A` | `0x138C0` | `CRYPTO_free` |  |
| `0x6038DEDE` | `0x19520` | d2i_X509 | `(X509 **, const u8 **, long)`, called with NULL first. Slot 6. Each DER certificate from sceCertLoader and the app's own. |
| `0x69F1B678` | `0x23460` | `SSL_set_session` |  |
| `0x7317C1BC` | `0xD614` | `EVP_PKEY_free` |  |
| `0x76A46EDA` | `0x1A1B8` | extension by OID | `(X509 *, oid, int *critical, &data, &length)`: 1 when the certificate has it; the OID is 2.5.29.x's three bytes (no length is passed), critical may be NULL. Slot 57. libhttp asks for subjectAltName (`55 1D 11`). |
| `0x7BDAF864` | `0x2635C` | requested CA name | `(SSL *, i)`: the i-th, as an X509_NAME. The client certificate callback sends libhttp's certificate only when its issuer is one. |
| `0x7D0E41F4` | `0x199FC` | X509_NAME_cmp | `(name, name)`: 0 when equal. Slot 21. Chain order and the CA list. |
| `0x80608663` | `0x27568` | `SSL_set_connect_state` |  |
| `0x84833472` | `0x266F0` | `SSL_free` |  |
| `0x8D484361` | `0x19B64` | name entry parts | `(entry, &oid_tag, &oid, &oid_length, &value_tag, &value, &value_length)`, any of them NULL: 1 on success. Slot 27 (not one of the 38 libssl fills itself); behind `sceSslGetNameEntryInfo`. |
| `0x9266C0D5` | `0x12D50` | used memory max | `()`: the pool's peak use (`sceSslGetUsedMemoryMax`'s). libhttp calls it in sceHttpsInit to see that libssl is loaded (0x8002013A when it isn't). |
| `0x9299C6CE` | `0x19718` | serial number | `(X509 *, &type, &bytes, &len)`, as the times. `sceSslGetSerialNumber`. |
| `0x92FA8B34` | `0x26330` | requested CA count | `(SSL *)`: how many CA names the server's CertificateRequest listed. |
| `0xA7BED83B` | `0xE5CC` | current time | `(out)`: now, as a 12-byte time. |
| `0xA8F0AD39` | `0x278CC` | SSL_session_reused | `(SSL *)`: s->hit, set by ssl3_get_server_hello when the server resumed the session. |
| `0xA920B39E` | `0x106E0` | `d2i_PrivateKey` |  |
| `0xAEBF278B` | `0x27134` | `SSL_CTX_set_verify` |  |
| `0xB3B04C58` | `0x27344` | `SSL_get_error` |  |
| `0xB40D11EA` | `0x1D640` | `SSLv3_client_method` |  |
| `0xB4D78E98` | `0x26A74` | `SSL_CTX_ctrl` |  |
| `0xB7CA8717` | `0x269B8` | `SSL_write` |  |
| `0xB87FFE37` | `0x196D0` | X509_get_pubkey | `(X509 *)`: the key, or NULL. Slot 12. |
| `0xB9C8CCE6` | `0x26898` | `SSL_set_bio` |  |
| `0xBF55C31C` | `0x263B4` | `SSL_CTX_set_client_cert_cb` |  |
| `0xC1A2E14B` | `0x19400` | X509_free | `(X509 *)`. Slot 2. libhttp frees each certificate it decoded. |
| `0xC85F6FCE` | `0x28D4` | ASN.1 element | `(out, data, size)`: 0 with the DER element's contents length (out+0), where they start (+4), the tag's number (+8), class and constructed bits (byte 12), header length (byte 13); 2 when the bytes end early, 3 for a length over 4 bytes. libhttp walks subjectAltName's names with it. |
| `0xCFA2F8EB` | `0x1A2F4` | basicConstraints | `(X509 *, &critical, &path_len, &ca)`: 1 when present. libhttp: a certificate above the server's that isn't a CA is detail 0x02; path length against the depth. |
| `0xD53ACF30` | `0x274C8` | `SSL_do_handshake` |  |
| `0xD5ABC603` | `0x27844` | shutdown during handshake | `(ctx, flag)`: Sony's own field (ctx+212, copied by SSL_new to ssl+48): SSL_shutdown sends close_notify even mid-handshake. libhttp sets 1. |
| `0xE7BFC0EF` | `0xF53C` | parse time | `(text, len, 1, out)`: an ASN.1 time string into a 12-byte time. |
| `0xE7C29542` | `0x26970` | `SSL_read` |  |
| `0xEBFB0E3C` | `0x264DC` | `SSL_new` |  |
| `0xFB8273FE` | `0x26D70` | `SSL_CTX_new` |  |

## Tools

- `tools/prx_tables.py`: a PRX's imports and exports, from its module info (Sony's decrypted
  modules have no section headers).
- `tools/prx_annotate.py`: marks a `psp-objdump` disassembly with those tables, naming NIDs from a
  list of candidate names.

## The public functions

`sceSsl`'s certificate getters, which the browser (netfront) imports, are Sony's calls above with
SCE errors (`0x80435001` before `sceSslInit`, `0x804351FE` for a NULL argument, `0x80435108` when the
lookup fails, `0x80435025` when there's nothing): `sceSslGetSubjectName(x)` and `IssuerName(x)` return
the name; `sceSslGetNameEntryCount(name)`; `sceSslGetNameEntryInfo(name, index, &long_name, &value,
&value_length)`; `sceSslGetNotBefore(x, ScePspDateTime *)` and `NotAfter`; `sceSslGetSerialNumber(x,
&data, &length)`; `sceSslGetKeyUsage(x, &present, &bits)` (keyUsage, slot 0x7781A781).

## Who else imports sceSsl_lib

Besides libhttp, `libdnas.prx` and `np_matching2.prx` import six more: `SSL_get_session`
(`0xEF5A4BD4`), `SSL_SESSION_free` (`0xBDAD0841`), `SSL_get_rbio` (`0x2E2E2B09`, NP matching only) and
three no name list gives (`0x86D0771E`, `0xEC4A18D7`, `0xECE07B61`). `vshmain.prx` imports `sceSslInit`
and `sceSslEnd`.

vitals-ssl ([../vitals-ssl](../vitals-ssl)) implements all of these.

