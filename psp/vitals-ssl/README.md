# vitals-ssl for the PSP

`libssl.prx`, Sony's `sceSsl_Module` written anew: TLS 1.2 and 1.3 from Mbed TLS 4.2, under the
libraries and NIDs of 6.61's `flash0:/kd/libssl.prx`. vitals-boot loads `ms0:/vitals/libssl.prx` in
its place when the file is there, so whatever loads Sony's (`sceUtilityLoadNetModule`, the XMB's
browser) gets this one.

## What it is made of

- **The Vita's vitals-ssl, compiled as it is** ([../../psv/vitals-ssl/src](../../psv/vitals-ssl/src)):
  `core.c`, `connection.c`, `certificate.c`, `vitals.c` and `ca_index.c`. Both consoles' libssl are
  SSL-C, from SSLeay as OpenSSL is, so their connection functions are the same OpenSSL calls, and
  Sony's libhttp checks a server the same way on both: with its own verify callback, called as
  `(ssl, certificates[], count, argument, &reason)`, and certificate calls on the objects it gets.
- **The PSP's exports** ([src/psp_ssl.c](src/psp_ssl.c), [exports.exp](exports.exp)): `sceSsl`'s 12
  functions and 61 of `sceSsl_lib`'s: all 54 Sony's libhttp imports, the six DNAS and NP matching
  add (three of them unnamed, which log their call and return 0), and `BIO_ctrl`. Most are the Vita's
  functions under OpenSSL's names; Sony's own certificate calls are written over the same objects.
  What each one is, and how it was worked out, is in [../docs/libssl-internal.md](../docs/libssl-internal.md).
- **The PSP's platform** ([src/platform_psp.c](src/platform_psp.c), [src/crypto_psp.c](src/crypto_psp.c),
  [../common](../common)): the pool, the lock, sceNetInet in place of SceNet
  ([../common/compat/psp2/net/net.h](../common/compat/psp2/net/net.h)), the handshake's own thread
  when the caller's stack is short, ARK-5's KIRK random numbers, the RTC.

## How it behaves

- **The pool**: `sceSslInit`'s size, plus 256 KiB for TLS when the partition has it (Sony's size was
  for Sony's SSL), from the user partition; `sceSslGetUsedMemoryMax` and `Current` report it.
- **Certificates**: with a verify callback (Sony's libhttp always sets one), the callback decides, as
  on Sony's; without one, Mbed TLS checks the server against the CA store, as on the Vita:
  `ms0:/vitals/system/sony-certs.pem` (Sony's list from 6.61's `flash0:/data/cert/CA_LIST.cer`,
  which the app ships: libssl can't open flash0), then `ms0:/vitals/system/mozilla-certs.pem`, then
  `ms0:/vitals/custom-certs.pem`; a file that isn't there is left out. It's indexed on the first
  connection that needs it.
- **The host name**: from `BIO_ctrl(bio, 100, 0, host)`, as SNI and for Mbed TLS's check. Sony's
  PSP libhttp never calls it: its verify callback's argument, its connection, has the host it checks
  at offset 56 (6.61's), which is sent instead.
- **Under Sony's libhttp**, its check uses the flash's CA list (`sceCertLoader`), which predates most
  of today's roots: a site under a newer root fails as an unknown CA, as on Sony's libssl.
- **Logs**: `ms0:/vitals/logs/vitals-ssl.log`, while `ms0:/vitals/flags/debug.1` or `debug.2` is
  there.

## Building

`make` in [..](..) builds it with the other PSP modules, in vitals' pspdev image.
