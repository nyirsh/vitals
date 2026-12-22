# Third-party notices

These notices cover the third-party software and data in vitals, for the PS Vita, the PlayStation 3 and the PSP. Every app's package includes this file and the [licenses](licenses/) folder. The exact versions and SHA-256 hashes of what's downloaded at build time are pinned in [shared/mbedtls/mbedtls.cmake](shared/mbedtls/mbedtls.cmake) for Mbed TLS and in [shared/curl/curl.cmake](shared/curl/curl.cmake) for curl.

## Every console

### Mbed TLS

vitals' libssl (`libssl.suprx` on the Vita, from `psv/vitals-ssl`; `libssl.sprx` on the PS3, from `ps3/vitals-ssl`; `libssl.prx` on the PSP, from `psp/vitals-ssl`), and the apps (as libcurl's TLS), statically link `libmbedtls.a`, `libmbedx509.a` and `libtfpsacrypto.a`, built from the official Mbed TLS 4.2 source release (currently 4.2.0, which bundles TF-PSA-Crypto), downloaded from the `Mbed-TLS/mbedtls` GitHub releases. vitals modifies it with seven patches, in [shared/mbedtls](shared/mbedtls/), which every console's build applies:

- [rsa-client.patch](shared/mbedtls/rsa-client.patch) puts back the client side of TLS 1.2's RSA key exchange and its four AES-CBC suites, which Mbed TLS removed in 4.0 and some of Sony's servers still use. It comes from devnoname120's [tls_fixer](https://github.com/devnoname120/vita_tls_fixer) (v0.2.2, `tls13/crypto/patches/rsa-client-4.2.patch`), trimmed
- [offer-unknown-ciphersuites.patch](shared/mbedtls/offer-unknown-ciphersuites.patch) lets a ClientHello list cipher suites Mbed TLS doesn't implement
- [certificate-request-callback.patch](shared/mbedtls/certificate-request-callback.patch) lets a client pick its certificate from a server's certificate request
- [pkcs8-rsa-public-key.patch](shared/mbedtls/pkcs8-rsa-public-key.patch) gives an RSA private key read from PKCS#8 its public half, as the other key formats have, so it can be matched to its certificate
- [signature-memo.patch](shared/mbedtls/signature-memo.patch) lets vitals' libssl remember the certificate signatures already found good, so a chain checked again skips them
- [handshake-facts.patch](shared/mbedtls/handshake-facts.patch) keeps, after a handshake, whether it resumed a session and whether TLS 1.2's used the extended master secret, for vitals' libssl's session cache
- [x25519mlkem768.patch](shared/mbedtls/x25519mlkem768.patch) adds TLS 1.3's post-quantum hybrid key exchange, X25519MLKEM768, on the client side. It only takes effect in the post-quantum builds of libssl (below)

Each change is marked in the code. vitals also adds configuration headers and a platform adapter for each console (the PS3's in [ps3/vitals-ssl/src/platform](ps3/vitals-ssl/src/platform/)). This distribution selects the Apache License 2.0 offered by both projects; the license texts are `licenses/Mbed-TLS-LICENSE.txt` and `licenses/TF-PSA-Crypto-LICENSE.txt`.

The Mbed TLS source release also bundles optional third-party code (Project Everest/HACL\* Curve25519, p256-m and the mldsa-native ML-DSA implementation). vitals' configuration does not enable any of it, so none of that code is in the modules.

Mbed TLS is an independent work; no endorsement by its authors is implied.

### mlkem-native

The post-quantum builds of vitals' libssl (the files whose names contain `-pq`, which the apps' Key exchange option installs) include ML-KEM-768 from mlkem-native v2.1.0, by the mlkem-native project authors. It comes from <https://github.com/pq-code-package/mlkem-native> and is kept in [shared/mbedtls/mlkem-native](shared/mbedtls/mlkem-native/). Only its portable C library is used, without the assembly backends, and it is otherwise unmodified. vitals' [x25519mlkem768.c](shared/mbedtls/x25519mlkem768.c) builds it into Mbed TLS's TLS library. mlkem-native is offered under Apache-2.0, ISC or MIT; this distribution selects the MIT license. The license text is `licenses/mlkem-native-LICENSE.txt`. The other builds of libssl don't include it.

### Mozilla certificate data

`mozilla-certs.pem` (in each app's `vitals-app/assets/`; the PS3 installs it as `cacert.pem`) is the curl project's PEM conversion of Mozilla's CA data (Mozilla NSS `certdata.txt`), under the Mozilla Public License 2.0 (`licenses/Mozilla-MPL-2.0.txt`). Its upstream header is kept unchanged. Source: <https://curl.se/ca/cacert.pem>. The snapshot's date, URL and SHA-256 are recorded in each app's `certificate-sources.json`.

## PS Vita

### curl

Every app statically links libcurl (currently 8.17.0), built from the unmodified official release archive from `curl.se` under the curl license (`licenses/curl-LICENSE.txt`). Source: <https://github.com/curl/curl/releases>. The build, the same for all of them (`shared/curl`), disables unused protocols, compression and default CA discovery, and uses Mbed TLS (above).

### zlib

`libhttp.suprx` (psv/vitals-http) statically links zlib from VitaSDK, for gzip bodies, and so does the Vita's app, to read its modules' compressed headers (zlib 1.3.2 in the validated build). Its license text is `licenses/zlib-LICENSE.txt`.

### Sony material

The Sony certificate bundle (`sony-certs.pem`) and the Sony system module shipped in `psv/vitals-app/assets/` (`compat.suprx`) are Sony material, and so is `psv/vitals-app/assets/lssl.suprx`, Sony's libssl, kept in the repository as the reference vitals-ssl was written from and no longer shipped. They are not covered by any of the licenses above. When merging certificates, the app keeps the selected certificates and removes duplicates; it does not import the console's existing trust store.

## PSP

### pspdev

The modules and the app are built with [pspdev](https://github.com/pspdev/pspdev)'s toolchain, in vitals' `nyirsh/vitals-psp-sdk` Docker image. Everything they link statically from it is under these licenses:

- PSPSDK's start-up code and system library stubs, under PSPSDK's BSD license (`licenses/PSPSDK-LICENSE.txt`).
- The app's text is drawn with FreeType (2.11.0 in the validated build), under the FreeType License (`licenses/FreeType-FTL.txt`). Portions of this software are copyright © 2021 The FreeType Project (www.freetype.org). All rights reserved.
- FreeType's libpng (1.6.53), under the libpng license (`licenses/libpng-LICENSE.txt`), bzip2 (1.1.0), under its BSD-style license (`licenses/bzip2-LICENSE.txt`), and zlib (1.3.1), under the zlib license (`licenses/zlib-LICENSE.txt`).

### Sony material

The Sony certificate bundle shipped in `psp/vitals-app/assets/` (`sony-certs.pem`, the PSP's `flash0:/data/cert/CA_LIST.cer` from firmware 6.61, byte for byte) is Sony material, not covered by any of the licenses above.

## PlayStation 3

### PS3DK

The modules are built with PS3DK (RPCS3's PS3 SDK), which [vitals-ps3-sdk](https://github.com/nyirsh/vitals-ps3-sdk) fetches and builds into the `nyirsh/vitals-ps3-sdk` image, with vitals' patch to its prx-gen; none of it is in the repository or the modules beyond what follows. [ps3/cmake/vitals-prx.ld](ps3/cmake/vitals-prx.ld) is derived from PS3DK's `lv2-prx.ld`, under PS3DK's MIT license (`licenses/PS3DK-LICENSE.txt`).

### Function names

The names in `ps3/tools/names/` come from RPCS3's module tables (GPL-2.0); they are the names of Sony's API, not RPCS3's code, and only the repository's tools use them.

### Sony material

No Sony module or certificate is in the repository or the PS3 app; the tools read the decrypted modules from outside it, and the PS3's own certificates stay on the console.
