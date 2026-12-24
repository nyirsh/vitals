![vitals](vitals-app/sce_sys/icon0.png)

# vitals - TLS Toolkit

Modern TLS (1.2 and 1.3) for the PS Vita browser, apps and games that use Sony's `sceHttp` APIs.  
It started as a derivation of `tls_fixer` by [devnoname120](https://github.com/devnoname120), it grew enough to become its own full project. ([more info](#why-a-separate-project))

The Vita's own TLS stack (RSA BSAFE, 2014) can no longer connect to many current servers. vitals gives apps and games rewrites of Sony's HTTP and SSL libraries, the SSL one on [Mbed TLS](https://www.trustedfirmware.org/projects/mbed-tls/), gives the browser that same SSL library in place of its own TLS, and installs an up-to-date certificate store. Apps keep calling the same HTTP functions, so they work unchanged.

> [!TIP]
> **If it's not broken, don't fix it**
> Please please please don't install this only because it's the shiny new thing and it has "security" in it. If you're happy with how your system is working and have no uses for the new functionalities that this project offer, DO NOT move away from iTLS, there's no reason to do so. Seriously.

> [!CAUTION]
> **Use `vitals` at your own risk.** It is provided as is, without any warranty, and I am not responsible for any damage, data loss or bricked console that may result from using it. While I personally tested this on two different systems of mine, I simply can't promise it will work on every single possible configuration out there.  
> You alone are responsible for your system, its maintenance and what's installed on it.
>
> `vitals` is a kernel plugin: it modifies files on your Vita's system partition (`vs0:`) and your taiHEN configuration (`ur0:tai/config.txt`), and it changes how the system and your games connect to the internet. A bug, an interrupted installation or a conflict with another plugin could keep apps, the browser or the whole system from working properly.
>
> Before installing:
>
> - back up your Vita, including `ur0:tai/config.txt`
> - make sure you know how to start your Vita without plugins and how to recover it if something goes wrong
> - only install it on firmware 3.60 or 3.65, the only firmwares it is built and tested for

## Installation

You need a hacked PS Vita on **firmware 3.60 or 3.65** with taiHEN. Supporting only these two versions keeps things a lot simpler; 3.65 is what [Vita Hacks Guide](https://vita.hacks.guide/) recommends, so if you're on another version and want to use this software, please follow their guides and update. On any other firmware the installation simply won't start.

- Download `psv-vitals-app.vpk` from the releases page on [GitHub](https://github.com/nyirsh/vitals/releases) or [GitLab](https://gitlab.com/nyirsh/vitals/-/releases)
- Transfer it to your vita and install it (`VitaShell` can do both)
- Launch `vitals`, select **Install** and press **Cross**  
  _This installs everything: the browser plugin, the system plugin and the certificates. The certificates are also downloaded from the internet, so there's no need to update them -- yet_
- When it's done, press **START** to reboot the Vita (or **Circle** to reboot later): `vitals` starts at the next boot

`vitals` is listed first in the first `*KERNEL` section of `ur0:tai/config.txt`, so it loads before your other kernel plugins. Its kernel plugin is `ur0:tai/vitals.skprx`; its other modules and its certificate store are in `ux0:data/vitals/system/`, next to your lists: Sony's list from firmware 3.74 as Sony ships it (`sony-certs.pem`), and the Mozilla certificates that list lacks (`mozilla-certs.pem`, which **Update certificates** rewrites). The system's own certificate store on `vs0:` is left as it is. Updating from a version that kept the modules on `vs0:` moves them, and puts back the system's certificate store as it was before `vitals` (`CA_LIST.cer_old`), even if you had edited it.

Once `vitals` is installed, from the same application you'll be able to:

- **Installation**: **Update** (when the installed version differs), **Reinstall** and **Uninstall** share this item, and **Left** and **Right** pick one
  - **Update** or **Reinstall** installs this version over the existing one, to update `vitals` or repair an installation
  - **Uninstall** removes all of `vitals` files and configurations
- **Update certificates**: it just downloads the latest Mozilla certificates and rebuilds the certificate store, without touching the plugins, use it from time to time to keep the store current. Each certificate is read with Mbed TLS, as vitals-ssl reads the store, and one it can't read is left out; when the download fails, the store stays as it was. Installing uses the certificates the app carries when it can't download them. The date next to it is when they were last updated, in red once they're more than three months old
- **Options**: turns TLS, HTTP and the DNS rules on or off, as on the PS3, picks how TLS sessions are resumed, libssl's build and the debug output (see below); **START** applies them and reboots the Vita. Each is a file in `ux0:data/vitals/flags/` (`tls.off`, `http.off`, `redirects.off`, `dns.off`), there while that part is off, which the kernel plugin reads, and `resumption.fast` or `resumption.off`:
  - **TLS** Off: apps, games and the browser get Sony's TLS (and its old certificates); `vitals`' HTTP library stays, doing its TLS on Sony's as Sony's HTTP library does, so the host redirects and the User-Agent suffix still apply
  - **HTTP**: **On** is `vitals`' HTTP library with the host redirects; **Redirects off** (orange) keeps the library but doesn't apply `redirects.txt` (`redirects.off`); **Off** is Sony's HTTP library, still on `vitals`' TLS, so no host redirects or User-Agent suffix (`http.off`). The redirects are the HTTP library's, so they go with it
  - **DNS rules** Off: `dns.txt` isn't applied
  - **Resumption**: a second connection to a server resumes the first's TLS session, which skips checking its certificates again (the game's own check still runs). **Safe**, the default, resumes TLS 1.3 sessions only, each with a fresh key exchange, as browsers do; **Fast** (orange, `resumption.fast`) also resumes TLS 1.2 sessions (those with the extended master secret) and lets a TLS 1.3 server skip the key exchange. Quicker, but a connection resumed that way is only as secret as the session it came from. Most TLS 1.3 servers don't allow skipping the key exchange, so Fast mostly helps TLS 1.2 servers; **Off** (red, `resumption.off`) resumes nothing, every handshake a full one
  - **Crypto**: **Lite**, the default, is the smaller Mbed TLS build, with what consoles need; **Full** has every algorithm Mbed TLS has, built for speed, and uses more memory (`crypto.full`)
  - **Key exchange**: **Classic**, the default, works as before; **Post-quantum** also offers X25519MLKEM768, TLS 1.3's post-quantum hybrid key exchange, first, at the cost of larger handshakes (`crypto.pq`). The app carries libssl in all four combinations at every debug level (`app0:libssl[-full][-pq].suprx`, `app0:debug/<level>/…`) and installs the chosen one; installing, reinstalling and updating keep the choice
- **Test connections**: is `vitals` installed correctly and running just fine?
- **Changelog** and **Credits**

Before installing, the app removes the plugins known to conflict with vitals. Uninstalling vitals does not reinstall them:

- **iTLS-Enso:** its plugin hooks the same module loader as `vitals`, so the two cannot run together. The app removes its plugin, its taiHEN entry and its modules. iTLS's backup of Sony's original certificates is kept, and `vitals` restores it when you uninstall
- **reAuth:** its PSN redirect is built into `vitals`, and both take over the same `libhttp` loads. The app removes every `reAuth.skprx` line from `ur0:tai/config.txt`, wherever the file was placed, and deletes the plugin and `ur0:data/reAuth/`
- **tls_fixer** the plugin and its config entry are removed

## What it covers

- **Browser:** a dedicated provider takes over TLS inside the browser's networking library (`ScePsp2Compat`/libcurl), on `vitals-ssl`, which the kernel plugin loads into the browser's process
- **Apps, games and the shell:** `vitals-http`, Sony's HTTP library written from scratch, with its TLS from `vitals-ssl` (Sony's SSL library rewritten on `Mbed TLS` 4.2), replaces `SceLibHttp` in every process that loads it. Apps keep calling the normal `sceHttp`/`sceHttps` APIs: if an app loads its own CA certificates (`sceHttpsLoadCert`), they are trusted in addition to the system store. This way, games that pinpoint a certificate that are redirected to community servers, such as Sound Shapes, can sign in via https!
- **PSN sign-in and the Store:** PSN sign-in moved from `native.np.ac.playstation.net` to `native-vita.np.ac.playstation.net`. The starter [host redirects](#host-redirects) list sends the old host to the new one, and `vitals-http` applies it in the shell and in every app, as [reAuth](https://github.com/psv-plugins-archive/reAuth) did

TLS 1.0 and 1.1 are deliberately disabled.

## What's new compared to tls_fixer

- **Sony's HTTP library, rewritten.** `tls_fixer` kept Sony's libhttp, giving each app a private copy of it and of libssl, and injected a provider into it to swap the TLS underneath. `vitals` replaces the whole library with `vitals-http`, written from scratch, and libssl with `vitals-ssl`, written from scratch on `Mbed TLS` 4.2, under the same functions and NIDs, so apps and games work unchanged. It's loaded shared, as Sony's is, in every process, the system shell and the PlayStation Store included, with nothing injected or hooked. How it works is in [docs/vitals-http.md](docs/vitals-http.md)
- **Much less heap memory taken.** `tls_fixer` reserved a fixed 2 MiB heap inside every app that uses sceHttp, which is a lot on a console where games have little memory to spare. vitals-http reserves 64 KiB, and only once a process makes its first HTTPS connection; the TLS itself is in the pool the app gives libssl, as with Sony's: apps and system processes that never use HTTPS reserve nothing. That alone fixes most of the out-of-memory crashes.
- **Certificates are looked up on demand.** `tls_fixer` parsed the whole certificate store into memory when each app started. `vitals` only builds a small index at start-up and reads a root certificate from the file when a handshake actually needs it. Apps and the browser start faster, and the parsed store no longer takes memory.
- **Games with their own certificates work.** When an app loaded its own CA certificates, `tls_fixer` sent all of that app's new connections back to Sony's old TLS stack, which fails against current servers. `vitals` keeps its modern TLS and trusts the app's certificates in addition to the system store. This is what lets games redirected to community servers, such as Sound Shapes, sign in via https instead of http.
- **A simpler kernel plugin**, modeled on `iTLS-Enso` module redirection, with the experimental, diagnostic and multi-firmware code removed. It targets firmware 3.60 and 3.65 only.
- **Host redirects for servers:** a simple list lets you redirect connections for a given host to a new one (see [Host redirects](#host-redirects))
- **Custom DNS resolutions:** you can set up how some host names are resolved, or even block them, especially useful for games that use UDP (see [DNS rules](#dns-rules))
- **Custom User-Agent:** one line in a file replaces the `libhttp/3.74 (PS Vita)` part every app and game sends after its own User-Agent (see [User-Agent](#user-agent)). The browser keeps its own
- **PSN sign-in redirect built in:** the shell and the Store are sent to the new PSN sign-in host, without a separate reAuth installation, saving even more memory.
- **Easier to build and maintain:** refactored code, pinned and hash-verified `Mbed TLS` and curl downloads, a Makefile per component, `make update-certs` to refresh the bundled certificates, and `make test` to allow easy automated sanity checks.

## Host redirects

Games whose official servers are gone can be sent to a community server by listing the old and new host names in `ux0:data/vitals/redirects.txt`, one pair per line:

```
# old host                          new host
soundshapes.psvita.online.scea.com  sound.ture.fish
```

Installing `vitals` also creates the file with instructions and examples: it is never overwritten, and uninstalling leaves it in place. Changes apply the next time a game starts.

Every app and game that uses Sony's HTTP library, as well as the system shell, then connects to the new host. It applies to connections made by host name or by URL; the scheme, port, path and query are kept, and the certificate is checked against the new name.

The app's **Test connections** requests each old host as a game would, and passes it only when `vitals`' HTTP library says the request went to the new host and that host answered with a valid certificate. With HTTP on **Redirects off** they're not tested.

For now, only up to a maximum of 32 hosts can be redirected (trying to be cautious with memory usage and performance), maybe one day after more careful testing the restriction will be lifted. Malformed host names are also ignored.

### Rewriting URLs

The same file can rewrite whole URLs, when a host alone isn't enough: a server that moved to another port or path, or plain HTTP that should go over HTTPS. One line per rule, the first URL as the game asks for it and the second where it should go:

```
# scheme://host[:port][/path]                                  scheme://host[:port][/path]
http://lbp2ps3.online.scea.com:10060/LITTLEBIGPLANETPS3_XML    http://lbp.lbpbonsai.com/lbp
http://api.game.example/v1                                     https://api.game.example
https://old.game.example:10061                                 http://new.game.example  downgrade
```

- A request matches when its scheme, host and port are the first URL's (the port is the scheme's own, 80 or 443, unless the line gives one) and its path starts with the first URL's path where a path segment ends: `/v1` matches `/v1`, `/v1/x` and `/v1?x`, not `/v10`. Without a path, every path of that host matches. The longest match wins.
- It then goes to the second URL's scheme, host and port (again the scheme's own unless given). When the second URL has a path, it takes the place of the matched part: the first line sends `.../LITTLEBIGPLANETPS3_XML/login` to `http://lbp.lbpbonsai.com/lbp/login`. Without one, the path is kept as it is. The query is always kept, and the certificate, for https, is checked against the new host.
- Going from http to https only works in games that already use HTTPS themselves (they have set up Sony's TLS library, which it needs), and only while **TLS** is **On**, as Sony's TLS is too old for most servers worth going to. Otherwise that rule is skipped and the request goes out as written.
- Going from https to http sends what the game meant to protect (a sign-in ticket, say) unencrypted, so the line has to say `downgrade` at its end; without it the line is ignored.

Rules apply before the host pairs above, and to the redirects a game follows too; a relative redirect from a rewritten request resolves against where it went. Up to 32 such lines are read. With HTTP on **Redirects off** the file isn't read, so nothing is rewritten. Only requests made through Sony's HTTP library can be rewritten: a game's own network code, or an HTTP library built into it, is out of reach.

## DNS rules

`redirects.txt` is for the HTTP library only. For every other lookup (a game's own UDP or TCP connections, and the other system libraries), put rules in `ux0:data/vitals/dns.txt`, one `host target` pair per line, where the target is another host name, an IPv4 address, or `block`:

```
# host                      target
old.server.example          new.server.example
game.server.example         203.0.113.5
telemetry.example           block
block.this                  0.0.0.0
```

The kernel plugin watches the DNS queries every process sends. For a host name target it asks for that name instead and answers with its addresses under the original name; for an address it answers with that address; for `block` it answers that the name doesn't exist. Installing `vitals` creates the file with these instructions, commented out; it is never overwritten, and uninstalling leaves it in place. Changes apply to new lookups within a few seconds, and an answer already given may stay cached for up to 5 minutes.

The app still connects by the original name, so an HTTPS server must have a certificate for that name (apps using the HTTP library are better served by `redirects.txt`, which also checks the certificate against the new name). Only names are covered, not addresses a game has written in, and only IPv4 (A) lookups.

## User-Agent

Every request carries the app's own User-Agent followed by `libhttp/3.74 (PS Vita)`, as the latest firmware's library sends. To send something else in place of that last part, put it on a line of `ux0:data/vitals/useragent.txt`:

```
# replaces "libhttp/3.74 (PS Vita)"
libhttp/3.74 (PS Vita) MyFork/1.0
```

The first line that isn't empty or a `#` comment is used, trimmed, up to 127 printable ASCII characters; a line with anything else is ignored. Apps that set their own whole User-Agent keep it. Changes apply the next time an app starts.

## Custom certificates

To trust your own servers, for example a community server with a self-signed certificate, put their certificates in `ux0:data/vitals/custom-certs.pem`, one or more PEM blocks (`-----BEGIN CERTIFICATE-----` … `-----END CERTIFICATE-----`). Comments and anything that isn't a certificate are ignored.

The file is optional. `vitals` reads it as it is, after Sony's and Mozilla's certificates, each time an app or the browser starts, so an edit applies to the next app you open: there's nothing to update. A mistake in the file is skipped without affecting the rest of the store, and uninstalling leaves the file in place.

A server's self-signed certificate is trusted as itself, exactly as it appears in the file, whether or not it's marked as a certificate authority. For a server whose certificate was issued by a certificate authority of your own, add that authority's certificate instead. To make a self-signed certificate:

```
openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -keyout server.key -out server.crt \
    -subj "/CN=my.server.example" -addext "subjectAltName=DNS:my.server.example"
```

The certificate must also name the host apps connect to: combined with [host redirects](#host-redirects), that's the redirect's new host.

> [!caution]
> Every certificate in this file is trusted by every app, game and the browser. A server's own self-signed certificate is harmless, but adding someone else's certificate authority lets them impersonate any website on your console. Only add certificates you created yourself or fully trust.

## Connection test

**Test connections** in the app checks what an ordinary app experiences, using only Sony's HTTP and network APIs, and you can run it even without `vitals` being installed:

- TLS 1.0–1.3 checks against BrowserLeaks (with `vitals`, TLS 1.0 and 1.1 show as blocked, which is intended)
- the negotiated cipher and handshake details, from the BrowserLeaks TLS report
- certificate checks against [badssl.com](https://badssl.com): 5 hosts that must load (valid certificate, SHA-256, ECDSA P-256, RSA 2048, TLS 1.2 only) and 7 that must be refused (expired, wrong host name, self-signed, untrusted root, RC4, 3DES, DH 512). A refusal only counts when the host was reachable, so being offline shows as inconclusive, never as a pass
- every host in your [host redirects](#host-redirects), requested by its old name: it passes when the rule's new host answered, with any HTTP status. vitals-http says which host that was, so one too old to say shows the redirects as "Couldn't test (outdated vitals)"
- every rule in your `dns.txt`, its host looked up through `sceNetResolver` as a game would, so the kernel plugin sees the query: a `block` rule passes when the name doesn't exist, an address when it's the answer, and a host name when the answer is among the target's own addresses. While `flags/dns.off` is there the rules aren't tested
- whether vitals-http is loaded in the app

A request that times out is tried again, up to 3 times in all, since slow servers say nothing about TLS. Square goes through the detail pages: cipher suites, request details, handshake details, certificate checks, host redirects and DNS rules. Press START after a run to save its report to `ux0:data/vitals/reports/` as text, with every result (installing moves the reports earlier versions saved in `ux0:data/vitals/` there). The test works on any firmware and changes nothing on the console.

## Repository layout

| Folder               | Contents                                                                                                                                                                                                    |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `vitals-app/`        | the `vitals` app (`VITALS001`)                                                                                                                                                                              |
| `vitals-boot/`       | the kernel plugin (`vitals.skprx`) loaded at boot: points Sony's libssl and libhttp at vitals', puts the browser provider in the browser, and reads vitals' lists and certificate store for other processes |
| `vitals-dns/`        | the DNS rules (`dns.txt`), built into the kernel plugin rather than a plugin of their own: they rewrite every process's DNS queries                                                                         |
| `vitals-http/`       | Sony's HTTP library written from scratch (`libhttp.suprx`), with its TLS from `vitals-ssl`                                                                                                                  |
| `vitals-ssl/`        | Sony's SSL library written from scratch (`libssl.suprx`), installed as the system's libssl, which vitals-http imports; with the Mbed TLS build (`crypto/`)                                                  |
| `vitals-browser/`    | the browser's TLS provider (`vitals.suprx`), on `vitals-ssl`                                                                                                                                                |
| `common/`            | what those share: vitals' headers (`include/vitals`), its core library (`src/`) and the user-mode runtime the modules link without a C library (`runtime/`)                                                 |
| `docs/`              | [helping support another firmware](docs/testing-other-firmware.md), how apps' HTTP ([vitals-http.md](docs/vitals-http.md)), the browser's TLS ([browser.md](docs/browser.md)) and Sony's SSL library ([libssl.md](docs/libssl.md)) go through vitals                            |
| `dependencies.cmake` | pinned versions and SHA-256 hashes of `Mbed TLS` and `curl`                                                                                                                                                 |

The parts match the PS3's (`../ps3`): its `vitals-boot`, `vitals-dns`, `vitals-http`, `vitals-ssl`, `vitals-app` and `common`, with `vitals-browser` the Vita's own.

## Why a separate project

`vitals` started as a mashup of my URL redirector project and devnoname120's `tls_fixer`, and owes `tls_fixer` the idea and the first hard parts: running Mbed TLS where Sony's TLS was, the browser provider and the injection. Since then the HTTP side has been rewritten from scratch (`vitals-http`), and it's a separate project instead of a fork because the two have grown apart in ways that can't be merged back in either direction:

- **Different memory design.** `tls_fixer` gives every app its own private copy of Sony's HTTP and SSL libraries, which costs a game about 440 KiB on top of the provider. `vitals` keeps the SSL library shared and handles the certificates games load at the HTTP level instead, so games that were running out of memory (like Sound Shapes) now fit. The comments left in the code and in the specs made me feel like it was a deliberate choice from devnoname120 I was going against.
- **Different scope.** `tls_fixer` supports several firmware versions, and keeps experimental, diagnostic and self-disarming code for testing on hardware. `vitals` targets firmware 3.60 and 3.65 only, with that code removed and a simpler kernel plugin modeled on `iTLS-Enso`.
- **Features that don't exist upstream:** `vitals-http` in place of Sony's HTTP library, the configurable host redirects, the DNS rules, the custom User-Agent, the built-in PSN sign-in redirect, the redirect list read through the kernel for sandboxed games, and a single app for installing, updating certificates and testing.
- **They replace each other.** Both take over the same system modules and use different install paths, so only one can be installed at a time. The `vitals` installer removes `tls_fixer` for that reason.

Merging would mean asking `tls_fixer` to give up its multi-firmware and goals, or `vitals` to bring back what it removed. Keeping them apart lets each follow its own direction.

Seriously tho, devnoname120 is a legend and you'll find out that, out of respect and admiration for what was accomplished, I kept my name out of any visible part of the code or UIs.

## Building

The first build downloads the pinned `Mbed TLS` and `curl` releases, so it needs internet access. With [VitaSDK](https://vitasdk.org) installed and `VITASDK` set, everything is built with it, natively. Without it, everything is built in VitaSDK's Docker image, pinned to one dated build (`vitasdk/vitasdk:2026.08-20261224`, the Makefile's `IMAGE`, which `../vita3k/Makefile` and `../.gitlab-ci.yml` name too), as the PS3's builds are in theirs, so all you need is Docker:

```sh
make
```

This produces `build/vitals-app/vitals-app.vpk`. Everything is built under `build/`. `make NATIVE=0` builds in the image even with VitaSDK installed, as CI and releases do, since a local SDK's libraries can be older or newer than the image's. On a Mac the native build is several times faster, as the image's tools are x86-64 and run under Rosetta. A `build/` folder serves one of the two, since CMake's caches keep their side's tools: building with the other stops and says so, and deleting `build/` (or `make BUILD_DIR=...`) switches. Docker pulls the image the first time, and `make IMAGE=...` builds with another tag. Builds use every core; `JOBS=N` limits them.

The app's own TLS, for its downloads and its certificate checks, is the Mbed TLS vitals-ssl builds, as on the PS3; its curl is built with it (`../shared/curl`).

Each component folder has its own Makefile, which runs with VitaSDK or inside the image; `make plugin`, `ssl`, `http`, `browser` or `app` (with `DEBUG=N`) build one with what it links, by the same names as the PS3's; the root Makefile only calls them. `vitals-app/` builds `vitals-boot/`, `vitals-ssl/`, `vitals-http/` and `vitals-browser/` first, because the vpk bundles them. `vitals-dns/` is built as part of `vitals-boot/`, and `common/` as part of each module that uses it.

Available build options:

| Option         | Default                  | Effect                                                                                                                                                                                       |
| -------------- | ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `CRYPTO`       | `LITE`                   | sets both below: `LITE` is `CIPHERS=LITE OPTIMIZE=SIZE`, `FULL` is `CIPHERS=FULL OPTIMIZE=SPEED`, the build as it was before ([shared/mbedtls/crypto.mk](../shared/mbedtls/crypto.mk)) |
| `CIPHERS`      | `LITE`                   | `LITE` leaves out of `vitals-ssl` and the app's Mbed TLS the crypto no console client needs (ARIA, Camellia, CCM, RIPEMD-160, SHA-3, finite-field Diffie-Hellman, rare curves and more: [shared/mbedtls/psa_lite_config.h](../shared/mbedtls/psa_lite_config.h)); `FULL` keeps Mbed TLS's full set |
| `PQ`           | `OFF`                    | `ON` builds TLS 1.3's post-quantum key exchange (X25519MLKEM768, offered first) into `vitals-ssl`, on either `CRYPTO`. The app's `make` builds every `CRYPTO` and `PQ` of `vitals-ssl` whatever these say, each in its own folder (`build/vitals-ssl[-full][-pq][-debugN]`), as the Options choose between them |
| `OPTIMIZE`     | `SIZE`                   | `SIZE` builds the crypto with `-Os` but for its hot paths (big numbers, elliptic curves, RSA, AES and GCM, SHA-1 and SHA-2), kept at `-O2`; `SPEED` builds it all at `-O2`. `vitals-ssl` loaded: 187 KB with the defaults, 196 KB at `SPEED`, 245 KB with `CRYPTO=FULL` |
| `TLS_HEAP_KIB` | `64`                     | memory (KiB) `vitals-http` keeps for TLS state, in a process's first https use                                                                                                                |
| `USER_AGENT`   | `libhttp/3.74 (PS Vita)` | what `vitals-http` puts after each app's own User-Agent, unless `useragent.txt` gives another; up to 127 printable ASCII characters, without quotes, backslashes, backticks, `#`, `$` or `;` |

Debug output levels, for `vitals-http` and the browser provider (every line starts with its component's name and the milliseconds since boot, the same on both consoles: `vitals-boot:`, `vitals-dns:`, `vitals-http:` for apps and games, `vitals-ssl:`, `vitals-browser:` for the browser, and `vitals-app:`; [shared/include/vitals/log.h](../shared/include/vitals/log.h)):

- **Off (0):** nothing, the default
- **Basic (1):** just the calls: start-up, the app's `sceHttp` calls with their results and the host they go to, each handshake's result, and any failure. The kernel plugin also logs every DNS query a process sends (`vitals-dns: query …`), after the reboot that switching debug output asks for
- **Full (2):** everything in Basic, plus the details: every step of every connection (certificates, retries, locks, sockets, memory), and each request's whole URL, headers and body as they are, PSN's sign-in, cookies and tokens included: keep a Full log to yourself. This produces a lot of output and slows connections down, use it only to investigate a problem

The app has its own log at the same levels, which follows **Logs** too: the debug console, or `ux0:data/vitals/logs/vitals-app.log`, started afresh each time the app opens.

Every build includes all three levels; choose one on the console in the app's **Options**, where **START** applies it and reboots the Vita. While it isn't Off, **Logs** picks where the lines go: **Network** (the default) leaves them on the debug console, for a network logger such as [catlog](https://github.com/isage/catlog), and **File** writes them to `ux0:data/vitals/logs/vitals.log`, keeping the previous boot's as `vitals.log.old`, through the kernel plugin (`vitals-boot/log_file.c`), as games can't open that folder themselves; `make fetch` brings both back. As on the PS3, the app records the release it installed in `ux0:data/vitals/system/installed.txt` and the level as a marker, `ux0:data/vitals/flags/debug.1` for Basic or `debug.2` for Full (none for Off), which installing, reinstalling and updating keep. To build a single component at a level, run `make -C vitals-browser DEBUG=2` (each level has its own `build/` folder).

### Working with a Vita

[tools/vita_comms.py](tools/vita_comms.py) talks to the Vita over VitaShell's FTP server (**SELECT** in VitaShell starts it). Put the Vita's address in the repository's `.env` first (`cp ../.env.example ../.env` from `psv/`, then set `VITA_HOST`; the PS3's address goes there too), or pass it as `make status VITA_HOST=...`.

- `make upload-app`: builds the app and puts `vitals-app-<VERSION>.vpk` in `ux0:data/vitals/`, for VitaShell to install
- `make log`, `make app-log`: print `vitals.log` or `vitals-app.log` and keep a copy in `../fetched/psv/`
- `make fetch`: brings the logs (`vitals.log`, its previous boot's and `vitals-app.log`), the app's test reports and BrowserLeaks dumps, the crash dumps (`psp2core-*`) and any SceWebKit dumps into `../fetched/psv/`, leaving them on the Vita. The reports can hold PSN details, so they stay in `fetched/`, which isn't committed
- `make status`: `config.txt`, vitals' plugin and modules, the certificate store, your lists and the logs, as they are on the Vita

Installing, uninstalling and switching the debug output stay the app's, with the reboot they need: installing and uninstalling also write `vs0:` (removing what earlier versions put there, and putting the system's certificate store back), which the app mounts for writing.

### Updating `Mbed TLS` or `curl`

Both are pinned in [dependencies.cmake](dependencies.cmake). Change the version and the SHA-256 together, where the SHA-256 is that of the new release archive (`sha256sum` of the downloaded file).  
The next build downloads and verifies it. `vitals-ssl`, which does the TLS of apps, games and the browser, builds it ([vitals-ssl/crypto](vitals-ssl/crypto/)) with four patches, which must still apply to the new release; one of them puts back the client side of TLS 1.2's RSA key exchange, which Mbed TLS 4 removed and PSN sign-in needs, so check a new release against it with care.

### Updating the bundled certificates

The installer downloads the latest certificates and checks them against this bundled copy; if the download fails, it uses the bundled copy instead. Refreshing it keeps that fallback current:

```sh
make update-certs
```

This downloads `https://curl.se/ca/cacert.pem`, checks it against the SHA-256 curl publishes next to it, rebuilds `certs.cer` (the store as `vitals` reads it, without your own certificates) with the app's own store filter and updates `certificate-sources.json`. The Mozilla bundle and its manifest are in `shared/assets/`, used by both consoles' apps, and `certs.cer` in `vitals-app/assets/`.

### Tests

```sh
make test
```

This runs every component's host tests (`make -C <folder> test` runs one component's). Each component keeps its tests in its own `tests/` folder, and any helper scripts its build uses in `tools/`:

- `vitals-boot/tests/`: the kernel plugin's routing, injection and module checks, and the DNS rules (`vitals-dns/tests/`), against mocks of the Vita kernel, and the build check that keeps floating-point instructions out of it
- `vitals-browser/tests/`: the browser provider's real TLS handshakes over loopback, memory use, the Makefile's settings, and a build with debug output on, so every log line compiles
- `common/tests/`: the core library (certificate checks, paths, the host redirect list's parser, firmware identities), the CA store's scanner and the user-mode runtime
- `vitals-http/tests/`: the HTTP library against a local HTTP and HTTPS server: requests, keep-alive, bodies, redirects, cookies, Basic and Digest auth, HTTPS (including client certificates and the console's TLS profile), non-blocking calls, host redirects and the User-Agent
- `vitals-ssl/tests/`: the SSL library's connection and certificate functions, called as Sony's libhttp calls them, against a local TLS server: reading and writing, close_notify and dropped sockets, timeouts, certificate and host name checks, the error codes, and a verify callback that checks a CA's chain through the certificate functions and the CA store
- `vitals-app/tests/`: install, reinstall and uninstall on a console mapped onto a temporary folder (including removing `iTLS-Enso`, `tls_fixer` and `reAuth`, and `config.txt` surviving a failed write), the install options, `config.txt` editing, the certificate update (`../shared/app/tests/test_ca_update.c`) and `make update-certs`, the new-release check's download on the app's curl and Mbed TLS, and how the connection test runs and judges its checks

The burst (`tests/http-burst/`, `make http-burst`) isn't a host test: it's a Vita app that makes many HTTPS requests at once through SceHttp and SceSsl, to time vitals' libraries and find where they run out of memory or connections. `tools/http_burst.sh vita3k` runs it in Vita3K with vitals installed there for the run (`make -C ../vita3k` first); `tools/http_burst.sh vita` runs it on the Vita, where it's installed once (`tests/http-burst/burst.py vita upload build/http-burst/vitals-burst.vpk`, then VitaShell) and started by hand from its bubble; `tools/http_burst.sh vita sony` runs it against Sony's libraries (`burst.py vita sony on` first, `off` after). The script's header has the settings for more threads and smaller pools.

The loopback TLS and most browser tests place memory at fixed low addresses, as the Vita's 32-bit pointers need, which only Linux allows; elsewhere they are left out (on macOS, run `make test` inside Docker to include them).

Each normal build also checks that the kernel plugin contains no floating-point instructions.

> [!WARNING]
> **The kernel plugin must never use floating-point or vector (VFP/NEON) instructions.** `vitals.skprx` runs inside the Vita's kernel, which does not save or restore the floating-point registers around kernel code. If the plugin used them, it could silently corrupt the math of whatever app it interrupted, or even crash the whole system, including at boot.
>
> The compiler can add these instructions on its own, as a speed-up for copying or clearing memory, even when the code never uses decimal numbers. Two safeguards keep them out:
>
> - the plugin is compiled with `-mgeneral-regs-only`, so the compiler never uses those registers;
> - every build disassembles the finished plugin and fails if any such instruction appears (`kernel register check: no decoded FP/SIMD instructions`).
>
> Don't remove either one. If the check fails, find out which code produced the instruction rather than disabling the check. DO NOT install a new build on your system without running this test first. Out of all of the tests available, this is probably the most important one and I can't stress this concept enough.
>
> `vitals-http` and the browser provider are not affected: they run inside an app's own process, where these registers are saved normally.

## Credits

**`vitals` started from [tls_fixer](https://github.com/devnoname120/vita_tls_fixer) by devnoname120, and the idea is his:** giving the Vita modern TLS by running `Mbed TLS` where Sony's old TLS stack used to be. vitals has since become a project of its own: Sony's HTTP library is now rewritten from scratch as `vitals-http` instead of having its TLS swapped, and the DNS rules, host redirects and User-Agent are new. What `vitals` still carries from `tls_fixer` is the browser's TLS provider, the kernel plugin's injection, the certificate merging/updating, the original connection test applet and the patch that puts TLS 1.2's RSA key exchange back into Mbed TLS 4 (`../shared/mbedtls/rsa-client.patch`).

**Thanks to SKGleba for the [iTLS-Enso](https://github.com/SKGleba/iTLS-Enso) plugin!** His work updating the Vita's certificates is the foundation of `vitals`, along with his original installer and module-redirection code. Existing author notices are preserved in the source.

**Thanks to Reiko Asakura for [reAuth](https://github.com/psv-plugins-archive/reAuth)!** Its PSN sign-in redirect is what the starter redirect list does.

Also special thanks to Team Molecule, for all of the and love they poured into the PS Vita, and to everyone who works on [VitaSDK](https://vitasdk.org) and its packages, which every part of `vitals` is built with.

## License

All contributions to vitals are released under the [Zero-Clause BSD license](../LICENSE) (0BSD): you can use, copy, modify and distribute them for any purpose, with or without credit.

Some parts keep their own terms:

- **Code from tls_fixer** by devnoname120: the parts of vitals that come from [tls_fixer](https://github.com/devnoname120/vita_tls_fixer) (listed in [Credits](#credits)) are published there without a license. That code remains devnoname120's; the 0BSD license covers it only if he agrees to it. `vitals-http` is not among them.
- **Code from iTLS-Enso** by SKGleba: `vitals-boot/main.c` (module redirection) and `vitals-app/install.c` (the install and uninstall operations) are derived from [iTLS-Enso](https://github.com/SKGleba/iTLS-Enso), which is published without a license. Its code remains SKGleba's ("All Rights Reserved"); the 0BSD license does not cover the original iTLS-Enso code.
- **Third-party libraries and data:** under their own licenses, listed in [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
- **Sony material:** the Sony modules and certificate bundle in `vitals-app/assets/` are not covered by any license.
