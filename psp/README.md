# vitals for PSP

vitals' modern TLS for the PSP: Sony's libssl and libhttp rewritten, the TLS on Mbed TLS 4.2, so
games get TLS 1.2 and 1.3 instead of the console's TLS 1.0, with an up-to-date certificate store,
host redirects and DNS rules. Games keep calling the same functions, so they work unchanged.

It runs on firmware 6.61 with ARK-5, and is tested on a PSP-1000. It covers games and the XMB's
Internet Browser ([In the XMB](#in-the-xmb)).

## Installation

1. Copy the app's folder, `vitals`, to `ms0:/PSP/GAME/`.
2. Start **vitals** from the XMB's Game menu and choose **Install**.
3. Restart the PSP. vitals is used from then on, in games and in the XMB.

Install puts everything in `ms0:/vitals/` and adds two lines to ARK's plugin list,
`ms0:/SEPLUGINS/PLUGINS.TXT`, one for games and one for the XMB:

```
game, ms0:/vitals/vitals_boot.prx, on
vsh, ms0:/vitals/vitals_boot.prx, on
```

Before it changes the list, it saves it as it was in `ms0:/SEPLUGINS/PLUGINS.TXT.vitals.bak`. The
other lines are left as they are.

### On a PSP Go

vitals goes on the storage its app is started from. To use the Go's built-in storage, copy the app's
folder to `ef0:/PSP/GAME/` instead: everything in this document that's under `ms0:/` is then under
`ef0:/`, ARK's plugin list included. From a memory card it works as on the other PSPs.

Keep it on one of the two. When vitals is already on the other storage, Install changes nothing and
says so: uninstall it there first, with the app copied to that storage.

This is untested: vitals hasn't been run on a PSP Go yet.

### In the XMB

With the `vsh` line, the XMB's Internet Browser gets vitals' TLS and HTTP, with the same
certificates, host redirects and DNS rules as games. The browser is the part of the XMB tested with
it, on a PSP-1000. To give the XMB Sony's libraries back and keep vitals in games, set the `vsh`
line to `off` and restart the PSP: Reinstall turns it on again.

**Uninstall** takes both lines out again and deletes vitals' modules, certificates and logs. It
leaves your `redirects.txt`, `dns.txt`, `custom-certs.pem`, the Options' switches and the
connection test's reports, and keeps the list's backup.

## How it works

ARK loads `vitals_boot.prx` as each game starts. Whenever the firmware asks for
`flash0:/kd/libssl.prx` or `libhttp.prx`, the plugin opens vitals' copy in `ms0:/vitals/` instead,
so nothing in flash is changed. If vitals' file isn't there, Sony's loads as before.

The system loads these libraries into a block of memory sized for Sony's. vitals' libhttp fits
Sony's block, and so does its libssl with Lite crypto (either key exchange, at any debug level), so
games keep all the memory they had. With Full crypto libssl is larger, and the plugin grows the
block for it.

`vitals_dns.prx` applies the DNS rules to every lookup a game makes.

## Options

| Switch | States | What it does |
|---|---|---|
| TLS | On, Off | Off loads Sony's libssl. vitals' libhttp then does its TLS through Sony's, checking certificates against Sony's list, as Sony's libhttp does. |
| HTTP | On, Redirects off, Off | Redirects off keeps vitals' libhttp without the host redirects. Off loads Sony's libhttp, on vitals' TLS. |
| DNS rules | On, Off | Off leaves lookups as the network answers them. |
| Resumption | Safe, Fast, Off | How a game picks up an earlier TLS session with a server, as on the other consoles. |
| Crypto | Lite, Full | Mbed TLS's crypto in libssl: Lite (the default) has what games need; Full has all of it, built for speed. Only Lite fits Sony's block: Full is larger, and the plugin grows the block for it. Changing it puts that libssl in place. |
| Key exchange | Classic, Post-quantum | Post-quantum also offers TLS 1.3's X25519MLKEM768, first: safe from future quantum computers, with bigger handshakes. Classic (the default) leaves it out. Changing it puts that libssl in place. |
| Debug output | Off, Basic, Full | How much vitals logs. Changing it puts that level's builds in place. |

Each switch is a file in `ms0:/vitals/flags/`, read as a game starts: a change applies from the next
game. The app's own test reads them as it starts, so restart the app after a change.

Sony's TLS is TLS 1.0, which most servers no longer accept, and Sony's libhttp trusts only the
certificates in the PSP's flash, which predate nearly all of today's. So TLS Off or HTTP Off reach
few servers: they're for comparisons, or for a game whose server still accepts them.

## Certificates

vitals' store is two files in `ms0:/vitals/system/`: `sony-certs.pem`, the certificates in the
PSP's flash, and `mozilla-certs.pem`, Mozilla's, without the ones Sony's list already has.

**Update certificates** in the app downloads the latest bundle from curl's site, checks it, and
replaces `mozilla-certs.pem`. Nothing changes if any step fails. The app downloads with its own curl
and Mbed TLS, trusting only the bundle it carries, so it works whatever the PSP's libraries are. The
menu shows when the certificates were last updated, in red once that's more than three months ago.

For your own servers, put their certificates in `ms0:/vitals/custom-certs.pem`, as on the Vita
([Custom certificates](../psv/README.md#custom-certificates)).

## Host redirects and DNS rules

`ms0:/vitals/redirects.txt` sends a game's requests for one host to another, and
`ms0:/vitals/dns.txt` answers lookups for a host with another host or an address. Both work as on
the Vita ([Host redirects](../psv/README.md#host-redirects), [DNS rules](../psv/README.md#dns-rules)).
Install adds an example of each, which it never overwrites.

## The app

- **Install**, **Reinstall** or **Uninstall**: Reinstall puts the app's modules and certificates in
  place again, keeping your lists and switches.
- **Update certificates**.
- **Options**.
- **Test connections**: what a game sees through the system's libhttp, saved as a report in
  `ms0:/vitals/reports/`.
- **Changelog** and **Credits**.

The app opens Sony's connection dialog as it starts, as games do: pick a connection, and the check for
a new release, the test and Update certificates all use it. Press Circle to go to the menu without
one: the app then doesn't look for a new release, and the test and Update certificates ask again.

## Logs

With Debug output at Basic or Full, vitals writes:

- `ms0:/vitals/boot.txt`: what the boot plugin replaced, as each game starts.
- `ms0:/vitals/logs/vitals-ssl.log` and `vitals-http.log`: libssl and libhttp.
- `ms0:/vitals/logs/vitals-app.log`: the app.

Off writes none of them.

## Layout

| Folder | What's in it |
|---|---|
| `vitals-boot/` | The kernel plugin ARK loads: it swaps in vitals' libssl and libhttp, and applies the DNS rules. |
| `vitals-dns/` | The DNS rules' engine, loaded by the boot plugin. |
| `vitals-ssl/` | libssl: the Vita's vitals-ssl under Sony's PSP functions, and the Mbed TLS build (`crypto/`), which the app's curl uses too. |
| `vitals-http/` | libhttp, with the host redirects, and its TLS on vitals' libssl or Sony's. |
| `vitals-app/` | The app: the shared app (`../shared/app`) over the PSP's glue, the installer and the connection test. |
| `common/` | What the modules share: their memory pool and logging, and the Makefiles' PRX link (`prx.mk`) and header tracking (`deps.mk`). |
| `tools/` | The build's scripts: staging what the app installs. |
| `docs/` | Notes on Sony's libraries. |

## Building

Everything builds in a Docker image of pspdev's toolchain with what the build adds,
[nyirsh/vitals-psp-sdk](https://hub.docker.com/r/nyirsh/vitals-psp-sdk) on Docker Hub (also
`ghcr.io/nyirsh/vitals-psp-sdk`), for arm64 and amd64, so it runs natively on Apple silicon too.
The build is pinned to the image of one pspdev release (`pspdev-v20261203`, the Makefile's `IMAGE`),
which `../.gitlab-ci.yml` names too. Docker pulls it the first time it's needed:

```
make        # the modules and the app, into build/
make test   # the host tests
make pull   # the pinned image again, if it was republished
make clean
```

`build/vitals/` is the app's folder, ready for `ms0:/PSP/GAME/`, with what it installs in
`install/`. libssl and libhttp are built at every debug level: `build/` has the release builds,
`build/debug/1/` and `build/debug/2/` the others.

libssl is also built in each of its crypto variants, every one at every debug level, on its own
Mbed TLS (`build/mbedtls`, `build/mbedtls-pq`, `build/mbedtls-full`, `build/mbedtls-full-pq`), and
the app carries all 12 so the Options can switch between them:

| Variant | Mbed TLS | Files |
|---|---|---|
| (default) | `CRYPTO=LITE`, `PQ=OFF` | `libssl.prx`, `libssl-debug1.prx`, `libssl-debug2.prx` |
| `pq` | `CRYPTO=LITE`, `PQ=ON` | `libssl-pq.prx`, `libssl-pq-debug1.prx`, `libssl-pq-debug2.prx` |
| `full` | `CRYPTO=FULL`, `PQ=OFF` | `libssl-full.prx`, `libssl-full-debug1.prx`, `libssl-full-debug2.prx` |
| `full-pq` | `CRYPTO=FULL`, `PQ=ON` | `libssl-full-pq.prx`, `libssl-full-pq-debug1.prx`, `libssl-full-pq-debug2.prx` |

`CRYPTO=LITE` is `CIPHERS=LITE OPTIMIZE=SIZE` (the PSP's LITE also leaves out P-521 and
some options no game or server needs: `vitals-ssl/crypto/psa_lite_config.h`), `FULL` is
`CIPHERS=FULL OPTIMIZE=SPEED`, as on the other consoles; `PQ=ON` builds in X25519MLKEM768. The
`CRYPTO=LITE` builds fit Sony's block (0x44000 bytes); the plugin grows it for the others. `build/` and `build/debug/` have the default's;
`build/variants/<variant>/` the others'. libhttp doesn't link Mbed TLS, so it has only its three
debug builds. The app's own curl is on the default's Mbed TLS.

## License

As the rest of vitals: [LICENSE](../LICENSE), with what's under other licenses in
[THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
