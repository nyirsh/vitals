![vitals](psv/vitals-app/sce_sys/icon0.png)

# vitals - TLS Toolkit

Modern TLS (1.2 and 1.3), HTTP and DNS for consoles whose own TLS can no longer reach today's
servers: vitals replaces Sony's SSL and HTTP libraries with its own rewrites, the SSL one on
[Mbed TLS](https://www.trustedfirmware.org/projects/mbed-tls/), adds an up-to-date certificate
store, and lets you redirect hosts and DNS lookups to community servers. Games and apps keep calling
the same functions, so they work unchanged.

| Console | Folder | Runs on | What it covers |
|---|---|---|---|
| PS Vita | [psv/](psv/) | firmware 3.60 or 3.65, taiHEN | the browser, apps and games |
| PlayStation 3 | [ps3/](ps3/) | firmware 4.92 or 4.93 CEX, Cobra CFW (Evilnat's) | games, apps and, with the XMB option, the XMB itself |
| PSP | [psp/](psp/) | firmware 6.61, ARK-5 | games and the XMB's Internet Browser |

Each folder's README covers installing, using and building that console's vitals.

## What you can do with it

Every console's vitals keeps your files in one folder, which installing never overwrites and
uninstalling leaves in place:

| Console | Folder |
|---|---|
| PS Vita | `ux0:data/vitals/` |
| PlayStation 3 | `/dev_hdd0/vitals/` |
| PSP | `ms0:/vitals/` |

### Modern TLS and an up-to-date certificate store

Once installed, games and apps that use Sony's HTTP and SSL libraries get TLS 1.2 and 1.3 and
today's certificates, with no change to the games themselves. TLS 1.0 and 1.1 are turned off.
**Update certificates** in the app downloads Mozilla's latest certificates (from curl's site) and
checks them before replacing the old ones; the menu shows the date of the last update, in red once
it's more than three months old.

### Host redirects: `redirects.txt`

Sends a game's requests for a host whose server is gone to a community server. One pair per line,
the old host then the new one:

```
# old host                          new host
soundshapes.psvita.online.scea.com  sound.ture.fish
```

A line can also rewrite a whole URL, when a host alone isn't enough (another port or path, or HTTP
to HTTPS): `http://old.example:10060/GAME_XML  http://new.example/game`. Only requests made through
Sony's HTTP library are redirected, and the certificate is checked against the new host. Changes
apply the next time a game starts. Up to 32 hosts and 32 URL rules. The full rules are in
[the Vita's README](psv/README.md#host-redirects).

### DNS rules: `dns.txt`

For everything that doesn't go through Sony's HTTP library (a game's own connections, other system
libraries): one `host target` pair per line, where the target is another host name, an IPv4
address, or `block`:

```
# host                      target
old.server.example          new.server.example
game.server.example         203.0.113.5
telemetry.example           block
```

The game still connects by the original name, so an HTTPS server must have a certificate for that
name: for games using Sony's HTTP library, `redirects.txt` is the better choice. On the Vita and the PSP
changes apply to new lookups within a few seconds; the PS3 reads the file at boot.
Details in [the Vita's README](psv/README.md#dns-rules). The DNS rules
don't apply in RPCS3 or Vita3K.

### Your own certificates: `custom-certs.pem`

To trust your own server, for example a community server with a self-signed certificate, put its
certificate (one or more PEM blocks) in `custom-certs.pem`. It's read as each game or app starts,
after Sony's and Mozilla's certificates, so there's nothing to update. The certificate must name
the host the game connects to: with a host redirect, that's the new host. How to make one is in
[the Vita's README](psv/README.md#custom-certificates).

> [!caution]
> Every certificate in this file is trusted by every game and app. Adding someone else's
> certificate authority lets them impersonate any website on your console: only add certificates
> you made yourself or fully trust.

### User-Agent: `useragent.txt` (Vita, PS3)

Replaces the part of every request's User-Agent that names Sony's library
(`libhttp/3.74 (PS Vita)`, `libhttp/4.9.3-000 (CellOS)`) with the first line of the file. Apps that
set their whole User-Agent themselves keep theirs.

### Options

The app's **Options** turn each part of vitals on or off. A change applies after the reboot the
app offers (on the PSP, from the next game).

| Option | Choices | What it does |
|---|---|---|
| TLS | On, Off | Off goes back to Sony's TLS library |
| Crypto | Lite, Full | Lite (the default) has what consoles need and is smaller; Full has every algorithm, built for speed, and takes more memory |
| Key exchange | Classic, Post-quantum | Post-quantum also offers TLS 1.3's X25519MLKEM768, safe from future quantum computers, with bigger handshakes |
| Resumption | Safe, Fast, Off | How a game picks up an earlier TLS session with a server: Safe (the default) as browsers do; Fast quicker but without forward secrecy for the resumed connection |
| HTTP | On, Redirects off, Off | Redirects off keeps vitals' HTTP without `redirects.txt`; Off goes back to Sony's |
| DNS rules | On, Off | Off leaves `dns.txt` unused |
| XMB (PS3) | On, Off | vitals' TLS and HTTP for the XMB itself |
| Debug output | Off, Basic, Full | Logs what vitals does, in `logs/`, for reporting problems. Leave it Off otherwise |

The SSL and HTTP sections show how much memory vitals' library takes against Sony's. Sony's TLS is
TLS 1.0 and trusts only the certificates in the console's firmware, so with TLS Off most servers
can't be reached: it's there for comparisons.

### Test connections

**Test connections** in the app checks what a game would see: which TLS versions work, the
negotiated cipher, certificate checks against [badssl.com](https://badssl.com) (good certificates
must load, bad ones must be refused), and every host redirect and DNS rule of yours. Press START
afterwards to save a report in `reports/`. It works with or without vitals installed, and changes
nothing.

## Downloads

The releases pages on [GitHub](https://github.com/nyirsh/vitals/releases) and
[GitLab](https://gitlab.com/nyirsh/vitals/-/releases) have the Vita's `psv-vitals-app.vpk`, the PS3's
`ps3-vitals-app.pkg` and the PSP's `psp-vitals-app.zip`. Unzip the PSP's and copy the whole `vitals`
folder to `ms0:/PSP/GAME/` (`ef0:/PSP/GAME/` for a PSP go's own storage): the app installs from the
files next to its `EBOOT.PBP`.

vitals lives on [GitLab](https://gitlab.com/nyirsh/vitals), which builds and publishes every
release; the [GitHub](https://github.com/nyirsh/vitals) repository mirrors it, releases included.

Nothing is released unless each console's default libssl and libhttp take less memory than Sony's.
After building a console, `python3 shared/tools/memory_check.py psv` (or `ps3`, `psp`) runs the same
check, and lists the other builds' memory too.

For the RPCS3 emulator, download the installer for your system. Each is a single file with vitals
inside it, and shows a menu like the app's: install, update or uninstall, update the certificates,
the options, the changelog and the credits. Close RPCS3 first; the PS3 firmware must already be
installed in it.

| System | File | Run it |
| --- | --- | --- |
| Windows | `rpcs3-windows-install.bat` | double-click it |
| macOS | `rpcs3-macos-install.sh` | `bash ~/Downloads/rpcs3-macos-install.sh` in Terminal |
| Linux | `rpcs3-linux-install.sh` | `bash ~/Downloads/rpcs3-linux-install.sh` |

It finds RPCS3's folder on its own (on Windows, the one `rpcs3.exe` is in, which it asks for when it
isn't next to it), puts vitals' libssl and libhttp in place of Sony's in RPCS3's `dev_flash`, and
keeps Sony's to put back when you uninstall. RPCS3's network must be on (Configuration, Network,
Network Status: Connected). The DNS rules don't apply in RPCS3: its own IP/Hosts switches do that.

For the Vita3K emulator, the same goes with `vita3k-windows-install.bat`, `vita3k-macos-install.sh`
and `vita3k-linux-install.sh`. They find Vita3K's folder (the one with `vs0` and `ux0`) from its
`config.yml`, and put a Vita3K build of vitals' libssl and libhttp in place of Sony's in its `vs0`,
keeping Sony's. The firmware must be installed in Vita3K, and its modules mode left on Automatic (or,
in Manual, with libssl and libhttp in the list). The DNS rules don't apply in Vita3K either: they
need vitals' kernel plugin, which Vita3K doesn't run.

## Layout

- `psv/`: the Vita's kernel plugin, libssl, libhttp, browser TLS provider and app, built in
  VitaSDK's Docker image (`make` in `psv/`).
- `ps3/`: the PS3's libssl, libhttp, boot plugin, DNS kernel plugin and app, built in the
  [vitals-ps3-sdk](https://gitlab.com/nyirsh/vitals-ps3-sdk) Docker image (`make` in `ps3/`).
- `psp/`: the PSP's boot plugin, DNS module, libssl, libhttp and app, built in vitals' pspdev Docker
  image (`make` in `psp/`).
- `rpcs3/`: the RPCS3 installers for Windows, macOS and Linux, one file each with the PS3 app's
  modules inside it (`make` in `rpcs3/`, which builds the PS3 app first).
- `vita3k/`: the Vita's libssl and libhttp built for Vita3K, which runs no kernel plugin (their
  plugin calls made in the modules, `src/user_calls.c`), and the Vita3K installers that carry them
  (`make` in `vita3k/`, in VitaSDK's Docker image as `psv/`).
- `shared/installer/`: what both emulators' installers share; `rpcs3/` and `vita3k/` each add an
  `emulator.sh` and `emulator.ps1` with only what that emulator needs.

`make` at the top builds both consoles, then the RPCS3 and Vita3K installers. Name one to work on just that console (`make ps3`, `make psv`, `make rpcs3`, `make vita3k`), and add a command to run it: `make clean` for all of them, `make ps3 clean` or `make psv test` for one. `make art` redraws every app's art, the PSP's included.

Both consoles share one version and one changelog, at the root: [VERSION](VERSION), which
[version.cmake](version.cmake) turns into each build's version numbers, and
[CHANGELOG.md](CHANGELOG.md), which both apps carry and show as it is. A change for one console
only starts with its name, `- (Vita) ...` or `- (PS3) ...`.

Code both consoles use is in `shared/`, once: Mbed TLS's version pin, patches and TLS options
(`mbedtls/`), the redirect list's parser, the CA store's scanner both libssls index with and the
Mozilla part of the store without Sony's certificates both apps write (`include/`, `src/`), DNS
messages (`dns/`), the apps' changelog and input code (`app/`), and the test TLS server and the
shared code's tests (`tests/`).

## License

vitals is under the Zero-Clause BSD license, [LICENSE](LICENSE). What's under other licenses, for both
consoles, is in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), with their texts in [licenses/](licenses/);
both apps' packages carry them.
