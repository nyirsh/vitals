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
| PlayStation 3 | [ps3/](ps3/) | firmware 4.92 or 4.93 CEX, Cobra CFW (Evilnat's) | games and apps (the XMB, with PSN and the browser, keeps Sony's) |
| PSP | [psp/](psp/) | firmware 6.61, ARK-5 | games (the XMB, with the browser and the Store, keeps Sony's) |

Each folder's README covers installing, using and building that console's vitals.

## Downloads

The releases pages on [GitHub](https://github.com/nyirsh/vitals/releases) and
[GitLab](https://gitlab.com/nyirsh/vitals/-/releases) have the Vita's `psv-vitals-app.vpk` and the PS3's
`ps3-vitals-app.pkg`.

vitals lives on [GitLab](https://gitlab.com/nyirsh/vitals), which builds and publishes every
release; the [GitHub](https://github.com/nyirsh/vitals) repository mirrors it, releases included.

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
