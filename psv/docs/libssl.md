# libssl in vitals

This document follows Sony's SSL library (`SceLibSsl`, `libssl.suprx`) through vitals. Its
companion is [browser.md](browser.md); apps and games use `vitals-http`, described in
[vitals-http.md](vitals-http.md).

In one paragraph: whenever a process loads libssl, vitals gives it [vitals-ssl](../vitals-ssl/),
Sony's library written from scratch on Mbed TLS, under Sony's own library and function NIDs. It is
left **shared** and never hooked. `vitals-http`, which replaces Sony's libhttp in every process,
does its TLS through this module as Sony's libhttp does through Sony's, in the pool the app gives
`sceSslInit`, with vitals' additions (the `VitalsSsl` library) for what Sony's libhttp reached into
libssl's structures for. Its import is weak, so processes that load libhttp without libssl
(Adrenaline's bubble booter and the browser's WebKit process do) still load it, and do no https,
as with Sony's. The browser's engine never loads libssl: the kernel plugin loads it into that
process, as the system loads it for an app, before the browser provider, whose TLS it does
([browser.md](browser.md)). Apps and system
code also call `sceSsl` directly (SceStoreBrowser and NpCommerce2 call `sceSslInit`, `sceSslTerm`
and its pool's stats; the NetCheck dialog does its own TLS).

## At a glance

| Module                   | File loaded                                                                        | Loaded when                   | Into                                                              | Shared or private | Until                                         |
| ------------------------ | ---------------------------------------------------------------------------------- | ----------------------------- | ----------------------------------------------------------------- | ----------------- | --------------------------------------------- |
| `SceLibSsl` (vitals-ssl) | `ux0:data/vitals/system/libssl.suprx`, in place of `vs0:sys/external/libssl.suprx` | a process loads Sony's libssl | every process that loads it, mapped once (at `0xE…` in your logs) | always **shared** | the last process using it unloads it or exits |

Nothing is injected after it, and nothing hooks it.

## 1. On disk

| File on the console                   | Comes from                                                                                                                                                                                                                                                     | Installed by                                                                                                            |
| ------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `ux0:data/vitals/system/libssl.suprx` | `app0:libssl<variant>.suprx` (`build/vitals-ssl<variant>/libssl.suprx`), or `app0:debug/<level>/libssl<variant>.suprx` for Debug output; `<variant>` is the Options' Crypto and Key exchange: none (Lite, Classic, the defaults), `-pq`, `-full` or `-full-pq` | `install_http_modules` and the Options' switch (`vitals_install_debug_modules`) in [install.c](../vitals-app/install.c) |

The app carries all 12 builds (4 cryptos, each at the 3 debug levels) and records the installed
crypto as markers next to the level's, `ux0:data/vitals/flags/crypto.full` and `crypto.pq` (neither
for the defaults), which installing, reinstalling and updating keep.

Sony's own `vs0:sys/external/libssl.suprx` is never modified; the replacement happens at load
time. Uninstalling removes vitals' copy with the HTTP modules.

## 2. Boot

The kernel plugin's hooks go in at boot, whatever is installed. vitals' libhttp and libssl are in
`ux0:data/vitals/system`, which may not be ready when the plugin starts (a plugin loaded after it maps
an SD2Vita's card), so they're looked for at each load of Sony's libhttp or libssl (`replace_iap` in
[vitals-boot/main.c](../vitals-boot/main.c)): the swap happens only when **both** are there, and
otherwise Sony's load. The Options' switches are looked for at the same loads
([switches.h](../common/include/vitals/switches.h)), each keeping one of Sony's: `tls.off`
libssl (and the browser keeps Sony's engine and TLS), under which vitals-http does its TLS as Sony's
libhttp does ([tls_sony.c](../vitals-http/src/tls_sony.c)); `http.off` libhttp, on vitals-ssl, which
has all Sony's libhttp uses. `dns.off`
empties the DNS rules at their next reread, and `redirects.off` makes `vitals_redirects_read` answer
as if `redirects.txt` were missing.

## 3. A process asks for libssl

Like every load, it reaches `load_for_pid_patched` ([main.c](../vitals-boot/main.c)):

1. **Path swap**: `vs0:sys/external/libssl.suprx` or `vs0:/sys/external/libssl.suprx` becomes
   `ux0:data/vitals/system/libssl.suprx`.
2. **Flags left alone**: the loader's shared mapping is kept, as for every replacement.
3. **The real load**: vitals-ssl is mapped in the **shared** region, one copy of its code for every
   process that uses it, each process with its own data.
4. **Nothing queued**: no injection follows a libssl load.

Its memory is the pool the process gives `sceSslInit`, as Sony's is, and the CA store it trusts is
three files read as one, in this order, each followed by a line break
([ca_store.h](../common/include/vitals/ca_store.h)):

| File                                       | What                                          | Written by                                |
| ------------------------------------------ | --------------------------------------------- | ----------------------------------------- |
| `ux0:data/vitals/system/sony-certs.pem`    | Sony's list from firmware 3.74, byte for byte | the installer, from the app's copy        |
| `ux0:data/vitals/system/mozilla-certs.pem` | the Mozilla certificates Sony's list lacks    | the installer and **Update certificates** |
| `ux0:data/vitals/custom-certs.pem`         | the user's own, optional                      | the user                                  |

No app or game may open `ux0:data` itself, so vitals-ssl reads the store through the kernel
plugin's system call `vitals_ca_read` ([redirects.c](../vitals-boot/redirects.c)), which copies a
piece of it from an offset into the caller's memory, at most 64 KiB at a time. It takes each file's
size at every call: Sony's must be there; the others add nothing when missing or empty. The store's
index skips what isn't a certificate, so a mistake in the user's file costs only that block. The
system's own `vs0:/data/external/cert/CA_LIST.cer` is left as it was.

A second connection to a server resumes the first's TLS session
([session_cache.h](../../shared/include/vitals/session_cache.h)): the sessions are kept in the
process's pool (a sixteenth of it at most, 32 KiB without one), 10 minutes at most, 2 a server and 8
in all, each under a key made of the host name and everything the check of the server depended on.
With each go the chain the server sent and what its check found, which a resumed connection gets
back; a game's verify callback runs again on that chain, the certificates' signatures remembered
([signature_memo.h](../../shared/include/vitals/signature_memo.h)) so that it costs little, and its
refusal ends the connection. Nothing is kept for a connection without a check, for PSN's sign-in
(the console's own ClientHello) or when the server asked for a client certificate. **Safe**, the
default, resumes TLS 1.3 sessions with a fresh key exchange only; the Options' **Fast**
(`ux0:data/vitals/flags/resumption.fast`) also allows TLS 1.3 without one and TLS 1.2 sessions with
the extended master secret, and **Off** (`resumption.off`) keeps nothing; vitals-ssl asks the kernel
plugin for these at `sceSslInit` (`vitals_tls_options`).

## 4. Never hooked

Nothing in vitals patches libssl. libssl's sizes and the offsets of Sony's certificate getters are
still kept in [sony_abi.h](../common/include/vitals/sony_abi.h), unused.

## 5. The end

libssl is unloaded when the last process using it unloads it or exits; `module_stop` ends what the
process left initialized.

## 6. Files

| File                                            | Role                            |
| ----------------------------------------------- | ------------------------------- |
| [vitals-ssl/](../vitals-ssl/)                   | the library                     |
| [vitals-boot/main.c](../vitals-boot/main.c)     | the path swap                   |
| [vitals-app/install.c](../vitals-app/install.c) | putting the file on the console |
