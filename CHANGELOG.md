# Changelog

## 2.9

- (Vita) vitals now supports every retail firmware from 3.60 to 3.74

## 2.8

- (PS3) Games that bring their own list of Sony's CAs, such as LittleBigPlanet, also trust the console's other certificate authorities (Let's Encrypt's ISRG Root X1 among them), so they can reach community servers over HTTPS

## 2.7

- (Vita) The browser's TLS now works inside the console's own browser module, so vitals no longer installs a replacement for it

## 2.6

- (PSP) Brought vitals to the PSP (firmware 6.61 with ARK-5), for games and the XMB's Internet Browser
- (PSP) On a PSP Go, vitals can also be installed on the built-in storage: it goes where its app is started from. Not tested on a PSP Go yet
- (PSP, Vita, PS3) New Options choice, Key exchange: Post-quantum also offers X25519MLKEM768, TLS 1.3's post-quantum hybrid key exchange, which keeps connections safe from future quantum computers at the cost of larger handshakes. Classic, the default, works as before
- (PSP, Vita, PS3) New Options choice, Crypto: Full installs libssl with every algorithm Mbed TLS has, built for speed, using more memory. Lite, the default, is the smaller build as before
- (Vita, PS3) A server that a URL rewrite in redirects.txt sends requests to gets at least 30 seconds to answer, as one from a host redirect already did
- (RPCS3, Vita3K) The Windows installers know which version is installed again, so their menu offers Uninstall and Update

## 2.5

- (Vita) The upload part of the Wi-Fi connection test in Settings works again

## 2.4

- (PS3) The XMB is now also using vitals modules
- (PS3) The app has a new options switch, XMB: turns vitals' TLS and HTTP for the XMB itself on or off
- (PS3) If a boot doesn't end properly, the next one leaves the XMB on Sony's TLS and HTTP
- (Vita, PS3) vitals' SSL library is smaller and takes less memory, with no slower connections

## 2.3

- (Vita) HTTP and HTTPS requests run on a thread with enough stack when the game's own thread is short of it, instead of crashing
- (Vita) Connections are kept open and reused between requests
- (Vita) Faster https connections
- (Vita) Installing vitals removes iTLS from config.txt wherever it was moved, not only from its own block
- (PS3) Faster https connections
- (PS3) Better libhttp matching
- (PS3) A connection kept open for reuse is closed when the game changes the certificates it trusts or its SSL callback
- (Vita3K) A game that closes its network and opens it again keeps working
- (Vita, PS3) Faster repeat connections to the same server: TLS sessions are resumed, which skips checking the server's certificates again, and certificate signatures already checked aren't checked twice
- (vitals-app) New Options switch, Resumption: Safe (the default) resumes only TLS 1.3 sessions, with a fresh key exchange, as browsers do; Fast also resumes TLS 1.2 sessions and TLS 1.3 ones without a key exchange, quicker but without forward secrecy for the resumed connection; Off resumes none

## 2.2

- (Vita, PS3) redirects.txt can rewrite whole URLs: scheme, host, port and path, for a whole host or only some of its paths. Moving plain HTTP to HTTPS works in games that already use HTTPS
- (Vita3K) Installers for Windows, macOS and Linux
- (PS3) Support for firmware 4.92 CEX Cobra

## 2.1

- (PS3) Brought vitals to PS3 too with the same functionalities, except that the XMB is not yet supported
- (RPCS3) Installers for Windows, macOS and Linux
- (vitals-app) Improved app UI, added DNS redirection tests too
- (vitals-app) Added options, you can now disable specific functions on the fly
- (Vita) All vitals files are moved to ux0:data/vitals/system: not writing to vs0 anymore makes it safer

## 2.0

- (Vita) Sony's SSL library has been replaced by vitals own full rewrite
- (Vita) Vitals's HTTP library now uses the SSL library just like any other Vita's module would do and it has been stripped of MBed TLS entirely
- (Vita) Updated MBed TLS to version 4.2.0 thanks to devnoname120's patches

## 1.6

- (Vita) Added support for http proxies

## 1.5

- (Vita) Sony's HTTP library has been replaced by vitals own full rewrite
- (Vita) Redirected hosts get a higher timeout, in case community servers are slow to answer
- (Vita) Added DNS resolution redirection
- (Vita) Added the ability to change User-Agent
- (Vita) Removed reauth for it is now redundant, the PlayStation Store works with vitals' own HTTP library too!
- (Vita) Fixed an issue with the browser that allowed websites with a bad certificate to load in case after a refresh
- (Vita) The connection test now checks certificates against badssl.com
- (Vita) Apps and games now use the proxy set in the network settings, as they do without vitals

## 1.4

- (Vita) Added this very same changelog!
- (Vita) The installer finds vitals in config.txt wherever you moved its line under \*KERNEL, and no longer adds it a second time
- (Vita) Uninstalling removes vitals' line from config.txt wherever it is, not only from its own block
- (Vita) When installing, reinstalling or updating, it is now possible to choose where to place the line in config.txt
- (Vita) The app now shows when the certificates were last updated
- (Vita) The connection test saves its log only when you press START
- (Vita) UI improvements

## 1.3

- (Vita) Added support for Firmware 3.60
- (Vita) The app shows which version of vitals is installed, and if updates are available
- (Vita) Debug output can be switched between Off, Basic and Full from the menu
- (Vita) You can add your own certificates in ux0:data/vitals/custom-certs.pem to be trusted, even if self-signed
- (Vita) The connection test now also checks every host on the redirect list
- (Vita) Fixed a second run of the connection test failing
- (Vita) Overall UI improved

## 1.2

- (Vita) Fixed a crash with Adrenaline

## 1.1

- (Vita) Fixed games being unable to read the redirect list from inside their sandbox
- (Vita) The PSN sign-in redirect now follows the same redirect list as everything else, so it can be changed if Sony's servers move again

## 1.0

- (Vita) First release
