#ifndef VITALS_PSP_PATHS_H
#define VITALS_PSP_PATHS_H

/* The card's paths: an app started from the PSP Go's built-in storage uses the same ones on ef0:
 * (storage_psp.h), which is how they're shown then */
const char *psp_shown_path(const char *path);
#define VITALS_SHOWN_PATH(path) psp_shown_path(path)

/* Where vitals keeps its files on the PSP, next to its modules in ms0:/vitals (the boot
 * plugin's and libhttp's logs are there too): the app's reports, its log, the Options'
 * flags and what an install writes */
#define VITALS_DIRECTORY "ms0:/vitals"
#define VITALS_REPORTS_DIRECTORY VITALS_DIRECTORY "/reports"
#define VITALS_LOGS_DIRECTORY VITALS_DIRECTORY "/logs"
#define VITALS_FLAGS_DIRECTORY VITALS_DIRECTORY "/flags"
/* The Options' switches: each .off leaves Sony's part, or turns vitals' off, from the next start
 * (vitals-boot reads tls.off and http.off as it starts, libhttp redirects.off, the DNS rules dns.off,
 * libssl the resumption ones) */
#define VITALS_TLS_OFF VITALS_FLAGS_DIRECTORY "/tls.off"
#define VITALS_HTTP_OFF VITALS_FLAGS_DIRECTORY "/http.off"
#define VITALS_REDIRECTS_OFF VITALS_FLAGS_DIRECTORY "/redirects.off"
#define VITALS_DNS_OFF VITALS_FLAGS_DIRECTORY "/dns.off"
/* libssl's session resumption: Fast or Off, Safe with neither (vitals-ssl reads them at sceSslInit) */
#define VITALS_RESUMPTION_FAST VITALS_FLAGS_DIRECTORY "/resumption.fast"
#define VITALS_RESUMPTION_OFF VITALS_FLAGS_DIRECTORY "/resumption.off"
#define VITALS_APP_LOG VITALS_LOGS_DIRECTORY "/vitals-app.log"
/* The Mozilla CA bundle the app's own downloads would trust, next to its EBOOT.PBP. Not shipped yet:
 * without it the new-release check doesn't start the network */
#define VITALS_APP_CA_BUNDLE VITALS_APP_INSTALL_FOLDER "/mozilla-certs.pem"
#define VITALS_REDIRECTS VITALS_DIRECTORY "/redirects.txt"
#define VITALS_DNS VITALS_DIRECTORY "/dns.txt"
#define VITALS_INSTALLED VITALS_DIRECTORY "/installed.txt"
/* The modules an install puts in place: the boot plugin (in ARK's PLUGINS.TXT), which swaps Sony's
 * libssl and libhttp for VITALS_LIBSSL and VITALS_LIBHTTP and loads VITALS_DNS_MODULE for the DNS
 * rules */
#define VITALS_BOOT_PLUGIN VITALS_DIRECTORY "/vitals_boot.prx"
#define VITALS_DNS_MODULE VITALS_DIRECTORY "/vitals_dns.prx"
#define VITALS_LIBSSL VITALS_DIRECTORY "/libssl.prx"
#define VITALS_LIBHTTP VITALS_DIRECTORY "/libhttp.prx"
#define VITALS_BOOT_LOG VITALS_DIRECTORY "/boot.txt"
/* libssl's CA store (vitals-ssl/src/platform_psp.c): Sony's list, Mozilla's without Sony's
 * certificates, then the user's custom-certs.pem in VITALS_DIRECTORY */
#define VITALS_SYSTEM_DIRECTORY VITALS_DIRECTORY "/system"
#define VITALS_SONY_CERTS VITALS_SYSTEM_DIRECTORY "/sony-certs.pem"
#define VITALS_BUNDLE VITALS_SYSTEM_DIRECTORY "/mozilla-certs.pem"
/* ARK's plugin list, and the copy of it an install or uninstall keeps when it changes it */
#define VITALS_PLUGINS_TXT "ms0:/SEPLUGINS/PLUGINS.TXT"
/* The list as it was before vitals last changed it, next to it, so it outlasts an uninstall; where
 * earlier builds kept it, in system/, which an install or uninstall deletes */
#define VITALS_PLUGINS_TXT_BACKUP "ms0:/SEPLUGINS/PLUGINS.TXT.vitals.bak"
#define VITALS_OLD_PLUGINS_TXT_BACKUP VITALS_SYSTEM_DIRECTORY "/PLUGINS.TXT.bak"
/* Where the app keeps what it installs, in its own folder (install_psp.c) */
#define VITALS_APP_INSTALL_FOLDER "install"

#endif
