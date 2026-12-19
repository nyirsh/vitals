#ifndef VITALS_PSP_PATHS_H
#define VITALS_PSP_PATHS_H

/* Where vitals keeps its files on the PSP, next to its modules in ms0:/vitals (the boot
 * plugin's and libhttp's logs are there too): the app's reports, its log, the Options'
 * flags and what an install writes */
#define VITALS_DIRECTORY "ms0:/vitals"
#define VITALS_REPORTS_DIRECTORY VITALS_DIRECTORY "/reports"
#define VITALS_LOGS_DIRECTORY VITALS_DIRECTORY "/logs"
#define VITALS_FLAGS_DIRECTORY VITALS_DIRECTORY "/flags"
#define VITALS_APP_LOG VITALS_LOGS_DIRECTORY "/vitals-app.log"
/* The Mozilla CA bundle the app's own downloads would trust, next to its EBOOT.PBP. Not shipped yet:
 * without it the new-release check doesn't start the network */
#define VITALS_APP_CA_BUNDLE "mozilla-certs.pem"
#define VITALS_REDIRECTS VITALS_DIRECTORY "/redirects.txt"
#define VITALS_DNS VITALS_DIRECTORY "/dns.txt"
#define VITALS_INSTALLED VITALS_DIRECTORY "/installed.txt"
/* The modules an install puts in place (vitals-boot swaps libhttp for VITALS_LIBHTTP) */
#define VITALS_BOOT_PLUGIN VITALS_DIRECTORY "/vitals_boot.prx"
#define VITALS_LIBHTTP VITALS_DIRECTORY "/libhttp.prx"

#endif
