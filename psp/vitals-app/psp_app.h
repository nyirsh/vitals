#ifndef VITALS_PSP_APP_H
#define VITALS_PSP_APP_H

/* Where the app was started from (argv[0], its EBOOT.PBP): its documents are next to it */
void psp_app_set_source(const char *eboot);

/* The app's last frame shown again, after something else had the screen (platform_psp.c) */
void psp_screen_restore(void);

#include "console.h"

/* Update certificates (install_psp.c) */
int vitals_install_update_certificates(VitalsNote note);

#endif
