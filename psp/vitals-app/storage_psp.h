#ifndef VITALS_PSP_APP_STORAGE_H
#define VITALS_PSP_APP_STORAGE_H

/* The storage the app works on: the one it was started from, the memory card (ms0:) or the PSP Go's
 * built-in storage (ef0:), where an install puts vitals and adds it to ARK's list. vitals_paths.h
 * has the card's paths: what opens one goes through psp_path (files_psp.c does, for the shared app),
 * and what shows one through VITALS_SHOWN_PATH or psp_storage_line */

#include "vitals/storage.h"

/* Room for any of the app's paths */
#define PSP_PATH_MAX 192

/* From the app's EBOOT.PBP (argv[0]), before anything else */
void psp_storage_start(const char *eboot);
/* path, or in buffer the built-in storage's */
const char *psp_path(const char *path, char buffer[PSP_PATH_MAX]);
/* The same in place, for a line that names some */
void psp_storage_line(char *line);
/* "the memory card (ms0:)" when vitals' boot plugin is on the storage the app isn't on, else NULL */
const char *psp_storage_other_install(void);

#endif
