#ifndef VITALS_KERNEL_LOADER_H
#define VITALS_KERNEL_LOADER_H

#include <psp2kern/types.h>

#ifdef __cplusplus
extern "C" {
#endif

int vitals_kernel_loader_init(void);
void vitals_kernel_loader_destroy(void);
int vitals_kernel_browser_loader_ready(void);
/* The provider at provider_path (VITALS_BROWSER_PROVIDER_BOOT_PATH, the only one taken) into pid,
 * whose browser engine (Sony's ScePsp2Compat) is compat_modid */
int vitals_kernel_inject_browser_for_pid(SceUID pid, SceUID compat_modid, const char *provider_path);
/* main.c: libssl loaded into pid and started as the system loads it for an app (shared, with
 * vitals' in place of Sony's): its module ID, or the loader's error; *started and *status are the
 * start's */
SceUID vitals_kernel_load_system_libssl(SceUID pid, int *started, int *status);

#ifdef __cplusplus
}
#endif

#endif
