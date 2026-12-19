/* The Vita's file calls that shared code written for it uses (psv/vitals-ssl/src/ca_index.c), as
 * the PSP's: the same calls under the same names, the flags renamed */
#ifndef VITALS_PSP_COMPAT_FCNTL_H
#define VITALS_PSP_COMPAT_FCNTL_H
#include <pspiofilemgr.h>
#define SCE_O_RDONLY PSP_O_RDONLY
#define SCE_SEEK_SET PSP_SEEK_SET
#endif
