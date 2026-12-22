#ifndef VITALS_PSP_PLUGINS_TXT_H
#define VITALS_PSP_PLUGINS_TXT_H

#include <stddef.h>

/* ARK's plugin list, ms0:/SEPLUGINS/PLUGINS.TXT: one "<when>, <path>, on|off" line per plugin, <when>
 * game, vsh, pops or always. Plain C on the text, so the host tests run it as it is (tests/) */

#define PLUGINS_TXT_ADDED 1   /* the line was put in, or turned on */
#define PLUGINS_TXT_REMOVED 2 /* lines naming path were taken out */
#define PLUGINS_TXT_SAME 0    /* the list already said so: nothing to write */

/* text (length bytes, or NULL for no list) with path's lines (compared without case, spaces around
 * each field ignored) taken out, then, with add, "game, <path>, on" and "vsh, <path>, on" at the
 * end, in the list's own line breaks: in games and in the XMB. Other plugins' lines, blank lines and
 * comments stay as they are. Into out (capacity bytes; length + 2 * strlen(path) + 32 is always
 * enough): one of PLUGINS_TXT_*, with *out_length, or -1 when out is too small. A list whose lines
 * for path are already just those two, on, in any order, is PLUGINS_TXT_SAME */
int plugins_txt_edit(const char *text, size_t length, const char *path, int add, char *out, size_t capacity,
                     size_t *out_length);

/* 1 when text has a line for path that's on in games */
int plugins_txt_lists(const char *text, size_t length, const char *path);

#endif
