#ifndef VITALS_XMB_IN_PLACE_H
#define VITALS_XMB_IN_PLACE_H

#include <stdint.h>

/* vitals' libssl and libhttp in the XMB's own code, over its libhttp and SSL-C (xmb_in_place.c),
 * from the image vitals-xmb/tools/xmb_image.py makes (VITALS_XMB_IMAGE). The caller has checked the
 * XMB is 4.93's and hasn't started its SSL or libhttp. dry: everything but the writing, each step
 * logged, and what it would write checksummed for vitals-xmb/tools/xmb_dry_run.py; the memory it
 * took given back. One of xmb.h's states */
int vitals_xmb_in_place(int dry);

/* xmb-in-place.pending (vitals_paths.h): found at a start, the last write never got the XMB to its
 * menu; it becomes xmb-tls.off (logged) and this answers 1. Cleared once the menu is up */
int vitals_xmb_pending_found(void);
void vitals_xmb_pending_cleared(void);

/* xmb.c's, for it: the XMB's memory written (lv2's debug write, else PS3MAPI), 0 when it took */
int vitals_xmb_write_code(uint32_t address, const void *data, uint32_t size);
/* 1 while the XMB hasn't started its SSL or its libhttp */
int vitals_xmb_unstarted(void);

#endif
