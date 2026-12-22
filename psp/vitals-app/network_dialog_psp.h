#ifndef VITALS_PSP_NETWORK_DIALOG_H
#define VITALS_PSP_NETWORK_DIALOG_H

/* Sony's network connection dialog, as games show it: the user picks one of Network Settings'
 * connections and watches it connect. It's drawn by the graphics chip, so it has the screen to itself
 * until it closes, when the app's last frame comes back. On the thread that draws the app, with the
 * network's modules and stack started */

typedef enum {
	/* It closed: the PSP is connected, or the user went back or saw why it couldn't be */
	NETWORK_DIALOG_CLOSED,
	/* It couldn't be shown */
	NETWORK_DIALOG_UNAVAILABLE,
} NetworkDialogResult;

NetworkDialogResult network_dialog_run(void);

#endif
