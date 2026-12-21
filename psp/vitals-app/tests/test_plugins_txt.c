/* plugins_txt.c on this machine: adding vitals-boot's line to ARK's PLUGINS.TXT and taking it out,
 * with the other plugins' lines, blank lines and line breaks left as they were */
#include "plugins_txt.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

#define BOOT "ms0:/vitals/vitals_boot.prx"

static char out[4096];
static size_t length;

static int edit(const char *text, int add)
{
	return plugins_txt_edit(text, text != NULL ? strlen(text) : 0, BOOT, add, out, sizeof(out), &length);
}

static void expect(const char *text, int add, int result, const char *wanted)
{
	int rc = edit(text, add);
	if (rc != result || length != strlen(wanted) || memcmp(out, wanted, length) != 0) {
		fprintf(stderr, "plugins_txt: from [%s] add=%d: %d [%.*s], wanted %d [%s]\n", text != NULL ? text : "(none)",
		        add, rc, (int)length, out, result, wanted);
		assert(0);
	}
}

int main(void)
{
	/* No list, an empty one, one without a final line break, CRLF lines */
	expect(NULL, 1, PLUGINS_TXT_ADDED, "game, " BOOT ", on\n");
	expect("", 1, PLUGINS_TXT_ADDED, "game, " BOOT ", on\n");
	expect("vsh, ms0:/a.prx, on", 1, PLUGINS_TXT_ADDED, "vsh, ms0:/a.prx, on\ngame, " BOOT ", on\n");
	expect("game, ms0:/a.prx, on\r\n\r\n", 1, PLUGINS_TXT_ADDED, "game, ms0:/a.prx, on\r\n\r\ngame, " BOOT ", on\r\n");
	/* Already there and on: nothing to write, whatever the case and spaces */
	expect("\ngame, ms0:/a.prx, on\n\ngame ,  MS0:/Vitals/vitals_boot.prx ,On\n", 1, PLUGINS_TXT_SAME,
	       "\ngame, ms0:/a.prx, on\n\ngame ,  MS0:/Vitals/vitals_boot.prx ,On\n");
	/* Off, under vsh, or twice: put back once, on, at the end */
	expect("game, " BOOT ", off\nvsh, ms0:/b.prx, on\n", 1, PLUGINS_TXT_ADDED,
	       "vsh, ms0:/b.prx, on\ngame, " BOOT ", on\n");
	expect("vsh, " BOOT ", on\ngame, " BOOT ", on\n", 1, PLUGINS_TXT_ADDED, "game, " BOOT ", on\n");
	/* Removing: only vitals' lines go */
	expect("game, ms0:/a.prx, on\n\ngame, " BOOT ", on\n\nvsh, ms0:/b.prx, on\n", 0, PLUGINS_TXT_REMOVED,
	       "game, ms0:/a.prx, on\n\n\nvsh, ms0:/b.prx, on\n");
	expect("game, ms0:/a.prx, on\n", 0, PLUGINS_TXT_SAME, "game, ms0:/a.prx, on\n");
	expect(NULL, 0, PLUGINS_TXT_SAME, "");
	/* Another plugin whose path only starts like vitals' stays */
	expect("game, " BOOT ".bak, on\n", 0, PLUGINS_TXT_SAME, "game, " BOOT ".bak, on\n");
	/* Lines that aren't plugins stay */
	expect("# mine\n" BOOT "\n", 1, PLUGINS_TXT_ADDED, "# mine\n" BOOT "\ngame, " BOOT ", on\n");
	/* Too small */
	assert(plugins_txt_edit("", 0, BOOT, 1, out, 10, &length) == -1);
	/* Listed */
	assert(plugins_txt_lists("x\ngame, " BOOT ", on\n", strlen("x\ngame, " BOOT ", on\n"), BOOT));
	assert(!plugins_txt_lists("game, " BOOT ", off\n", strlen("game, " BOOT ", off\n"), BOOT));
	assert(!plugins_txt_lists(NULL, 0, BOOT));
	printf("plugins_txt: added, kept, turned on, removed, other lines left alone PASS\n");
	return 0;
}
