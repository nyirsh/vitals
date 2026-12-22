/* The screens on a canvas smaller than the Vita's (the PSP's 480x272), where the layout scaled down would
 * leave text of 8 pixels: laid out for it instead, in canvas pixels, with bigger text and less on the
 * screen at once. The lists scroll, and a check's details take two lines. Part of ui.c, which includes it once, after what both layouts draw with */

enum {
	SMALL_LEFT = 10,
	SMALL_RIGHT = 470,
	SMALL_PAD = 10,
	SMALL_TITLE = 14,
	SMALL_TEXT = 11,
	/* Text that has to fit a line gets no smaller than this, then is cut */
	SMALL_LEAST = 9,
	SMALL_TOP = 39,
	SMALL_BAR = 253,
	/* The lists: an item, one with a description, the gap after each, a section's heading */
	SMALL_ITEM = 23,
	SMALL_DESCRIBED = 37,
	SMALL_GAP = 2,
	SMALL_HEADING = 14,
	SMALL_LIST_BOTTOM = 250,
	SMALL_LIST_RIGHT = 466,
	SMALL_WARNING = 36,
	SMALL_DOCUMENT_LINES = 12,
	SMALL_DOCUMENT_TEXT = 12,
	SMALL_DOCUMENT_STEP = 15,
	SMALL_TASK_LINES = 11,
	SMALL_CIPHERS = 6,
	SMALL_CHECKS = 3
};

/* A canvas pixel in layout pixels, for what's drawn in those (the marks and the button symbols) */
#define SMALL_LAYOUT(v) (((v) * 8 + 1) / 3)

static void small_text(uint32_t *p, int x, int y, const char *s, uint32_t c, unsigned size)
{
	check_font_draw(p, x, y, s, size, c, SMALL_RIGHT);
}

static void small_text_right(uint32_t *p, int right, int y, const char *s, uint32_t c, unsigned size)
{
	check_font_draw(p, right - check_font_width(s, size), y, s, size, c, right);
}

/* s from x, no further than right: smaller when it has to be, then cut */
static void small_text_fit(uint32_t *p, int x, int y, const char *s, uint32_t c, unsigned size, int right)
{
	unsigned fits = size;
	while (fits > SMALL_LEAST && x + check_font_width(s, fits) > right)
		--fits;
	/* On the same baseline */
	check_font_draw(p, x, y + (int)(size - fits), s, fits, c, right);
}

/* Where to draw text for its capitals (0.7 of the size) to be in the middle of a height from y */
static int small_middle(int y, int height, int size)
{
	return y + (height + (size * 7 + 5) / 10) / 2 - size;
}

static void small_card(uint32_t *p, int x, int y, int right, int bottom, uint32_t c)
{
	card_canvas(p, x, y, right, bottom, 5, c);
}

/* The mark is 9 pixels */
static void small_mark(uint32_t *p, int x, int y, enum CheckState s, uint32_t c)
{
	mark_colored(p, SMALL_LAYOUT(x), SMALL_LAYOUT(y), s, c);
}

/* START's key cap, at a size its name can be read at */
enum { SMALL_START_TEXT = 9, SMALL_START_HEIGHT = 12 };

static int small_glyph_width(AppGlyph symbol)
{
	return symbol == APP_GLYPH_START ? check_font_width("START", SMALL_START_TEXT) + 8 + 4 : 12;
}

static void small_glyph(uint32_t *p, int x, int y, AppGlyph symbol)
{
	if (symbol != APP_GLYPH_START) {
		glyph(p, SMALL_LAYOUT(x), SMALL_LAYOUT(y + 2), symbol);
		return;
	}
	card_canvas(p, x, y, x + small_glyph_width(symbol) - 4, y + SMALL_START_HEIGHT, 2, white);
	small_text(p, x + 4, small_middle(y, SMALL_START_HEIGHT, SMALL_START_TEXT), "START", bg, SMALL_START_TEXT);
}

static int small_hint_width(const AppHint *hint)
{
	return (hint->glyph != APP_GLYPH_NONE ? small_glyph_width(hint->glyph) : 0) +
	       (hint->also != APP_GLYPH_NONE ? small_glyph_width(hint->also) : 0) + check_font_width(hint->label, SMALL_TEXT);
}

static void small_footer(uint32_t *p, const AppHint *hints, unsigned count)
{
	fill(p, 0, SMALL_BAR, check_canvas_width(), check_canvas_height(), panel);
	int used = 0, gap = 14, x = SMALL_LEFT;
	for (unsigned i = 0; i < count; ++i)
		used += small_hint_width(&hints[i]);
	if (count > 1 && used + gap * (int)(count - 1) > SMALL_RIGHT - SMALL_LEFT)
		gap = (SMALL_RIGHT - SMALL_LEFT - used) / (int)(count - 1);
	gap = gap < 5 ? 5 : gap;
	for (unsigned i = 0; i < count; ++i) {
		const AppGlyph symbols[2] = {hints[i].glyph, hints[i].also};
		for (unsigned s = 0; s < 2; ++s)
			if (symbols[s] != APP_GLYPH_NONE) {
				small_glyph(p, x, SMALL_BAR + 4, symbols[s]);
				x += small_glyph_width(symbols[s]);
			}
		small_text(p, x, small_middle(SMALL_BAR, 19, SMALL_TEXT), hints[i].label, white, SMALL_TEXT);
		x += check_font_width(hints[i].label, SMALL_TEXT) + gap;
	}
}

static void small_header(uint32_t *p, const AppStatus *s)
{
	fill(p, 0, 0, check_canvas_width(), check_canvas_height(), bg);
	small_text(p, SMALL_LEFT, 2, "vitals", white, 18);
	int x = SMALL_LEFT + check_font_width("vitals", 18) + 5;
	small_text(p, x, 9, VITALS_VERSION, muted, SMALL_TEXT);
	x += check_font_width(VITALS_VERSION, SMALL_TEXT) + 4;
	char status[48];
	uint32_t color;
	enum CheckState style = status_shown(s, status, sizeof(status), &color);
	const int size = 12, label = check_font_width("vitals:", (unsigned)size);
	int left = SMALL_RIGHT - (8 + label + 6 + 9 + 5 + check_font_width(status, (unsigned)size) + 8);
	small_card(p, left, 7, SMALL_RIGHT, 29, panel);
	const int y = small_middle(7, 22, size);
	small_text(p, left + 8, y, "vitals:", muted, (unsigned)size);
	small_mark(p, left + 8 + label + 6, 13, style, color);
	small_text(p, left + 8 + label + 6 + 9 + 5, y, status, color, (unsigned)size);
	if (s->latest_release == NULL && s->searching_release)
		small_text_fit(p, x, 9, "(Looking for updates...)", muted, SMALL_TEXT, left - 4);
	if (s->console != NULL && s->console[0] != '\0')
		small_text_fit(p, SMALL_LEFT + 1, 23, s->console, muted, SMALL_TEXT, left - 4);
}

/* ---- the lists: the menu's and the Options' ---- */

typedef struct {
	const AppMenuItem *items;
	const char *const *sections;
	const char *const *notes;
	unsigned count, selected, first;
	int top;
} SmallList;

static int small_item_height(const SmallList *l, unsigned i)
{
	const char *description = l->items[i].description;
	return description != NULL && description[0] != '\0' ? SMALL_DESCRIBED : SMALL_ITEM;
}

/* The section heading to show over item i: its own, or the one it's in when the list starts with it */
static int small_heading(const SmallList *l, unsigned i, unsigned first)
{
	if (l->sections == NULL)
		return -1;
	for (unsigned j = i + 1; j-- > 0;) {
		if (l->sections[j] != NULL)
			return (int)j;
		if (i != first)
			break;
	}
	return -1;
}

/* How tall items first to last are, shown from first */
static int small_span(const SmallList *l, unsigned first, unsigned last)
{
	int span = -SMALL_GAP;
	for (unsigned i = first; i <= last; ++i)
		span += (small_heading(l, i, first) >= 0 ? SMALL_HEADING : 0) + small_item_height(l, i) + SMALL_GAP;
	return span;
}

static unsigned small_first(const SmallList *l)
{
	if (l->count == 0)
		return 0;
	const int room = SMALL_LIST_BOTTOM - l->top;
	unsigned selected = l->selected < l->count ? l->selected : l->count - 1;
	unsigned first = l->first < selected ? l->first : selected;
	while (first < selected && small_span(l, first, selected) > room)
		++first;
	/* Nothing left empty below when the list got shorter */
	while (first > 0 && small_span(l, first - 1, l->count - 1) <= room)
		--first;
	return first;
}

static void small_item(uint32_t *p, const AppMenuItem *item, int selected, int y, int height)
{
	small_card(p, SMALL_LEFT, y, SMALL_LIST_RIGHT, y + height, selected ? highlight : panel);
	if (selected)
		fill(p, SMALL_LEFT, y + 5, SMALL_LEFT + 2, y + height - 5, blue);
	const int right = SMALL_LIST_RIGHT - 6, label_y = small_middle(y, SMALL_ITEM, SMALL_TITLE);
	/* What's small beside the label, on its baseline */
	const int beside_y = label_y + SMALL_TITLE - SMALL_TEXT;
	int x = SMALL_LEFT + SMALL_PAD;
	small_text(p, x, label_y, item->label, selected ? white : muted, SMALL_TITLE);
	x += check_font_width(item->label, SMALL_TITLE) + 9;
	if (item->choice != NULL) {
		const uint32_t color = selected ? blue : dim_blue;
		const uint32_t choice = item->choice_tone == APP_TONE_ORANGE ? orange : item->choice_tone == APP_TONE_RED ? red : color;
		const int arrow = check_font_width("<", SMALL_TEXT) + 5;
		/* An arrow only where Left or Right can go, its place kept so the choice doesn't move */
		if (!item->choice_first)
			small_text(p, x, beside_y, "<", color, SMALL_TEXT);
		x += arrow;
		small_text(p, x, label_y, item->choice, choice, SMALL_TITLE);
		x += check_font_width(item->choice, SMALL_TITLE) + 5;
		if (!item->choice_last)
			small_text(p, x, beside_y, ">", color, SMALL_TEXT);
		x += arrow + 4;
		if (item->choice_current) {
			small_text_fit(p, x, beside_y, "(current)", faded, SMALL_TEXT, right);
			x += check_font_width("(current)", SMALL_TEXT) + 8;
		}
		if (item->value != NULL && item->value[0] != '\0')
			small_text_fit(p, x, beside_y, item->value, item->value_alert ? red : faded, SMALL_TEXT, right);
	} else if (item->value != NULL && item->value[0] != '\0') {
		static const char lead[] = "Last update: ";
		small_text(p, x, beside_y, lead, faded, SMALL_TEXT);
		small_text_fit(p, x + check_font_width(lead, SMALL_TEXT), beside_y, item->value, item->value_alert ? red : faded,
		               SMALL_TEXT, right);
	}
	if (height > SMALL_ITEM)
		small_text_fit(p, SMALL_LEFT + SMALL_PAD, y + 20, item->description, muted, SMALL_TEXT, right);
}

static void small_list(uint32_t *p, const SmallList *l)
{
	int y = l->top;
	for (unsigned i = l->first; i < l->count; ++i) {
		const int heading = small_heading(l, i, l->first), height = small_item_height(l, i);
		if (y + (heading >= 0 ? SMALL_HEADING : 0) + height > SMALL_LIST_BOTTOM)
			break;
		if (heading >= 0) {
			small_text(p, SMALL_LEFT + 2, y, l->sections[heading], blue, SMALL_TEXT);
			if (l->notes != NULL && l->notes[heading] != NULL)
				small_text_right(p, SMALL_LIST_RIGHT - 2, y, l->notes[heading], faded, SMALL_TEXT);
			y += SMALL_HEADING;
		}
		small_item(p, &l->items[i], i == l->selected, y, height);
		y += height + SMALL_GAP;
	}
	/* Where the list is when it doesn't all fit: a bar at the right */
	const int room = SMALL_LIST_BOTTOM - l->top, total = l->count > 0 ? small_span(l, 0, l->count - 1) : 0;
	if (total > room) {
		const int thumb = room * room / total, below = small_span(l, l->first, l->count - 1);
		int top = (room - thumb) * (total - below) / (total - room);
		top = top < 0 ? 0 : top > room - thumb ? room - thumb : top;
		fill(p, SMALL_RIGHT, l->top, SMALL_RIGHT + 2, SMALL_LIST_BOTTOM, panel);
		fill(p, SMALL_RIGHT, l->top + top, SMALL_RIGHT + 2, l->top + top + thumb, dim_blue);
	}
}

static SmallList small_home_list(const AppHome *home)
{
	return (SmallList){home->items, NULL, NULL, home->count, home->selected, home->first,
	                   SMALL_TOP + (home->warning_title != NULL ? SMALL_WARNING + SMALL_GAP + 1 : 0)};
}

static SmallList small_options_list(const AppOptions *o)
{
	return (SmallList){o->items, o->sections, o->section_notes, o->count, o->selected, o->first, SMALL_TOP + 19};
}

static void small_draw_home(uint32_t *p, const AppHome *home, const AppHint *hints, unsigned hint_count)
{
	small_header(p, &home->status);
	if (home->warning_title != NULL) {
		const int y = SMALL_TOP, x = SMALL_LEFT + SMALL_PAD + 12;
		small_card(p, SMALL_LEFT, y, SMALL_LIST_RIGHT, y + SMALL_WARNING, panel);
		small_mark(p, SMALL_LEFT + 7, y + 6, CHECK_WARNING, orange);
		small_text_fit(p, x, y + 2, home->warning_title, amber, 13, SMALL_LIST_RIGHT - 6);
		small_text_fit(p, x, y + 19, home->warning_text != NULL ? home->warning_text : "", muted, SMALL_TEXT,
		               SMALL_LIST_RIGHT - 6);
	}
	const SmallList list = small_home_list(home);
	small_list(p, &list);
	small_footer(p, hints, hint_count);
}

static void small_draw_options(uint32_t *p, const AppOptions *options)
{
	small_header(p, &options->status);
	small_text(p, SMALL_LEFT, SMALL_TOP, "Options", white, SMALL_TITLE);
	if (options->changed) {
		static const char before[] = "Press", after[] = "to apply the changes and reboot";
		const int y = SMALL_TOP + SMALL_TITLE - SMALL_TEXT;
		int x = SMALL_LIST_RIGHT - check_font_width(before, SMALL_TEXT) - 4 - small_glyph_width(APP_GLYPH_START) -
		        check_font_width(after, SMALL_TEXT);
		small_text(p, x, y, before, amber, SMALL_TEXT);
		x += check_font_width(before, SMALL_TEXT) + 4;
		small_glyph(p, x, y + 1, APP_GLYPH_START);
		small_text(p, x + small_glyph_width(APP_GLYPH_START), y, after, amber, SMALL_TEXT);
	}
	const SmallList list = small_options_list(options);
	small_list(p, &list);
	small_footer(p, options->hints, options->hint_count);
}

/* ---- the operations, the changelog and the credits ---- */

static void small_draw_task(uint32_t *p, const AppTask *task, const AppHint *hints, unsigned hint_count)
{
	small_header(p, &task->status);
	small_text(p, SMALL_LEFT, SMALL_TOP, task->title, white, SMALL_TITLE);
	small_card(p, SMALL_LEFT, 58, SMALL_RIGHT, 226, panel);
	const unsigned first = task->count > SMALL_TASK_LINES ? task->count - SMALL_TASK_LINES : 0;
	for (unsigned i = first; i < task->count; ++i)
		small_text_fit(p, SMALL_LEFT + 8, 62 + (int)(i - first) * 15 - 1, task->lines[i],
		               i + 1 == task->count && task->state == CHECK_RUNNING ? white : muted, SMALL_TEXT, SMALL_RIGHT - 6);
	small_mark(p, SMALL_LEFT + 1, 235, task->state, tone(task->state));
	small_text_fit(p, SMALL_LEFT + 15, small_middle(230, 19, 13), task->status_line, tone(task->state), 13, SMALL_RIGHT);
	small_footer(p, hints, hint_count);
}

static void small_draw_document(uint32_t *p, const AppChangelog *document, const AppHint *hints, unsigned hint_count)
{
	small_header(p, &document->status);
	small_text(p, SMALL_LEFT, SMALL_TOP, document->title, white, SMALL_TITLE);
	if (document->count > SMALL_DOCUMENT_LINES) {
		char position[48];
		const unsigned last = document->scroll + SMALL_DOCUMENT_LINES;
		snprintf(position, sizeof(position), "Lines %u-%u of %u", document->scroll + 1,
		         last < document->count ? last : document->count, document->count);
		small_text_right(p, SMALL_RIGHT, SMALL_TOP + SMALL_TITLE - SMALL_TEXT, position, muted, SMALL_TEXT);
	}
	small_card(p, SMALL_LEFT, 58, SMALL_RIGHT, 249, panel);
	const int left = SMALL_LEFT + 8, right = SMALL_RIGHT - 6;
	for (unsigned i = 0; i < SMALL_DOCUMENT_LINES && document->scroll + i < document->count; ++i) {
		const ChangelogLine *line = &document->lines[document->scroll + i];
		const int y = 62 + (int)i * SMALL_DOCUMENT_STEP;
		if (line->kind == CHANGELOG_HEADING)
			check_font_draw(p, left, y - 1, line->text, SMALL_TITLE - 1, white, right);
		else if (line->kind == CHANGELOG_TEXT)
			check_font_draw(p, left, y, line->text, SMALL_DOCUMENT_TEXT, muted, right);
		else if (line->kind == CHANGELOG_ITEM || line->kind == CHANGELOG_CONTINUED) {
			if (line->kind == CHANGELOG_ITEM)
				small_text(p, left, y, "-", blue, SMALL_DOCUMENT_TEXT);
			check_font_draw(p, left + 9, y, line->text, SMALL_DOCUMENT_TEXT, muted, right);
		}
	}
	small_footer(p, hints, hint_count);
}

/* ---- the connection test ---- */

enum { SMALL_DETAILS = 150, SMALL_DETAILS_LINES = 166, SMALL_DETAILS_STEP = 14, SMALL_CHECK_STEP = 28 };

/* vitals' parts in a card at the top right; where it starts */
static int small_parts(uint32_t *p, const CheckService *s)
{
	PartState parts[PART_COUNT];
	part_states(s, parts);
	int box = 8 + 8 - 10;
	for (unsigned i = 0; i < PART_COUNT; ++i)
		box += check_font_width(parts[i].name, SMALL_TEXT) + 4 + 9 + 4 + check_font_width(parts[i].state, SMALL_TEXT) + 10;
	const int left = SMALL_RIGHT - box;
	int x = left;
	small_card(p, x, 4, SMALL_RIGHT, 24, panel);
	x += 8;
	const int y = small_middle(4, 20, SMALL_TEXT);
	for (unsigned i = 0; i < PART_COUNT; ++i) {
		const uint32_t color = tone(parts[i].style);
		small_text(p, x, y, parts[i].name, muted, SMALL_TEXT);
		x += check_font_width(parts[i].name, SMALL_TEXT) + 4;
		small_mark(p, x, 9, parts[i].style, color);
		x += 9 + 4;
		small_text(p, x, y, parts[i].state, color, SMALL_TEXT);
		x += check_font_width(parts[i].state, SMALL_TEXT) + 10;
	}
	return left;
}

static void small_time(uint32_t *p, int y, unsigned ms)
{
	char line[24] = "-";
	if (ms)
		snprintf(line, sizeof(line), "%u ms", ms);
	small_text_right(p, SMALL_RIGHT, y, line, muted, SMALL_TEXT);
}

/* A check's details, the i-th shown: what it is, then under it what it gave, with a note and the time
 * at the right */
static void small_check(uint32_t *p, unsigned i, const char *what, const char *gave, uint32_t color, const char *note,
                        unsigned ms)
{
	const int y = SMALL_DETAILS_LINES + (int)i * SMALL_CHECK_STEP, below = y + 13;
	int right = SMALL_RIGHT - 58;
	small_text_fit(p, SMALL_LEFT, y, what, white, SMALL_TEXT, SMALL_RIGHT);
	small_time(p, below, ms);
	if (note != NULL && note[0] != '\0') {
		small_text_right(p, right, below, note, muted, SMALL_TEXT);
		right -= check_font_width(note, SMALL_TEXT) + 8;
	}
	small_text_fit(p, SMALL_LEFT + 10, below, gave, color, SMALL_TEXT, right);
}

static void small_details_title(uint32_t *p, const char *title, const char *note)
{
	small_text(p, SMALL_LEFT, SMALL_DETAILS - 1, title, white, 13);
	small_text_right(p, SMALL_RIGHT, SMALL_DETAILS + 1, note, muted, SMALL_TEXT);
}

static void small_details(uint32_t *p, const CheckService *s, int page, unsigned scroll)
{
	char line[256], note[96];
	if (page == CHECK_PAGE_CIPHERS) {
		snprintf(line, sizeof(line), "%u offered", s->handshake.cipher_count);
		small_details_title(p, "Cipher suites", s->handshake.cipher_count ? line : "Report unavailable");
		for (unsigned i = 0; i < SMALL_CIPHERS && scroll + i < s->handshake.cipher_count; ++i) {
			const CheckNamed *c = &s->handshake.ciphers[scroll + i];
			const int y = SMALL_DETAILS_LINES + (int)i * SMALL_DETAILS_STEP;
			snprintf(line, sizeof(line), "%02u", scroll + i + 1);
			small_text(p, SMALL_LEFT, y, line, muted, SMALL_TEXT);
			snprintf(line, sizeof(line), "0x%04X", c->id);
			small_text(p, SMALL_LEFT + 22, y, line, muted, SMALL_TEXT);
			small_text_fit(p, SMALL_LEFT + 70, y, c->name, white, SMALL_TEXT, SMALL_RIGHT);
		}
		if (!s->handshake.cipher_count) {
			small_text(p, SMALL_LEFT, SMALL_DETAILS_LINES + 8, "No cipher report received.", muted, 12);
			small_text(p, SMALL_LEFT, SMALL_DETAILS_LINES + 26, "Square opens the request errors and handshake details.",
			           muted, SMALL_TEXT);
		}
	} else if (page == CHECK_PAGE_REQUESTS) {
		small_details_title(p, "Request details", "Error / certificate, time");
		for (unsigned i = 0; i < SMALL_CHECKS && scroll + i < 4; ++i) {
			const unsigned v = 3 - scroll - i;
			const CheckResult *r = &s->protocols[v];
			const CheckProtocolDisplay display = check_protocol_display(v, r, s->vitals_enabled);
			char name[16];
			snprintf(name, sizeof(name), "TLS 1.%u", v);
			check_protocol_detail(v, r, line, sizeof(line));
			check_request_codes(r, note, sizeof(note));
			small_check(p, i, name, line, tone(display.detail_style), note, check_request_ms(r));
		}
	} else if (page == CHECK_PAGE_CERTIFICATES) {
		snprintf(line, sizeof(line), "%u hosts", (unsigned)CHECK_BADSSL_COUNT);
		small_details_title(p, "Certificate checks", line);
		for (unsigned i = 0; i < SMALL_CHECKS && scroll + i < CHECK_BADSSL_COUNT; ++i) {
			const CheckBadssl *test = check_badssl(scroll + i);
			const CheckResult *r = &s->badssl[scroll + i];
			badssl_shown(test, line, sizeof(line));
			small_check(p, i, line, result_shown(r, "Testing..."), tone(r->state), NULL, r->elapsed_ms);
		}
	} else if (page == CHECK_PAGE_REDIRECTS || page == CHECK_PAGE_DNS) {
		const int dns = page == CHECK_PAGE_DNS;
		const unsigned count = dns ? s->dns_count : s->redirect_count;
		snprintf(line, sizeof(line), "%u listed", count);
		small_details_title(p, dns ? "DNS rules" : "Host redirects", count ? line : "");
		if (count == 0) {
			snprintf(line, sizeof(line), dns ? "No rules listed in %s." : "No redirects listed in %s.",
			         dns ? VITALS_SHOWN_PATH(CHECK_DNS_PATH) : VITALS_SHOWN_PATH(CHECK_REDIRECTS_PATH));
			small_text_fit(p, SMALL_LEFT, SMALL_DETAILS_LINES + 8, line, muted, 12, SMALL_RIGHT);
		}
		for (unsigned i = 0; i < SMALL_CHECKS && scroll + i < count; ++i) {
			const CheckRedirect *rule = dns ? &s->dns[scroll + i] : &s->redirects[scroll + i];
			const CheckResult *r = &rule->result;
			snprintf(line, sizeof(line), "%s -> %s", rule->from, rule->to);
			if (dns) {
				small_check(p, i, line, result_shown(r, "Looking up..."), tone(r->state), NULL, r->elapsed_ms);
				continue;
			}
			uint32_t color;
			const char *answer = redirect_answer(rule, &color);
			/* The new host is in the line above already */
			if (r->state == CHECK_WAIT)
				answer = "Waiting";
			note[0] = '\0';
			if (r->http_code > 0)
				snprintf(note, sizeof(note), "HTTP %d", r->http_code);
			small_check(p, i, line, answer, color, note, r->elapsed_ms);
		}
	} else {
		HandshakeLines lines;
		handshake_lines(s, &lines);
		small_details_title(p, "Handshake details", lines.offered);
		for (unsigned i = 0; i < HANDSHAKE_LINES; ++i)
			small_text_fit(p, SMALL_LEFT, SMALL_DETAILS_LINES + (int)i * 16, lines.line[i], i < 3 ? white : muted, SMALL_TEXT,
			               SMALL_RIGHT);
	}
}

static void small_draw_test(uint32_t *p, const CheckService *s, int page, unsigned scroll, const char *notice)
{
	fill(p, 0, 0, check_canvas_width(), check_canvas_height(), bg);
	small_text(p, SMALL_LEFT, 0, "Connection test", white, 15);
	small_text_fit(p, SMALL_LEFT + 1, 16, "TLS, certificates, redirects and DNS rules", muted, 10, small_parts(p, s) - 4);
	for (unsigned column = 0; column < 4; ++column) {
		const unsigned v = 3 - column;
		const int left = SMALL_LEFT + (int)column * 116, right = left + 112;
		const CheckProtocolDisplay display = check_protocol_display(v, &s->protocols[v], s->vitals_enabled);
		char title[16];
		snprintf(title, sizeof(title), "TLS 1.%u", v);
		small_card(p, left, 29, right, 66, panel);
		small_text(p, left + 6, 31, title, white, SMALL_TITLE);
		small_mark(p, right - 16, 36, display.style, tone(display.style));
		int room = right - 4;
		if (display.qualifier) {
			small_text_right(p, room, 49, display.qualifier, muted, SMALL_TEXT);
			room -= check_font_width(display.qualifier, SMALL_TEXT) + 2;
		}
		small_text_fit(p, left + 6, 49, display.label, tone(display.style), SMALL_TEXT, room);
	}
	TestSummary summaries[TEST_SUMMARIES];
	test_summaries(s, notice, summaries);
	for (unsigned i = 0; i < TEST_SUMMARIES; ++i) {
		const TestSummary *summary = &summaries[i];
		const int top = 69 + (int)i * 20, y = small_middle(top, 18, 12), source = SMALL_LEFT + 118;
		small_card(p, SMALL_LEFT, top, SMALL_RIGHT, top + 18, panel);
		small_text(p, SMALL_LEFT + 7, y, summary->name, white, 12);
		/* What it gave has the room it needs, then where it's from what's left */
		int left = SMALL_RIGHT - 7 - check_font_width(summary->label, SMALL_TEXT);
		left = left < source ? source : left;
		small_text_fit(p, left, y + 1, summary->label, tone(summary->state), SMALL_TEXT, SMALL_RIGHT - 6);
		small_mark(p, left - 14, top + 5, summary->state, tone(summary->state));
		if (source + check_font_width(summary->source, SMALL_LEAST) <= left - 18)
			small_text_fit(p, source, y + 1, summary->source, muted, SMALL_TEXT, left - 18);
	}
	small_details(p, s, page, scroll);
}
