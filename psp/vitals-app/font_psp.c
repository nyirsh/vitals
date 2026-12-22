/* The app's text on the PSP (font.h): Aileron, built into the app (font_data.c, made from
 * shared/assets/fonts), rasterised by FreeType */

#include "font.h"

#include <ft2build.h>
#include FT_FREETYPE_H

#include <string.h>

extern const unsigned char vitals_font[];
extern const unsigned int vitals_font_size;

static FT_Library library;
static FT_Face face;

int check_font_backend_init(void)
{
	int rc = FT_Init_FreeType(&library);
	if (rc != 0)
		return -rc - 1;
	rc = FT_New_Memory_Face(library, vitals_font, (FT_Long)vitals_font_size, 0, &face);
	if (rc != 0) {
		FT_Done_FreeType(library);
		library = NULL;
		return -rc - 1;
	}
	return 0;
}

void check_font_backend_close(void)
{
	if (face != NULL)
		FT_Done_Face(face);
	face = NULL;
	if (library != NULL)
		FT_Done_FreeType(library);
	library = NULL;
}

/* From this size FreeType's own hinter sets the letters' stems on whole pixels, which keeps them sharp on
 * the PSP's screen; under it, that would flatten them, and the font's own hints do better */
#define GRID_FIT_SIZE 10

/* As the Vita's: the glyph with a pixel of room around it, its em size pixels */
int check_font_raster(unsigned code, unsigned size, CheckGlyph *g)
{
	memset(g, 0, sizeof(*g));
	if (FT_Set_Pixel_Sizes(face, 0, size) != 0)
		return -1;
	if (FT_Load_Char(face, code, FT_LOAD_RENDER | (size >= GRID_FIT_SIZE ? FT_LOAD_FORCE_AUTOHINT : 0)) != 0)
		return -1;
	FT_GlyphSlot slot = face->glyph;
	const FT_Bitmap *bitmap = &slot->bitmap;
	if ((int)bitmap->width + 2 > CHECK_GLYPH_SIDE || (int)bitmap->rows + 2 > CHECK_GLYPH_SIDE)
		return -1;
	g->width = (int)bitmap->width + 2;
	g->height = (int)bitmap->rows + 2;
	g->left = slot->bitmap_left - 1;
	g->top = slot->bitmap_top + 1;
	g->advance = (int)((slot->advance.x + 32) >> 6);
	/* A space rounded down, some 2 pixels wide, runs the words together */
	if (code == ' ')
		g->advance = (int)((slot->linearHoriAdvance + 0xffff) >> 16);
	for (unsigned y = 0; y < bitmap->rows; ++y)
		memcpy(g->alpha + (y + 1) * CHECK_GLYPH_SIDE + 1, bitmap->buffer + (int)y * bitmap->pitch, bitmap->width);
	return 0;
}
