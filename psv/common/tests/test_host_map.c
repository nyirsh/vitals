#include "vitals/host_map.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static size_t parse(VitalsHostMap *map, char *buffer, const char *text) {
    size_t length = strlen(text);
    memcpy(buffer, text, length);
    buffer[length] = 'Z'; /* the parser may write here; it must not read it as text */
    return vitals_host_map_parse(map, buffer, length);
}

int main(void) {
    VitalsHostMap map;
    char text[4096], output[512];
    size_t needed;

    /* Comments, blank lines, CRLF, mixed whitespace and a last line without a newline */
    assert(parse(&map, text,
        "# community servers\r\n"
        "\r\n"
        "soundshapes.psvita.online.scea.com   sound.ture.fish   # Sound Shapes\r\n"
        "\told.example.com\tnew.example.org\n"
        "Short.Example a-much-longer-name.example.net") == 3);
    assert(strcmp(map.rules[0].from, "soundshapes.psvita.online.scea.com") == 0);
    assert(strcmp(map.rules[0].to, "sound.ture.fish") == 0 && map.rules[0].to_length == 15);
    assert(strcmp(map.rules[1].from, "old.example.com") == 0 && strcmp(map.rules[1].to, "new.example.org") == 0);
    assert(strcmp(map.rules[2].to, "a-much-longer-name.example.net") == 0);

    /* Invalid lines are skipped: one word, three words, bad characters, leading dot or dash */
    assert(parse(&map, text,
        "lonely.example.com\n"
        "a.example.com b.example.com c.example.com\n"
        "bad_host.example.com ok.example.com\n"
        "ok.example.com http://url.example.com\n"
        ".dot.example.com ok.example.com\n"
        "ok.example.com -dash.example.com\n"
        "good.example.com fine.example.com\n") == 1);
    assert(strcmp(map.rules[0].from, "good.example.com") == 0);

    /* Over-long names are skipped; the list holds at most VITALS_HOST_MAP_MAX_RULES rules */
    char long_name[300];
    memset(long_name, 'a', sizeof(long_name) - 1);
    long_name[sizeof(long_name) - 1] = '\0';
    snprintf(text, sizeof(text) - 1, "%s ok.example.com\n", long_name);
    assert(vitals_host_map_parse(&map, text, strlen(text)) == 0);
    text[0] = '\0';
    for (unsigned i = 0; i < VITALS_HOST_MAP_MAX_RULES + 5; ++i) {
        char line[64];
        snprintf(line, sizeof(line), "h%u.example.com n%u.example.com\n", i, i);
        strcat(text, line);
    }
    assert(vitals_host_map_parse(&map, text, strlen(text)) == VITALS_HOST_MAP_MAX_RULES);
    assert(parse(&map, text, "") == 0 && map.count == 0);
    assert(vitals_host_map_parse(&map, NULL, 5) == 0 && vitals_host_map_parse(NULL, text, 5) == 0);

    /* One line at a time: names point into the line, which is left untouched */
    VitalsHostRule rule;
    const char *line = "  old.example\tnew.example  # comment, ignored\r";
    assert(vitals_host_map_parse_line(line, strlen(line), &rule) == 1);
    assert(rule.from == line + 2 && rule.from_length == 11 && strncmp(rule.to, "new.example", 11) == 0 && rule.to_length == 11);
    assert(vitals_host_map_parse_line("# old.example new.example", 25, &rule) == 0);
    assert(vitals_host_map_parse_line("old.example", 11, &rule) == 0);
    /* A line cut short can still look valid ("old.example new"), which is why the list reader never
     * passes on a line it had to cut, unless the cut fell inside a comment */
    assert(vitals_host_map_parse_line("old.example new.example", 15, &rule) == 1 && rule.to_length == 3);
    assert(vitals_host_map_parse_line(NULL, 5, &rule) == 0 && vitals_host_map_parse_line(line, strlen(line), NULL) == 0);

    /* Hostname lookup ignores case and needs the exact length */
    assert(parse(&map, text, "soundshapes.psvita.online.scea.com sound.ture.fish\nnative.np.ac.playstation.net native-vita.np.ac.playstation.net\n") == 2);
    assert(vitals_host_map_find(&map, "SoundShapes.PSVita.Online.SCEA.com", 34) == &map.rules[0]);
    assert(vitals_host_map_find(&map, "soundshapes.psvita.online.scea.co", 33) == NULL);
    assert(vitals_host_map_find(&map, "soundshapes.psvita.online.scea.com.evil", 39) == NULL);

    /* URL rewrite keeps scheme, port, path, query and fragment; shorter and longer names */
    const char *cases[][2] = {
        {"https://soundshapes.psvita.online.scea.com", "https://sound.ture.fish"},
        {"https://soundshapes.psvita.online.scea.com/otg/~identity:*.hello", "https://sound.ture.fish/otg/~identity:*.hello"},
        {"HTTPS://SOUNDSHAPES.psvita.online.scea.com:443/a?b=c#d", "HTTPS://sound.ture.fish:443/a?b=c#d"},
        {"http://soundshapes.psvita.online.scea.com?x=1", "http://sound.ture.fish?x=1"},
        {"https://native.np.ac.playstation.net/auth", "https://native-vita.np.ac.playstation.net/auth"},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        memset(output, 'x', sizeof(output));
        assert(vitals_host_map_rewrite_url(&map, cases[i][0], output, sizeof(output), &needed) == 1);
        assert(strcmp(output, cases[i][1]) == 0 && needed == strlen(cases[i][1]) + 1);
    }

    /* Left alone: other hosts, longer hosts with a matching start, credentials, no scheme */
    const char *untouched[] = {
        "https://sound.ture.fish/otg",
        "https://soundshapes.psvita.online.scea.com.evil.example/x",
        "https://user@soundshapes.psvita.online.scea.com/x",
        "soundshapes.psvita.online.scea.com/x",
        "https:/soundshapes.psvita.online.scea.com",
        "://soundshapes.psvita.online.scea.com",
        "",
    };
    for (size_t i = 0; i < sizeof(untouched) / sizeof(untouched[0]); ++i) {
        memset(output, 'x', sizeof(output));
        assert(vitals_host_map_rewrite_url(&map, untouched[i], output, sizeof(output), &needed) == 0);
        assert(output[0] == 'x' && needed == 0);
    }

    /* A buffer that is too small reports the size it needs and writes nothing */
    memset(output, 'x', sizeof(output));
    assert(vitals_host_map_rewrite_url(&map, cases[4][0], output, 10, &needed) == -1);
    assert(needed == strlen(cases[4][1]) + 1 && output[0] == 'x');
    assert(vitals_host_map_rewrite_url(&map, cases[4][0], NULL, 0, &needed) == -1);
    assert(vitals_host_map_rewrite_url(&map, NULL, output, sizeof(output), &needed) == 0);
    VitalsHostMap empty = {0};
    assert(vitals_host_map_rewrite_url(&empty, cases[0][0], output, sizeof(output), &needed) == 0);
    puts("host map: list parsing, case-insensitive lookup and URL host rewrite PASS");

    /* URL rewrites: the forms that parse, and what each one holds */
    VitalsRewriteMap rewrites = {0};
    static const char *const good[] = {
        /* An upgrade: the path kept */
        "http://api.example.com https://api.example.com",
        "HTTP://Api.Example.com/v1 HTTPS://secure.example.net   # with a comment",
        "http://api.example.com:8080/v2/ https://api.example.com:8443",
        /* The game's server, path and all, to a community one on its default port */
        "http://lbp2ps3.online.scea.com:10060/LITTLEBIGPLANETPS3_XML http://lbp.lbpbonsai.com/lbp",
        /* From https to http, asked for */
        "https://login.example.com:10061 http://lbp.lbpbonsai.com/lbp DOWNGRADE",
        "\thttp://strip.example.com/old/ http://strip.example.com/\r",
    };
    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); ++i)
        assert(vitals_rewrite_parse_line(good[i], strlen(good[i]), &rewrites.rules[rewrites.count++]));
    const VitalsRewriteRule *u = &rewrites.rules[0];
    assert(!u->from_https && u->from_length == 15 && u->from_port == 80 && u->prefix_length == 0);
    assert(u->to_https && u->to_port == 443 && !u->to_has_path);
    u = &rewrites.rules[1];
    assert(u->prefix_length == 3 && memcmp(u->prefix, "/v1", 3) == 0 && u->to_length == 18 &&
           memcmp(u->to, "secure.example.net", 18) == 0 && !u->to_has_path);
    assert(rewrites.rules[2].from_port == 8080 && rewrites.rules[2].prefix_length == 4 && rewrites.rules[2].to_port == 8443);
    u = &rewrites.rules[3];
    assert(!u->from_https && u->from_port == 10060 && u->prefix_length == 23 && !u->to_https && u->to_port == 80 &&
           u->to_has_path && u->to_path_length == 4 && memcmp(u->to_path, "/lbp", 4) == 0);
    u = &rewrites.rules[4];
    assert(u->from_https && u->from_port == 10061 && !u->to_https && u->to_port == 80);
    assert(rewrites.rules[5].to_has_path && rewrites.rules[5].to_path_length == 1);

    /* And the lines that don't: none of them is a host pair either way round */
    static const char *const bad[] = {
        "api.example.com other.example.com",
        "ftp://api.example.com https://api.example.com",
        "https://api.example.com http://api.example.com",
        "https://api.example.com http://api.example.com upgrade",
        "http://api.example.com https://api.example.com downgrade extra",
        "http://api.example.com:0 https://api.example.com",
        "http://api.example.com:70000 https://api.example.com",
        "http://api.example.com:80x https://api.example.com",
        "http://bad_host.example.com https://api.example.com",
        "http://api.example.com https://api.example.com/sp ace",
        "http:/api.example.com https://api.example.com",
        "http://api.example.com",
        "# http://api.example.com https://api.example.com",
    };
    VitalsRewriteRule ignored;
    VitalsHostRule pair;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i)
        assert(!vitals_rewrite_parse_line(bad[i], strlen(bad[i]), &ignored));
    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); ++i)
        assert(!vitals_host_map_parse_line(good[i], strlen(good[i]), &pair));
    /* "downgrade" is for leaving TLS only */
    static const char needless[] = "http://api.example.com https://api.example.com downgrade";
    assert(!vitals_rewrite_parse_line(needless, strlen(needless), &ignored));

    /* Matching: the scheme, the host without case, the port, the path's start at a segment end */
    const VitalsRewriteRule *found;
    found = vitals_rewrite_find(&rewrites, 0, "API.example.com", 15, 80, "/anything?q=1", 13);
    assert(found == &rewrites.rules[0]);
    assert(vitals_rewrite_find(&rewrites, 1, "api.example.com", 15, 80, "/", 1) == NULL);
    assert(vitals_rewrite_find(&rewrites, 0, "api.example.com", 15, 81, "/", 1) == NULL);
    assert(vitals_rewrite_find(&rewrites, 0, "api.example.com", 15, 8080, "/v2/x", 5) == &rewrites.rules[2]);
    assert(vitals_rewrite_find(&rewrites, 0, "api.example.com", 15, 8080, "/v2", 3) == NULL);
    assert(vitals_rewrite_find(&rewrites, 1, "login.example.com", 17, 10061, "/x", 2) == &rewrites.rules[4]);
    assert(vitals_rewrite_find(&rewrites, 0, "login.example.com", 17, 10061, "/x", 2) == NULL);
    VitalsRewriteMap paths = {0};
    static const char *const path_rules[] = {
        "http://a.example.com/v1 https://one.example.com",
        "http://a.example.com/v1/deep https://two.example.com",
    };
    for (size_t i = 0; i < 2; ++i)
        assert(vitals_rewrite_parse_line(path_rules[i], strlen(path_rules[i]), &paths.rules[paths.count++]));
    assert(vitals_rewrite_find(&paths, 0, "a.example.com", 13, 80, "/v1", 3) == &paths.rules[0]);
    assert(vitals_rewrite_find(&paths, 0, "a.example.com", 13, 80, "/v1?x=1", 7) == &paths.rules[0]);
    assert(vitals_rewrite_find(&paths, 0, "a.example.com", 13, 80, "/v1/deep/z", 10) == &paths.rules[1]);
    assert(vitals_rewrite_find(&paths, 0, "a.example.com", 13, 80, "/v10", 4) == NULL);
    assert(vitals_rewrite_find(&paths, 0, "a.example.com", 13, 80, "/V1", 3) == NULL);

    /* The path sent: kept without a target path, else the prefix replaced, one '/' between */
    char sent[300];
    static const struct {
        size_t rule;
        const char *path, *expected;
    } paths_sent[] = {
        {0, "/hello?x=1", "/hello?x=1"},
        {0, "", "/"},
        {3, "/LITTLEBIGPLANETPS3_XML/login", "/lbp/login"},
        {3, "/LITTLEBIGPLANETPS3_XML/login?ticket=1", "/lbp/login?ticket=1"},
        {3, "/LITTLEBIGPLANETPS3_XML", "/lbp"},
        {3, "/LITTLEBIGPLANETPS3_XML?x", "/lbp?x"},
        {4, "/login", "/lbp/login"},
        {5, "/old/a/b", "/a/b"},
        {5, "/old/", "/"},
    };
    for (size_t i = 0; i < sizeof(paths_sent) / sizeof(paths_sent[0]); ++i) {
        const char *path = paths_sent[i].path;
        long length = vitals_rewrite_path(&rewrites.rules[paths_sent[i].rule], path, strlen(path), sent, sizeof(sent));
        assert(length == (long)strlen(paths_sent[i].expected) && strcmp(sent, paths_sent[i].expected) == 0);
    }
    /* A prefix ending in '/' to a target that doesn't: the '/' goes between them */
    VitalsRewriteRule join;
    static const char join_line[] = "http://j.example.com/a/ http://j.example.com/b";
    assert(vitals_rewrite_parse_line(join_line, strlen(join_line), &join));
    assert(vitals_rewrite_path(&join, "/a/x", 4, sent, sizeof(sent)) == 4 && strcmp(sent, "/b/x") == 0);
    /* Too small an output */
    assert(vitals_rewrite_path(&rewrites.rules[3], "/LITTLEBIGPLANETPS3_XML/login", 29, sent, 10) == -1);
    puts("host map: URL rewrites parsed, matched by scheme, host, port and prefix, and their paths made PASS");
    return 0;
}
