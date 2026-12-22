/* The cookie store of the Vita's and PSP's libhttp (shared/src/cookie_jar.c), and the dates of every
 * console's cookies (shared/src/http_date.c) */
#include "vitals/cookie_jar.h"
#include "vitals/http_date.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static long long clock_now = 1700000000;
static int blocks, allocations_left = -1;

static void *take(size_t size)
{
	if (allocations_left == 0)
		return NULL;
	if (allocations_left > 0)
		--allocations_left;
	++blocks;
	return malloc(size);
}

static void give(void *memory)
{
	if (memory != NULL)
		--blocks;
	free(memory);
}

static long long now(void)
{
	return clock_now;
}

static VitalsCookieJar jar = {.alloc = take, .release = give, .now = now,
                              .max_num = 300, .max_per_domain = 50, .max_size = 4096, .total_max_size = 0x14000};

static int set(const char *host, const char *path, const char *text)
{
	/* Exactly its bytes, so that the sanitizer sees a read past them */
	size_t length = strlen(text);
	char *exact = malloc(length != 0 ? length : 1);
	memcpy(exact, text, length);
	int result = vitals_cookie_jar_store(&jar, host, path, exact, length);
	free(exact);
	return result;
}

static void sent(const char *host, const char *path, int https, const char *expected)
{
	char *header = vitals_cookie_jar_header(&jar, host, path, https);
	if (expected == NULL ? header != NULL : header == NULL || strcmp(header, expected) != 0) {
		fprintf(stderr, "%s%s: \"%s\", not \"%s\"\n", host, path, header ? header : "(none)", expected ? expected : "(none)");
		abort();
	}
	give(header);
}

static void date(const char *text, int readable, long long expected)
{
	long long seconds = 0;
	int result = vitals_http_date(text, strlen(text), &seconds);
	if (result != readable || (readable && seconds != expected)) {
		fprintf(stderr, "\"%s\": %d, %lld\n", text, result, seconds);
		abort();
	}
}

static void test_dates(void)
{
	date("Sun, 06 Nov 1994 08:49:37 GMT", 1, 784111777);
	date("Sunday, 06-Nov-94 08:49:37 GMT", 1, 784111777);
	date("Sun Nov  6 08:49:37 1994", 1, 784111777);
	date("\"Sun, 06 Nov 1994 08:49:37 GMT\"", 1, 784111777);
	date("sun, 06 NOVEMBER 1994 08:49:37", 1, 784111777);
	date("Thu, 01 Jan 1970 00:00:00 GMT", 1, 0);
	date("Thu, 29 Feb 2024 12:00:00 GMT", 1, 1709208000);
	date("Fri, 01 Mar 2024 00:00:00 GMT", 1, 1709251200);
	date("Tue, 19 Jan 2038 03:14:08 GMT", 1, 2147483648ll);
	date("Thu, 01-Jan-70 00:00:00 GMT", 1, 0);
	date("Tue, 01-Jan-69 00:00:00 GMT", 1, 3124224000ll);
	/* Before 1970, as servers write to delete a cookie */
	date("Wed, 31 Dec 1969 23:59:59 GMT", 1, -1);
	date("Mon, 01-Jan-1601 00:00:00 GMT", 1, -11644473600ll);
	date("Mon, 01-Jan-0001 00:00:00 GMT", 1, -62135596800ll);
	date("01 Jan 0000 00:00:00", 1, -62167219200ll);
	date("", 0, 0);
	date("0", 0, 0);
	date("Wed, 32 Jan 2024 00:00:00 GMT", 0, 0);
	date("Wed, 01 Foo 2024 00:00:00 GMT", 0, 0);
	date("Wed, 01 Jan 2024", 0, 0);
	date("Wed, 01 Jan 2024 24:00:00 GMT", 0, 0);
	date("Wed, 01 Jan 2024 10:60:00 GMT", 0, 0);
	/* Numbers past any type */
	date("Wed, 01 Jan 2024 99999999999999999999:00:00 GMT", 0, 0);
	long long far = 0;
	const char *text = "01 Jan 99999999999999999999 00:00:00";
	assert(vitals_http_date(text, strlen(text), &far) == 1 && far > 4102444800ll);
}

static void test_store(void)
{
	assert(set("www.example.com", "/a/b?q=/x/", "one=1") == VITALS_COOKIE_OK);
	assert(set("www.example.com", "/", "two = 2 ; Domain=.Example.COM; path=/a") == VITALS_COOKIE_OK);
	assert(set("www.example.com", "/", "three=3; Secure; HttpOnly") == VITALS_COOKIE_OK);
	assert(set("www.example.com", "/", "quoted=\"a=b\"; Path=nothing") == VITALS_COOKIE_OK);
	sent("www.example.com", "/a/c", 0, "one=1; two=2; quoted=\"a=b\"");
	sent("WWW.example.com", "/a?x", 1, "one=1; two=2; three=3; quoted=\"a=b\"");
	sent("www.example.com", "/ab", 0, "quoted=\"a=b\"");
	sent("www.example.com", "", 0, "quoted=\"a=b\"");
	sent("example.com", "/a", 0, "two=2");
	sent("sub.www.example.com", "/a", 0, "two=2");
	sent("badexample.com", "/a", 0, NULL);
	/* Refused */
	assert(set("www.example.com", "/", "none") == VITALS_COOKIE_INVALID);
	assert(set("www.example.com", "/", " =1") == VITALS_COOKIE_INVALID);
	assert(set("www.example.com", "/", "") == VITALS_COOKIE_INVALID);
	assert(set("www.example.com", "/", "x=1; Domain=other.com") == VITALS_COOKIE_INVALID);
	assert(set("www.example.com", "/", "x=1; Domain=com") == VITALS_COOKIE_INVALID);
	assert(set("10.0.0.1", "/", "x=1; Domain=0.0.1") == VITALS_COOKIE_INVALID);
	/* The same name, domain and path: replaced, and last */
	assert(set("www.example.com", "/a/b", "one=again") == VITALS_COOKIE_OK);
	sent("www.example.com", "/a", 0, "two=2; quoted=\"a=b\"; one=again");
	assert(jar.count == 4);
	vitals_cookie_jar_clear(&jar);
	assert(blocks == 0 && jar.count == 0 && jar.total_size == 0);
	assert(set("localhost", "/", "l=1; Domain=localhost") == VITALS_COOKIE_OK);
	sent("localhost", "/", 0, "l=1");
	vitals_cookie_jar_clear(&jar);
}

static void test_expiry(void)
{
	assert(set("a.com", "/", "age=1; Max-Age=10; Expires=Thu, 01 Jan 1970 00:00:00 GMT") == VITALS_COOKIE_OK);
	assert(set("a.com", "/", "date=1; Expires=Tue, 14 Nov 2023 22:13:25 GMT") == VITALS_COOKIE_OK);
	assert(set("a.com", "/", "session=1; Expires=soon") == VITALS_COOKIE_OK);
	sent("a.com", "/", 0, "age=1; date=1; session=1");
	clock_now += 5;
	sent("a.com", "/", 0, "age=1; session=1");
	clock_now += 5;
	sent("a.com", "/", 0, "session=1");
	assert(jar.count == 1);
	/* Every way a server deletes one */
	static const char *const past[] = {"Max-Age=0", "Max-Age=-1", "Expires=Thu, 01 Jan 1970 00:00:00 GMT",
	                                   "Expires=Mon, 01-Jan-1601 00:00:00 GMT", "Expires=Mon, 01-Jan-0001 00:00:00 GMT"};
	for (size_t i = 0; i < sizeof(past) / sizeof(past[0]); ++i) {
		char text[80];
		assert(set("a.com", "/", "gone=1") == VITALS_COOKIE_OK);
		sent("a.com", "/", 0, "session=1; gone=1");
		snprintf(text, sizeof(text), "gone=; %s", past[i]);
		assert(set("a.com", "/", text) == VITALS_COOKIE_OK);
		sent("a.com", "/", 0, "session=1");
	}
	vitals_cookie_jar_clear(&jar);
	assert(blocks == 0);
}

static void test_limits(void)
{
	char text[32];
	jar.max_num = 5, jar.max_per_domain = 3, jar.max_size = 10, jar.total_max_size = 24;
	assert(set("a.com", "/", "name=1234567") == VITALS_COOKIE_TOO_LARGE);
	assert(set("a.com", "/", "name=123456") == VITALS_COOKIE_OK);
	for (int i = 0; i < 4; ++i) {
		snprintf(text, sizeof(text), "a%d=%d", i, i);
		assert(set("a.com", "/", text) == VITALS_COOKIE_OK);
	}
	sent("a.com", "/", 0, "a1=1; a2=2; a3=3");
	for (int i = 0; i < 3; ++i) {
		snprintf(text, sizeof(text), "b%d=%d", i, i);
		assert(set("b.com", "/", text) == VITALS_COOKIE_OK);
	}
	sent("a.com", "/", 0, "a2=2; a3=3");
	assert(jar.count == 5 && jar.total_size == 15);
	assert(set("c.com", "/", "name=123456") == VITALS_COOKIE_OK);
	assert(set("d.com", "/", "name=123456") == VITALS_COOKIE_OK);
	assert(jar.total_size <= 24);
	vitals_cookie_jar_clear(&jar);
	jar.max_num = 300, jar.max_per_domain = 50, jar.max_size = 4096, jar.total_max_size = 0x14000;
	assert(blocks == 0);
}

/* Memory running out at each allocation: nothing half-stored, nothing kept */
static void test_no_memory(void)
{
	for (int i = 0; i < 5; ++i) {
		allocations_left = i;
		assert(set("www.a.com", "/x/y", "n=v; Domain=a.com; Path=/x") == VITALS_COOKIE_NO_MEMORY);
		assert(set("www.a.com", "/x/y", "n=v") == VITALS_COOKIE_NO_MEMORY);
		assert(blocks == 0 && jar.count == 0);
	}
	allocations_left = 5;
	assert(set("www.a.com", "/x/y", "n=v; Domain=a.com; Path=/x") == VITALS_COOKIE_OK);
	sent("a.com", "/x", 0, NULL);
	allocations_left = -1;
	sent("a.com", "/x", 0, "n=v");
	vitals_cookie_jar_clear(&jar);
	assert(blocks == 0);
}

int main(void)
{
	test_dates();
	test_store();
	test_expiry();
	test_limits();
	test_no_memory();
	puts("cookies: PASS");
	return 0;
}
