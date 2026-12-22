#include "vitals/http_date.h"

/* Past any date there is, and small enough for the sums below */
#define NUMBER_MAX 100000

static int digit(char c)
{
	return c >= '0' && c <= '9';
}

static int letter(char c)
{
	return (c | 32) >= 'a' && (c | 32) <= 'z';
}

/* The digits at *at, moved past them. Not inlined at each of its uses: the modules are kept small */
static __attribute__((noinline)) int number(const char **at, const char *end)
{
	int value = 0;
	for (; *at < end && digit(**at); ++*at)
		if (value < NUMBER_MAX)
			value = value * 10 + (**at - '0');
	return value < NUMBER_MAX ? value : NUMBER_MAX;
}

/* Days from 1970-01-01 to a date, the year not negative (Howard Hinnant's) */
static int days_from_civil(int year, int month, int day)
{
	/* From March, 400 years on so that it's never negative */
	year += 400 - (month <= 2);
	int day_of_year = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
	return year * 365 + year / 4 - year / 100 + year / 400 + day_of_year - 719468 - 146097;
}

int vitals_http_date(const char *text, size_t length, long long *seconds)
{
	static const char months[] = "janfebmaraprmayjunjulaugsepoctnovdec";
	const char *end = text + length;
	int day = -1, month = -1, year = -1, time[3] = {-1, 0, 0};

	while (text < end) {
		const char *start = text;
		if (digit(*text)) {
			int value = number(&text, end), digits = (int)(text - start);
			if (text < end && *text == ':' && time[0] < 0) {
				time[0] = value;
				for (int part = 1; part < 3 && text < end && *text == ':'; ++part) {
					++text;
					time[part] = number(&text, end);
				}
			} else if (day < 0 && digits <= 2)
				day = value;
			else if (year < 0)
				year = digits > 2 ? value : value < 70 ? 2000 + value : 1900 + value;
		} else if (letter(*text)) {
			while (text < end && letter(*text))
				++text;
			if (text - start >= 3 && month < 0)
				for (int i = 0; i < 12; ++i)
					if ((start[0] | 32) == months[i * 3] && (start[1] | 32) == months[i * 3 + 1] &&
					    (start[2] | 32) == months[i * 3 + 2])
						month = i + 1;
		} else
			++text;
	}
	/* 60 for a leap second */
	if (day < 1 || day > 31 || month < 1 || year < 0 || time[0] < 0 || time[0] > 23 || time[1] > 59 || time[2] > 60)
		return 0;
	*seconds = days_from_civil(year, month, day) * 86400ll + (time[0] * 3600 + time[1] * 60 + time[2]);
	return 1;
}
