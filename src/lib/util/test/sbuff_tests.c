/*
 *   This library is free software; you can redistribute it and/or
 *   modify it under the terms of the GNU Lesser General Public
 *   License as published by the Free Software Foundation; either
 *   version 2.1 of the License, or (at your option) any later version.
 *
 *   This library is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 *   Lesser General Public License for more details.
 *
 *   You should have received a copy of the GNU Lesser General Public
 *   License along with this library; if not, write to the Free Software
 *   Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

/** Tests for a generic string buffer structure for string printing and parsing
 *
 * @file src/lib/util/test//sbuff_tests.c
 *
 * @copyright 2020 Arran Cudbard-Bell <a.cudbardb@freeradius.org>
 */
#include "acutest_common_init.h"
#include "acutest_helpers.h"

#include <freeradius-devel/util/sbuff.h>

/*
 *	The clang static analyser does not inline acutest_check_(), which
 *	is variadic and large, so the analyser cannot see that TEST_ASSERT()
 *	aborts the test.  The analyser then follows the path where the
 *	allocation failed into the rest of the test and reports arithmetic
 *	on the zeroed buffer.  MEM() exits through a function that the
 *	analyser models as never returning, so MEM() wraps the talloc
 *	buffer inits below instead of TEST_ASSERT().
 */

#define TEST_SBUFF_LEN(_sbuff, _num) \
do { \
	size_t _len; \
	_len = talloc_array_length((_sbuff)->buff); \
	TEST_CHECK(_len == (size_t)_num); \
	TEST_MSG("Expected length : %zu", (size_t)_num); \
	TEST_MSG("Got length      : %zu", _len); \
} while(0)

#define TEST_SBUFF_USED(_sbuff, _num) \
do { \
	size_t _len; \
	_len = fr_sbuff_used(_sbuff); \
	TEST_CHECK(_len == (size_t)_num); \
	TEST_MSG("Expected length : %zu", (size_t)_num); \
	TEST_MSG("Got length      : %zu", _len); \
} while(0)

static void test_parse_init(void)
{
	char const	in[] = "i am a test string";
	fr_sbuff_t	sbuff;

	TEST_CASE("Parse init with size");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);

	TEST_CHECK(sbuff.start == in);
	TEST_CHECK(sbuff.p == in);
	TEST_CHECK(sbuff.end == in + (sizeof(in) - 1));

	TEST_CASE("Parse init with end");
	fr_sbuff_init_in(&sbuff, in, in + strlen(in));

	TEST_CHECK(sbuff.start == in);
	TEST_CHECK(sbuff.p == in);
	TEST_CHECK(sbuff.end == in + strlen(in));

	TEST_CASE("Parse init with const end");
	fr_sbuff_init_in(&sbuff, in, (char const *)(in + strlen(in)));

	TEST_CHECK(sbuff.start == in);
	TEST_CHECK(sbuff.p == in);
	TEST_CHECK(sbuff.end == in + strlen(in));
}

static void test_is_char(void)
{
	char const		in[] = "i am a test string";
	fr_sbuff_t		sbuff;
	fr_sbuff_marker_t	marker;

	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK(fr_sbuff_is_char(&sbuff, 'i') == true);
	TEST_CHECK(!fr_sbuff_is_char(&sbuff, 'z'));

	fr_sbuff_advance(&sbuff, 2);
	TEST_CHECK(!fr_sbuff_is_char(&sbuff, 'i'));
	TEST_CHECK(fr_sbuff_is_char(&sbuff, 'a') == true);

	fr_sbuff_advance(&sbuff, 15);
	TEST_CHECK(fr_sbuff_is_char(&sbuff, 'g') == true);
	fr_sbuff_marker(&marker, &sbuff);
	TEST_CHECK(fr_sbuff_is_char(&marker, 'g') == true);

	/*
	 *	Ensure that after advancing the buffer past
	 *	the end, the marker can still be correctly
	 *	tested
	 */
	fr_sbuff_advance(&sbuff, 1);
	TEST_CHECK(!fr_sbuff_is_char(&sbuff, 'g'));
	TEST_CHECK(fr_sbuff_is_char(&marker, 'g') == true);
}

static void test_bstrncpy_exact(void)
{
	char const	in[] = "i am a test string";
	char const	in_long[] = "i am a longer test string";
	char		out[18 + 1] = "";
	char		out_long[32 + 1] = "";
	fr_sbuff_t	sbuff;
	fr_sbuff_err_t	ret;

	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);

	TEST_CASE("Copy 5 bytes to out");
	ret = fr_sbuff_out_bstrncpy_exact(&FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 5);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_STRCMP(out, "i am ");
	TEST_CHECK_STRCMP(sbuff.p, "a test string");

	TEST_CASE("Copy 13 bytes to out");
	ret = fr_sbuff_out_bstrncpy_exact(&FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 13);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_STRCMP(out, "a test string");
	TEST_CHECK_STRCMP(sbuff.p, "");
	TEST_CHECK(sbuff.p == sbuff.end);

	TEST_CASE("Copy would overrun input");
	out[0] = 'a';
	ret = fr_sbuff_out_bstrncpy_exact(&FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 1);
	TEST_CHECK_RET(ret, FR_SBUFF_ERR_INPUT_SHORT);
	TEST_CHECK(out[0] == '\0');	/* nothing left in out */
	TEST_CHECK(sbuff.p == sbuff.end);

	TEST_CASE("Copy would overrun input part way through");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	fr_sbuff_advance(&sbuff, 12);
	out[0] = 'a';
	ret = fr_sbuff_out_bstrncpy_exact(&FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 7);
	TEST_CHECK_RET(ret, FR_SBUFF_ERR_INPUT_SHORT);
	TEST_CHECK(out[0] == '\0');	/* partial copy removed */
	TEST_CHECK_STRCMP(sbuff.p, "string");	/* input not advanced */

	TEST_CASE("Copy would overrun output");
	fr_sbuff_init_in(&sbuff, in_long, sizeof(in_long) - 1);
	ret = fr_sbuff_out_bstrncpy_exact(&FR_SBUFF_OUT(out, sizeof(out)), &sbuff, SIZE_MAX);
	TEST_CHECK_RET(ret, FR_SBUFF_ERR_NO_SPACE);
	TEST_CHECK(out[0] == '\0');	/* partial copy removed */
	TEST_CHECK(sbuff.p == sbuff.start);

	TEST_CASE("SIZE_MAX copies the whole input");
	fr_sbuff_set_to_start(&sbuff);
	ret = fr_sbuff_out_bstrncpy_exact(&FR_SBUFF_OUT(out_long, sizeof(out_long)), &sbuff, SIZE_MAX);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_STRCMP(out_long, in_long);
	TEST_CHECK(sbuff.p == sbuff.end);

	TEST_CASE("Zero length output buffer");
	fr_sbuff_set_to_start(&sbuff);
	out[0] = 'a';
	ret = fr_sbuff_out_bstrncpy_exact(&FR_SBUFF_OUT(out, (size_t)1), &sbuff, SIZE_MAX);
	TEST_CHECK_RET(ret, FR_SBUFF_ERR_NO_SPACE);
	TEST_CHECK(out[0] == '\0');	/* should be set to \0 */
	TEST_CHECK(sbuff.p == sbuff.start);

	TEST_CASE("Zero length size");
	fr_sbuff_set_to_start(&sbuff);
	out[0] = 'a';
	ret = fr_sbuff_out_bstrncpy_exact(&FR_SBUFF_OUT(out, (size_t)1), &sbuff, 0);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK(out[0] == '\0');	/* should be set to \0 */
	TEST_CHECK(sbuff.p == sbuff.start);
}

static void test_bstrncpy(void)
{
	char const	in[] = "i am a test string";
	char const	in_long[] = "i am a longer test string";
	char		out[18 + 1] = "";
	fr_sbuff_t	sbuff;
	fr_sbuff_err_t	ret;
	size_t		len;

	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);

	TEST_CASE("Copy 5 bytes to out");
	ret = fr_sbuff_out_bstrncpy(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 5);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 5);
	TEST_CHECK_STRCMP(out, "i am ");
	TEST_CHECK_STRCMP(sbuff.p, "a test string");

	TEST_CASE("Copy 13 bytes to out");
	ret = fr_sbuff_out_bstrncpy(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 13);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 13);
	TEST_CHECK_STRCMP(out, "a test string");
	TEST_CHECK_STRCMP(sbuff.p, "");
	TEST_CHECK(sbuff.p == sbuff.end);

	TEST_CASE("Copy would overrun input");
	ret = fr_sbuff_out_bstrncpy(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 1);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 0);
	TEST_CHECK(sbuff.p == sbuff.end);

	TEST_CASE("Copy would overrun output (and SIZE_MAX special value)");
	fr_sbuff_init_in(&sbuff, in_long, sizeof(in_long) - 1);

	ret = fr_sbuff_out_bstrncpy(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, SIZE_MAX);
	TEST_CHECK_RET(ret, FR_SBUFF_ERR_NO_SPACE);
	TEST_CHECK_LEN(len, 18);
	TEST_CHECK_STRCMP(out, "i am a longer test");
	TEST_CHECK_STRCMP(sbuff.p, " string");	/* Left at the first byte not copied */

	TEST_CASE("Zero length output buffer");
	fr_sbuff_set_to_start(&sbuff);
	out[0] = 'a';
	ret = fr_sbuff_out_bstrncpy(&len, &FR_SBUFF_OUT(out, (size_t)1), &sbuff, SIZE_MAX);
	TEST_CHECK_RET(ret, FR_SBUFF_ERR_NO_SPACE);
	TEST_CHECK_LEN(len, 0);
	TEST_CHECK(out[0] == '\0');	/* should be set to \0 */
	TEST_CHECK(sbuff.p == sbuff.start);

	TEST_CASE("Zero length size");
	fr_sbuff_set_to_start(&sbuff);
	out[0] = 'a';
	ret = fr_sbuff_out_bstrncpy(&len, &FR_SBUFF_OUT(out, (size_t)1), &sbuff, 0);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 0);
	TEST_CHECK(out[0] == '\0');	/* should be set to \0 */
	TEST_CHECK(sbuff.p == sbuff.start);

	TEST_CASE("Length may be NULL");
	fr_sbuff_set_to_start(&sbuff);
	ret = fr_sbuff_out_bstrncpy(NULL, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 5);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_STRCMP(out, "i am ");
}

static bool allow_lowercase_and_space[SBUFF_CHAR_CLASS] = {
	['a'] = true, ['b'] = true, ['c'] = true, ['d'] = true, ['e'] = true,
	['f'] = true, ['g'] = true, ['h'] = true, ['i'] = true, ['j'] = true,
	['k'] = true, ['l'] = true, ['m'] = true, ['n'] = true, ['o'] = true,
	['p'] = true, ['q'] = true, ['r'] = true, ['s'] = true, ['t'] = true,
	['u'] = true, ['v'] = true, ['w'] = true, ['x'] = true, ['y'] = true,
	['z'] = true, [' '] = true
};

static bool allow_lowercase_and_space_no_t[SBUFF_CHAR_CLASS] = {
	['a'] = true, ['b'] = true, ['c'] = true, ['d'] = true, ['e'] = true,
	['f'] = true, ['g'] = true, ['h'] = true, ['i'] = true, ['j'] = true,
	['k'] = true, ['l'] = true, ['m'] = true, ['n'] = true, ['o'] = true,
	['p'] = true, ['q'] = true, ['r'] = true, ['s'] = true, ['t'] = false,
	['u'] = true, ['v'] = true, ['w'] = true, ['x'] = true, ['y'] = true,
	['z'] = true, [' '] = true
};

static void test_bstrncpy_allowed(void)
{
	char const	in[] = "i am a test string";
	char const	in_long[] = "i am a longer test string";
	char		out[18 + 1] = "";
	fr_sbuff_t	sbuff;
	fr_sbuff_err_t	ret;
	size_t		len;

	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);

	/*
	 *	Should behave identically to bstrncpy
	 *	where there's no restrictions on char
	 *	set.
	 */
	TEST_CASE("Copy 5 bytes to out");
	ret = fr_sbuff_out_bstrncpy_allowed(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 5, allow_lowercase_and_space);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 5);
	TEST_CHECK_STRCMP(out, "i am ");
	TEST_CHECK_STRCMP(sbuff.p, "a test string");

	TEST_CASE("Copy 13 bytes to out");
	ret = fr_sbuff_out_bstrncpy_allowed(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 13, allow_lowercase_and_space);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 13);
	TEST_CHECK_STRCMP(out, "a test string");
	TEST_CHECK_STRCMP(sbuff.p, "");
	TEST_CHECK(sbuff.p == sbuff.end);

	TEST_CASE("Copy would overrun input");
	ret = fr_sbuff_out_bstrncpy_allowed(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 1, allow_lowercase_and_space);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 0);
	TEST_CHECK(sbuff.p == sbuff.end);

	TEST_CASE("Copy would overrun output (and SIZE_MAX special value)");
	fr_sbuff_init_in(&sbuff, in_long, sizeof(in_long));

	ret = fr_sbuff_out_bstrncpy_allowed(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, SIZE_MAX, allow_lowercase_and_space);
	TEST_CHECK_RET(ret, FR_SBUFF_ERR_NO_SPACE);
	TEST_CHECK_LEN(len, 18);
	TEST_CHECK_STRCMP(out, "i am a longer test");

	TEST_CASE("Zero length output buffer");
	fr_sbuff_set_to_start(&sbuff);
	out[0] = 'a';
	ret = fr_sbuff_out_bstrncpy_allowed(&len, &FR_SBUFF_OUT(out, (size_t)1), &sbuff, SIZE_MAX, allow_lowercase_and_space);
	TEST_CHECK_RET(ret, FR_SBUFF_ERR_NO_SPACE);
	TEST_CHECK_LEN(len, 0);
	TEST_CHECK(out[0] == '\0');	/* should be set to \0 */
	TEST_CHECK(sbuff.p == sbuff.start);

	TEST_CASE("Zero length size");
	fr_sbuff_set_to_start(&sbuff);
	out[0] = 'a';
	ret = fr_sbuff_out_bstrncpy_allowed(&len, &FR_SBUFF_OUT(out, (size_t)1), &sbuff, 0, allow_lowercase_and_space);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 0);
	TEST_CHECK(out[0] == '\0');	/* should be set to \0 */
	TEST_CHECK(sbuff.p == sbuff.start);

	/*
	 *	Check copy stops early
	 */
	TEST_CASE("Copy until first t");
	fr_sbuff_set_to_start(&sbuff);
	ret = fr_sbuff_out_bstrncpy_allowed(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, SIZE_MAX,
					    allow_lowercase_and_space_no_t);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 14);
	TEST_CHECK_STRCMP(out, "i am a longer ");

	TEST_CASE("Copy until first t with length constraint (same len as token)");
	fr_sbuff_set_to_start(&sbuff);
	ret = fr_sbuff_out_bstrncpy_allowed(&len, &FR_SBUFF_OUT(out, 15), &sbuff, SIZE_MAX,
					    allow_lowercase_and_space_no_t);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 14);
	TEST_CHECK_STRCMP(out, "i am a longer ");

	TEST_CASE("Copy until first t with length constraint (one shorter than token)");
	fr_sbuff_set_to_start(&sbuff);
	ret = fr_sbuff_out_bstrncpy_allowed(&len, &FR_SBUFF_OUT(out, 14), &sbuff, SIZE_MAX,
					    allow_lowercase_and_space_no_t);
	TEST_CHECK_RET(ret, FR_SBUFF_ERR_NO_SPACE);
	TEST_CHECK_LEN(len, 13);
	TEST_CHECK_STRCMP(out, "i am a longer");

	TEST_CASE("Zero length token (should still be terminated)");
	fr_sbuff_set_to_start(&sbuff);
	ret = fr_sbuff_out_bstrncpy_allowed(&len, &FR_SBUFF_OUT(out, 14), &sbuff, SIZE_MAX,
					    (bool[SBUFF_CHAR_CLASS]){});
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 0);
	TEST_CHECK_STRCMP(out, "");
}

static void test_bstrncpy_until(void)
{
	char const	in[] = "i am a test string";
	char const	in_long[] = "i am a longer test string";
	char		out[18 + 1] = "";
	fr_sbuff_t	sbuff;
	fr_sbuff_err_t	ret;
	size_t		len;

	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);

	/*
	 *	Should behave identically to bstrncpy
	 *	where there's no restrictions on char
	 *	set.
	 */
	TEST_CASE("Copy 5 bytes to out");
	ret = fr_sbuff_out_bstrncpy_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 5, NULL, NULL);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 5);
	TEST_CHECK_STRCMP(out, "i am ");
	TEST_CHECK_STRCMP(sbuff.p, "a test string");

	TEST_CASE("Copy 13 bytes to out");
	ret = fr_sbuff_out_bstrncpy_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 13, NULL, NULL);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 13);
	TEST_CHECK_STRCMP(out, "a test string");
	TEST_CHECK_STRCMP(sbuff.p, "");
	TEST_CHECK(sbuff.p == sbuff.end);

	TEST_CASE("Copy would overrun input");
	ret = fr_sbuff_out_bstrncpy_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 1, NULL, NULL);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 0);
	TEST_CHECK(sbuff.p == sbuff.end);

	TEST_CASE("Check escapes");
	fr_sbuff_set_to_start(&sbuff);
	ret = fr_sbuff_out_bstrncpy_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, SIZE_MAX,
					  &FR_SBUFF_TERM("g"), &(fr_sbuff_unescape_rules_t){ .chr = 'n' });
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 18);
	TEST_CHECK_STRCMP(out, "i am a test string");
	TEST_CHECK_STRCMP(sbuff.p, "");

	TEST_CASE("Copy would overrun output (and SIZE_MAX special value)");
	fr_sbuff_init_in(&sbuff, in_long, sizeof(in_long) - 1);

	ret = fr_sbuff_out_bstrncpy_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, SIZE_MAX, NULL, NULL);
	TEST_CHECK_RET(ret, FR_SBUFF_ERR_NO_SPACE);
	TEST_CHECK_LEN(len, 18);
	TEST_CHECK_STRCMP(out, "i am a longer test");

	TEST_CASE("Zero length output buffer");
	fr_sbuff_set_to_start(&sbuff);
	out[0] = 'a';
	ret = fr_sbuff_out_bstrncpy_until(&len, &FR_SBUFF_OUT(out, (size_t)1), &sbuff, SIZE_MAX, NULL, NULL);
	TEST_CHECK_RET(ret, FR_SBUFF_ERR_NO_SPACE);
	TEST_CHECK_LEN(len, 0);
	TEST_CHECK(out[0] == '\0');	/* should be set to \0 */
	TEST_CHECK(sbuff.p == sbuff.start);

	TEST_CASE("Zero length size");
	fr_sbuff_set_to_start(&sbuff);
	out[0] = 'a';
	ret = fr_sbuff_out_bstrncpy_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 0, NULL, NULL);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 0);
	TEST_CHECK(out[0] == '\0');	/* should be set to \0 */
	TEST_CHECK(sbuff.p == sbuff.start);

	/*
	 *	Check copy stops early
	 */
	TEST_CASE("Copy until first t");
	fr_sbuff_set_to_start(&sbuff);
	ret = fr_sbuff_out_bstrncpy_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, SIZE_MAX, &FR_SBUFF_TERM("t"), NULL);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 14);
	TEST_CHECK_STRCMP(out, "i am a longer ");

	TEST_CASE("Copy until first t with length constraint (same len as token)");
	fr_sbuff_set_to_start(&sbuff);
	ret = fr_sbuff_out_bstrncpy_until(&len, &FR_SBUFF_OUT(out, 15), &sbuff, SIZE_MAX, &FR_SBUFF_TERM("t"), NULL);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 14);
	TEST_CHECK_STRCMP(out, "i am a longer ");

	TEST_CASE("Copy until first t with length constraint (one shorter than token)");
	fr_sbuff_set_to_start(&sbuff);
	ret = fr_sbuff_out_bstrncpy_until(&len, &FR_SBUFF_OUT(out, 14), &sbuff, SIZE_MAX, &FR_SBUFF_TERM("t"), NULL);
	TEST_CHECK_RET(ret, FR_SBUFF_ERR_NO_SPACE);
	TEST_CHECK_LEN(len, 13);
	TEST_CHECK_STRCMP(out, "i am a longer");

	TEST_CASE("Zero length token (should still be terminated)");
	fr_sbuff_set_to_start(&sbuff);
	ret = fr_sbuff_out_bstrncpy_until(&len, &FR_SBUFF_OUT(out, 14), &sbuff, SIZE_MAX, &FR_SBUFF_TERM("i"), NULL);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 0);
	TEST_CHECK_STRCMP(out, "");
}

static void test_unescape_until(void)
{
	char const		in[] = "i am a test string";
	char const		in_long[] = "i am a longer test string";
	char const		in_escapes[] = "i am a |t|est strin|g";
	char const		in_escapes_seq[] = "i |x|0am a |t|est strin|g|x20|040";
	char			out[18 + 1] = "";
	char			escape_out[20 + 1];

	fr_sbuff_t		sbuff;
	fr_sbuff_err_t		ret;
	size_t			len;

	fr_sbuff_unescape_rules_t	rules = {
					.chr = '\\'
				};

	fr_sbuff_unescape_rules_t	pipe_rules = {
					.chr = '|',
					.subs = { ['g'] = 'g', ['|'] = '|'  }
				};

	fr_sbuff_unescape_rules_t	pipe_rules_sub = {
					.chr = '|', .subs = { ['g'] = 'h', ['|'] = '|'  }
				};

	fr_sbuff_unescape_rules_t	pipe_rules_sub_hex = {
					.chr = '|',
					.subs = { ['g'] = 'h', ['|'] = '|'  },
					.do_hex = true
				};

	fr_sbuff_unescape_rules_t	pipe_rules_sub_oct = {
					.chr = '|',
					.subs = { ['g'] = 'h', ['|'] = '|' },
					.do_oct = true
				};

	fr_sbuff_unescape_rules_t	pipe_rules_both = {
					.chr = '|',
					.subs = { ['g'] = 'h', ['|'] = '|'  },
					.do_hex = true,
					.do_oct = true
				};

	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	/*
	 *	Should behave identically to bstrncpy
	 *	where there's no restrictions on char
	 *	set.
	 */
	TEST_CASE("Copy 5 bytes to out");
	ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 5, NULL, &rules);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 5);
	TEST_CHECK_STRCMP(out, "i am ");
	TEST_CHECK_STRCMP(sbuff.p, "a test string");

	TEST_CASE("Copy 13 bytes to out");
	ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 13, NULL, &rules);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 13);
	TEST_CHECK_STRCMP(out, "a test string");
	TEST_CHECK_STRCMP(sbuff.p, "");
	TEST_CHECK(sbuff.p == sbuff.end);

	TEST_CASE("Copy would overrun input");
	ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 1, NULL, &rules);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 0);
	TEST_CHECK(sbuff.p == sbuff.end);

	TEST_CASE("Copy would overrun output (and SIZE_MAX special value)");
	fr_sbuff_init_in(&sbuff, in_long, sizeof(in_long) - 1);

	ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, SIZE_MAX, NULL, &rules);
	TEST_CHECK_RET(ret, FR_SBUFF_ERR_NO_SPACE);
	TEST_CHECK_LEN(len, 18);
	TEST_CHECK_STRCMP(out, "i am a longer test");
	TEST_CHECK_STRCMP(sbuff.p, " string");	/* Left at the first byte not copied */

	TEST_CASE("Zero length output buffer");
	fr_sbuff_set_to_start(&sbuff);
	out[0] = 'a';
	ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, (size_t)1), &sbuff, SIZE_MAX, NULL, &rules);
	TEST_CHECK_RET(ret, FR_SBUFF_ERR_NO_SPACE);
	TEST_CHECK_LEN(len, 0);
	TEST_CHECK(out[0] == '\0');	/* should be set to \0 */
	TEST_CHECK(sbuff.p == sbuff.start);

	TEST_CASE("Zero length size");
	fr_sbuff_set_to_start(&sbuff);
	out[0] = 'a';
	ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 0, NULL, &rules);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 0);
	TEST_CHECK(out[0] == '\0');	/* should be set to \0 */
	TEST_CHECK(sbuff.p == sbuff.start);

	/*
	 *	Check copy stops early
	 */
	TEST_CASE("Copy until first t");
	fr_sbuff_set_to_start(&sbuff);
	ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, SIZE_MAX,
					  &FR_SBUFF_TERM("t"), &rules);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 14);
	TEST_CHECK_STRCMP(out, "i am a longer ");

	TEST_CASE("Copy until first t with length constraint (same len as token)");
	fr_sbuff_set_to_start(&sbuff);
	ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, 15), &sbuff, SIZE_MAX,
					  &FR_SBUFF_TERM("t"), &rules);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 14);
	TEST_CHECK_STRCMP(out, "i am a longer ");

	TEST_CASE("Copy until first t with length constraint (one shorter than token)");
	fr_sbuff_set_to_start(&sbuff);
	ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, 14), &sbuff, SIZE_MAX,
					  &FR_SBUFF_TERM("t"), &rules);
	TEST_CHECK_RET(ret, FR_SBUFF_ERR_NO_SPACE);
	TEST_CHECK_LEN(len, 13);
	TEST_CHECK_STRCMP(out, "i am a longer");

	TEST_CASE("Zero length token (should still be terminated)");
	fr_sbuff_set_to_start(&sbuff);
	ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, 14), &sbuff, SIZE_MAX,
					  &FR_SBUFF_TERM("i"), &rules);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 0);
	TEST_CHECK_STRCMP(out, "");

	/*
	 *	Escapes and substitution
	 */
	TEST_CASE("Escape with substitution to same char");
	fr_sbuff_init_in(&sbuff, in_escapes, sizeof(in_escapes) - 1);
	ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(escape_out, sizeof(escape_out)), &sbuff, SIZE_MAX,
					  &FR_SBUFF_TERM("g"), &pipe_rules);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 20);
	TEST_CHECK_STRCMP(escape_out, "i am a |t|est string");
	TEST_CHECK_STRCMP(sbuff.p, "");

	TEST_CASE("Escape with substitution to different char");
	fr_sbuff_init_in(&sbuff, in_escapes, sizeof(in_escapes) - 1);
	ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(escape_out, sizeof(escape_out)), &sbuff, SIZE_MAX,
					  &FR_SBUFF_TERM("g"), &pipe_rules_sub);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 20);
	TEST_CHECK_STRCMP(escape_out, "i am a |t|est strinh");
	TEST_CHECK_STRCMP(sbuff.p, "");

	{
		char	tmp_out[24 + 1];

		TEST_CASE("Escape with hex substitutions (insufficient output space)");
		fr_sbuff_init_in(&sbuff, in_escapes_seq, sizeof(in_escapes_seq) - 1);
		ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(tmp_out, sizeof(tmp_out)), &sbuff, SIZE_MAX,
						  &FR_SBUFF_TERM("g"), &pipe_rules_sub_hex);
		TEST_CHECK_RET(ret, FR_SBUFF_ERR_NO_SPACE);
		TEST_CHECK_LEN(len, 24);
		TEST_CHECK_STRCMP(tmp_out, "i |x|0am a |t|est strinh");
		TEST_CHECK_STRCMP(sbuff.p, "|x20|040");
	}

	{
		char	tmp_out[25 + 1];

		/*
		 *	Space for the hex escape, but not the trailing
		 *	octal sequence which is copied literally.
		 */
		TEST_CASE("Escape with hex substitutions (sufficient output space for the hex escape)");
		fr_sbuff_init_in(&sbuff, in_escapes_seq, sizeof(in_escapes_seq) - 1);
		ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(tmp_out, sizeof(tmp_out)), &sbuff, SIZE_MAX,
						  &FR_SBUFF_TERM("g"), &pipe_rules_sub_hex);
		TEST_CHECK_RET(ret, FR_SBUFF_ERR_NO_SPACE);
		TEST_CHECK_LEN(len, 25);
		TEST_CHECK_STRCMP(tmp_out, "i |x|0am a |t|est strinh ");
		TEST_CHECK_STRCMP(sbuff.p, "|040");
	}

	{
		char	tmp_out[28 + 1];

		TEST_CASE("Escape with oct substitutions (insufficient output space)");
		fr_sbuff_init_in(&sbuff, in_escapes_seq, sizeof(in_escapes_seq) - 1);
		ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(tmp_out, sizeof(tmp_out)), &sbuff, SIZE_MAX,
						  &FR_SBUFF_TERM("g"), &pipe_rules_sub_oct);
		TEST_CHECK_RET(ret, FR_SBUFF_ERR_NO_SPACE);
		TEST_CHECK_LEN(len, 28);
		TEST_CHECK_STRCMP(tmp_out, "i |x|0am a |t|est strinh|x20");
		TEST_CHECK_STRCMP(sbuff.p, "|040");
	}

	{
		char	tmp_out[29 + 1];

		TEST_CASE("Escape with oct substitutions (sufficient output space)");
		fr_sbuff_init_in(&sbuff, in_escapes_seq, sizeof(in_escapes_seq) - 1);
		ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(tmp_out, sizeof(tmp_out)), &sbuff, SIZE_MAX,
						  &FR_SBUFF_TERM("g"), &pipe_rules_sub_oct);
		TEST_CHECK_RET(ret, FR_SBUFF_OK);
		TEST_CHECK_LEN(len, 29);
		TEST_CHECK_STRCMP(tmp_out, "i |x|0am a |t|est strinh|x20 ");
		TEST_CHECK_STRCMP(sbuff.p, "");
	}

	{
		char	tmp_out[26 + 1];

		TEST_CASE("Escape with hex and oct substitutions (sufficient output space)");
		fr_sbuff_init_in(&sbuff, in_escapes_seq, sizeof(in_escapes_seq) - 1);
		ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(tmp_out, sizeof(tmp_out)), &sbuff, SIZE_MAX,
						  &FR_SBUFF_TERM("g"), &pipe_rules_both);
		TEST_CHECK_RET(ret, FR_SBUFF_OK);
		TEST_CHECK_LEN(len, 26);
		TEST_CHECK_STRCMP(tmp_out, "i |x|0am a |t|est strinh  ");
		TEST_CHECK_STRCMP(sbuff.p, "");
	}

	{
		char		tmp_out[2 + 1];
		char const	in_escapes_collapse[] = "||";

		TEST_CASE("Collapse double escapes");
		fr_sbuff_init_in(&sbuff, in_escapes_collapse, sizeof(in_escapes_collapse) - 1);
		ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(tmp_out, sizeof(tmp_out)),
						  &sbuff, SIZE_MAX, NULL, &pipe_rules);
		TEST_CHECK_RET(ret, FR_SBUFF_OK);
		TEST_CHECK_LEN(len, 1);
		TEST_CHECK_STRCMP(tmp_out, "|");
		TEST_CHECK_STRCMP(sbuff.p, "");
	}

	{
		char	in_escapes_collapse[] = "||foo||";

		TEST_CASE("Collapse double escapes overlapping");
		fr_sbuff_init_in(&sbuff, in_escapes_collapse, sizeof(in_escapes_collapse) - 1);
		ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(in_escapes_collapse, sizeof(in_escapes_collapse)),
						  &sbuff, SIZE_MAX, NULL, &pipe_rules);
		TEST_CHECK_RET(ret, FR_SBUFF_OK);
		TEST_CHECK_LEN(len, 5);
		TEST_CHECK_STRCMP(in_escapes_collapse, "|foo|");
		TEST_CHECK_STRCMP(sbuff.p, "");
	}

	{
		char		tmp_out[30 + 1];

		fr_sbuff_unescape_rules_t double_quote_rules = {
			.chr = '\\',
			.subs = {
				['a'] = '\a',
				['b'] = '\b',
				['e'] = '\\',
				['n'] = '\n',
				['r'] = '\r',
				['t'] = '\t',
				['v'] = '\v',
				['\\'] = '\\',
				['"'] = '"'	/* Quoting char */
			},
			.do_hex = true,
			.do_oct = true
		};

		char const	in_escapes_unit[] =
			"0x01\\001"
			"0x07\\007"
			"0x0A\\n"
			"0x0D\\r"
			"\\\"\\\""
			"0xb0"
			"\\260\\xb0";

		char const	expected[] = {
			'0', 'x', '0', '1', '\001',
			'0', 'x', '0', '7', '\007',
			'0', 'x', '0', 'A', '\n',
			'0', 'x', '0', 'D', '\r',
			'"', '"',
			'0', 'x', 'b', '0',
			'\260', '\xb0', '\0'
		};

		TEST_CASE("Check unit test test strings");
		fr_sbuff_init_in(&sbuff, in_escapes_unit, sizeof(in_escapes_unit) - 1);
		ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(tmp_out, sizeof(tmp_out)), &sbuff, SIZE_MAX,
						  NULL, &double_quote_rules);
		TEST_CHECK_RET(ret, FR_SBUFF_OK);
		TEST_CHECK_LEN(len, 28);
		TEST_CHECK_STRCMP(tmp_out, expected);
		TEST_CHECK_STRCMP(sbuff.p, "");
	}

	/*
	 *	Verify dynamic allocation
	 */
	{
		char		*buff;
		char const	in_zero[] = "";

		ret = fr_sbuff_out_aunescape_until(NULL, &buff, &len, &FR_SBUFF_IN(in_zero, sizeof(in_zero) - 1), SIZE_MAX,
						   NULL, &pipe_rules);
		TEST_CHECK_RET(ret, FR_SBUFF_OK);
		TEST_CHECK_LEN(len, 0);
		talloc_get_type_abort(buff, char);
		TEST_CHECK_LEN(talloc_array_length(buff), 1);
		talloc_free(buff);
	}
}

/** Check that a hex or octal escape sequence cannot consume more input than "len" allows
 *
 * fr_sbuff_out_unescape_until() bounds the input it consumes with a marker placed
 * "len" bytes ahead of the start.  The escape sequences are the one place where
 * the input is advanced by more than a byte at a time, so they are the one place
 * where the marker can be stepped over.
 *
 * An escape sequence which does not fit within "len" is not a complete escape
 * sequence, and is copied out as-is.  That is the same thing which happens to an
 * incomplete escape sequence at the end of the input.
 */
static void test_unescape_until_escape_bounds(void)
{
	char				out[24 + 1] = "";
	fr_sbuff_t			sbuff;
	fr_sbuff_err_t			ret;
	size_t				len;

	char const			in_hex[] = "|x41|x42|x43";
	char const			in_oct[] = "|101|102|103";

	fr_sbuff_unescape_rules_t	hex_rules = {
					.chr = '|',
					.subs = { ['|'] = '|' },
					.do_hex = true
				};

	fr_sbuff_unescape_rules_t	oct_rules = {
					.chr = '|',
					.subs = { ['|'] = '|' },
					.do_oct = true
				};

	TEST_CASE("Hex, no limit");
	fr_sbuff_init_in(&sbuff, in_hex, sizeof(in_hex) - 1);
	ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, SIZE_MAX, NULL, &hex_rules);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 3);
	TEST_CHECK_STRCMP(out, "ABC");
	TEST_CHECK_LEN(fr_sbuff_used(&sbuff), 12);

	TEST_CASE("Hex, limit falls on the end of an escape sequence");
	fr_sbuff_init_in(&sbuff, in_hex, sizeof(in_hex) - 1);
	ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 4, NULL, &hex_rules);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 1);
	TEST_CHECK_STRCMP(out, "A");
	TEST_CHECK_LEN(fr_sbuff_used(&sbuff), 4);

	TEST_CASE("Hex, limit falls on the escape char");
	fr_sbuff_init_in(&sbuff, in_hex, sizeof(in_hex) - 1);
	ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 5, NULL, &hex_rules);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 2);
	TEST_CHECK_STRCMP(out, "A|");
	TEST_CHECK_LEN(fr_sbuff_used(&sbuff), 5);

	/*
	 *	"|x" is within the limit, but neither hex digit is.
	 */
	TEST_CASE("Hex, limit leaves no room for either hex digit");
	fr_sbuff_init_in(&sbuff, in_hex, sizeof(in_hex) - 1);
	ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 6, NULL, &hex_rules);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 3);
	TEST_CHECK_STRCMP(out, "A|x");
	TEST_CHECK_LEN(fr_sbuff_used(&sbuff), 6);
	TEST_MSG("consumed %zu bytes of input, was allowed 6", fr_sbuff_used(&sbuff));

	/*
	 *	"|x4" is within the limit, the second hex digit is not.
	 */
	TEST_CASE("Hex, limit leaves room for only one hex digit");
	fr_sbuff_init_in(&sbuff, in_hex, sizeof(in_hex) - 1);
	ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 7, NULL, &hex_rules);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 4);
	TEST_CHECK_STRCMP(out, "A|x4");
	TEST_CHECK_LEN(fr_sbuff_used(&sbuff), 7);
	TEST_MSG("consumed %zu bytes of input, was allowed 7", fr_sbuff_used(&sbuff));

	TEST_CASE("Octal, no limit");
	fr_sbuff_init_in(&sbuff, in_oct, sizeof(in_oct) - 1);
	ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, SIZE_MAX, NULL, &oct_rules);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 3);
	TEST_CHECK_STRCMP(out, "ABC");
	TEST_CHECK_LEN(fr_sbuff_used(&sbuff), 12);

	TEST_CASE("Octal, limit falls on the end of an escape sequence");
	fr_sbuff_init_in(&sbuff, in_oct, sizeof(in_oct) - 1);
	ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 4, NULL, &oct_rules);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 1);
	TEST_CHECK_STRCMP(out, "A");
	TEST_CHECK_LEN(fr_sbuff_used(&sbuff), 4);

	/*
	 *	"|10" is within the limit, the third octal digit is not.
	 */
	TEST_CASE("Octal, limit leaves room for only two octal digits");
	fr_sbuff_init_in(&sbuff, in_oct, sizeof(in_oct) - 1);
	ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 7, NULL, &oct_rules);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 4);
	TEST_CHECK_STRCMP(out, "A|10");
	TEST_CHECK_LEN(fr_sbuff_used(&sbuff), 7);
	TEST_MSG("consumed %zu bytes of input, was allowed 7", fr_sbuff_used(&sbuff));

	/*
	 *	Once the input has been stepped over, the "have we reached the
	 *	end" check compares for equality, so it never matches again and
	 *	the rest of the input is consumed too.  Walk every limit and
	 *	check that the input consumed never exceeds the limit.
	 */
	TEST_CASE("No limit is ever exceeded, hex");
	for (size_t i = 0; i <= sizeof(in_hex); i++) {
		fr_sbuff_init_in(&sbuff, in_hex, sizeof(in_hex) - 1);
		ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, i, NULL, &hex_rules);
		TEST_CHECK_RET(ret, FR_SBUFF_OK);
		TEST_CHECK(fr_sbuff_used(&sbuff) <= i);
		TEST_MSG("limit %zu consumed %zu bytes of input", i, fr_sbuff_used(&sbuff));
	}

	TEST_CASE("No limit is ever exceeded, octal");
	for (size_t i = 0; i <= sizeof(in_oct); i++) {
		fr_sbuff_init_in(&sbuff, in_oct, sizeof(in_oct) - 1);
		ret = fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, i, NULL, &oct_rules);
		TEST_CHECK_RET(ret, FR_SBUFF_OK);
		TEST_CHECK(fr_sbuff_used(&sbuff) <= i);
		TEST_MSG("limit %zu consumed %zu bytes of input", i, fr_sbuff_used(&sbuff));
	}
}

static void test_unescape_multi_char_terminals(void)
{
	char const		in[] = "foo, bar, baz```";
	fr_sbuff_t		sbuff;
	fr_sbuff_err_t		ret;
	size_t			len;
	fr_sbuff_term_t		tt = FR_SBUFF_TERMS(
					L(","),
					L("```"),
					L("bad"),
					L("bar"),
					L("boink"),
					L("food"),
					L("nyi")
				);
	char			out[100] = "";

	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);

	ret = fr_sbuff_out_bstrncpy_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, SIZE_MAX, &tt, NULL);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 3);
	TEST_CHECK_STRCMP(out, "foo");

	fr_sbuff_advance(&sbuff, 1);

	ret = fr_sbuff_out_bstrncpy_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, SIZE_MAX, &tt, NULL);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 1);
	TEST_CHECK_STRCMP(out, " ");

	fr_sbuff_advance(&sbuff, 4);

	ret = fr_sbuff_out_bstrncpy_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, SIZE_MAX, &tt, NULL);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 4);
	TEST_CHECK_STRCMP(out, " baz");
}

static void test_eof_terminal(void)
{
	char const		in[] = "foo, bar";
	fr_sbuff_t		sbuff;
	fr_sbuff_err_t		ret;
	size_t			len;
	fr_sbuff_term_t		tt_eof = FR_SBUFF_TERMS(
					L(""),
					L(","),
				);
	fr_sbuff_term_t		tt = FR_SBUFF_TERMS(
					L(",")
				);
	char			out[100] = "";

	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);

	ret = fr_sbuff_out_bstrncpy_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, SIZE_MAX, &tt_eof, NULL);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 3);
	TEST_CHECK_STRCMP(out, "foo");

	fr_sbuff_advance(&sbuff, 1);	/* Advance past comma */

	ret = fr_sbuff_out_bstrncpy_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, SIZE_MAX, &tt_eof, NULL);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 4);
	TEST_CHECK_STRCMP(out, " bar");

	TEST_CHECK(fr_sbuff_is_terminal(&sbuff, &tt_eof) == true);
	TEST_CHECK(fr_sbuff_is_terminal(&sbuff, &tt) == false);
}

/*
 *	fr_sbuff_terminal_search() is called with a `p` that walks
 *	forward independently of in->p (see fr_sbuff_out_bstrncpy_until).
 *	`remaining` must be measured from `p`, not from `in->p` — otherwise
 *	memcmp() can read past in->end when matching a multi-byte terminal
 *	near the visible end of the buffer.
 *
 *	The underlying C string is "abc}xyz" but the sbuff is initialised
 *	to only see the first 4 bytes ("abc}").  With a "}xyz" terminal,
 *	the (buggy) code would happily compare 4 bytes from p='}' against
 *	"}xyz" — reading the "xyz" tail past in->end and reporting a false
 *	match.  The fix clamps the compare to (in->end - p) = 1 byte, so
 *	the partial-prefix match correctly falls through.
 */
static void test_terminal_search_past_visible_end(void)
{
	char const		in[] = "abc}xyz";
	fr_sbuff_t		sbuff;
	fr_sbuff_term_t		tt = FR_SBUFF_TERMS(
					L("}xyz")
				);
	char			out[16] = "";
	fr_sbuff_err_t		ret;
	size_t			len;

	fr_sbuff_init_in(&sbuff, in, (size_t)4);	/* Only "abc}" is visible */

	ret = fr_sbuff_out_bstrncpy_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, SIZE_MAX, &tt, NULL);
	TEST_CHECK_RET(ret, FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 4);
	TEST_CHECK_STRCMP(out, "abc}");
}

/*
 *	Regression: fr_sbuff_terminal_search() did the fast-path "idx[*p]"
 *	dereference before checking whether the buffer was fully consumed.
 *	When "p == in->end" (nothing left) "*p" is one byte past the usable
 *	buffer.  For a non-NUL-terminated sbuff whose end sits on an
 *	allocation boundary that is a 1-byte over-read, which ASAN reports as
 *	a heap-buffer-overflow.
 *
 *	A heap buffer sized exactly to its contents (no trailing '\0') is used
 *	so the byte past "end" lands in an ASAN redzone.
 */
static void test_terminal_search_at_end_no_overrun(void)
{
	size_t const		len = 4;
	char			*buff = malloc(len);	/* exactly len bytes, no NUL */
	fr_sbuff_t		sbuff;
	fr_sbuff_term_t		tt = FR_SBUFF_TERMS(
					L(","),
					L("}"),
				);

	TEST_CHECK(buff != NULL);
	if (!buff) return;
	memcpy(buff, "abcd", len);

	fr_sbuff_init_in(&sbuff, buff, len);
	fr_sbuff_advance(&sbuff, len);		/* Consume everything: in->p == in->end */

	/*
	 *	Must not read *p (one byte past the buffer).  The sbuff is not
	 *	extendable and '\0' is not a terminal, so this is simply "not a
	 *	terminal".
	 */
	TEST_CHECK(fr_sbuff_is_terminal(&sbuff, &tt) == false);

	free(buff);
}

static void test_terminal_merge(void)
{
	size_t i;
	fr_sbuff_term_t a = FR_SBUFF_TERMS(
				L(""),
				L("\t"),
				L("\n"),
				L("\r"),
				L(" "),
				L("!"),
				L("%"),
				L("&"),
				L("*"),
				L("+"),
				L("-"),
				L("/"),
				L("<"),
				L("="),
				L(">"),
				L("^"),
				L("{"),
				L("|"),
				L("~")
			    );
	fr_sbuff_term_t b = FR_SBUFF_TERMS(
				L(""),
				L(")"),
			    );

	fr_sbuff_term_t expect =
			    FR_SBUFF_TERMS(
				L(""),
				L("\t"),
				L("\n"),
				L("\r"),
				L(" "),
				L("!"),
				L("%"),
				L("&"),
				L(")"),
				L("*"),
				L("+"),
				L("-"),
				L("/"),
				L("<"),
				L("="),
				L(">"),
				L("^"),
				L("{"),
				L("|"),
				L("~")
			    );
	fr_sbuff_term_t *result;

	result = fr_sbuff_terminals_amerge(NULL, &a, &b);
	TEST_CHECK_LEN(result->len, expect.len);

	for (i = 0; i < result->len; i++) {
		TEST_CHECK_STRCMP(result->elem[i].str, expect.elem[i].str);
	}

	talloc_free(result);
}

static void test_no_advance(void)
{
	char const	*in = "i am a test string";
	char		out[18 + 1] = "";
	fr_sbuff_t	sbuff;

	fr_sbuff_init_in(&sbuff, in, strlen(in));

	TEST_CASE("Copy 5 bytes to out - no advance");
	TEST_CHECK(sbuff.p == sbuff.start);
	TEST_CHECK_RET(fr_sbuff_out_bstrncpy_exact(&FR_SBUFF_OUT(out, sizeof(out)), &FR_SBUFF(&sbuff), 5), FR_SBUFF_OK);
	TEST_CHECK(strcmp(out, "i am ") == 0);
	TEST_CHECK(sbuff.p == sbuff.start);
}

static void test_talloc_extend(void)
{
	fr_sbuff_t		sbuff;
	fr_sbuff_uctx_talloc_t	tctx;

	TEST_CASE("Initial allocation");
	MEM(fr_sbuff_init_talloc(NULL, &sbuff, &tctx, 32, 50));
	TEST_SBUFF_USED(&sbuff, 0);
	TEST_SBUFF_LEN(&sbuff, 33);

	TEST_CASE("Trim to zero");
	TEST_CHECK(fr_sbuff_trim_talloc(&sbuff, SIZE_MAX) == 0);
	TEST_SBUFF_USED(&sbuff, 0);
	TEST_SBUFF_LEN(&sbuff, 1);

	TEST_CASE("Print string - Should realloc to init");
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff, "0123456789") == 10);
	TEST_CHECK(strcmp(fr_sbuff_start(&sbuff), "0123456789") == 0);
	TEST_SBUFF_USED(&sbuff, 10);
	TEST_SBUFF_LEN(&sbuff, 33);

	TEST_CASE("Trim to strlen");
	TEST_CHECK(fr_sbuff_trim_talloc(&sbuff, SIZE_MAX) == 0);
	TEST_SBUFF_LEN(&sbuff, 11);

	TEST_CASE("Print string - Should realloc to init");
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff, "0123456789") == 10);
	TEST_CHECK(strcmp(fr_sbuff_start(&sbuff), "01234567890123456789") == 0);
	TEST_SBUFF_USED(&sbuff, 20);
	TEST_SBUFF_LEN(&sbuff, 33);

	TEST_CASE("Trim to strlen");
	TEST_CHECK(fr_sbuff_trim_talloc(&sbuff, SIZE_MAX) == 0);
	TEST_SBUFF_LEN(&sbuff, 21);

	TEST_CASE("Print string - Should realloc to double buffer len");
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff, "012345678901234") == 15);
	TEST_CHECK(strcmp(fr_sbuff_start(&sbuff), "01234567890123456789012345678901234") == 0);
	TEST_SBUFF_USED(&sbuff, 35);
	TEST_SBUFF_LEN(&sbuff, 41);

	TEST_CASE("Print string - Should only add a single char, should not extend the buffer");
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff, "A") == 1);
	TEST_CHECK(strcmp(fr_sbuff_start(&sbuff), "01234567890123456789012345678901234A") == 0);
	TEST_SBUFF_USED(&sbuff, 36);
	TEST_SBUFF_LEN(&sbuff, 41);

	TEST_CASE("Print string - Use all available buffer data");
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff, "BCDE") == 4);
	TEST_CHECK(strcmp(fr_sbuff_start(&sbuff), "01234567890123456789012345678901234ABCDE") == 0);
	TEST_SBUFF_USED(&sbuff, 40);
	TEST_SBUFF_LEN(&sbuff, 41);

	TEST_CASE("Print string - Add single char, should trigger doubling constrained by max");
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff, "F") == 1);
	TEST_CHECK(strcmp(fr_sbuff_start(&sbuff), "01234567890123456789012345678901234ABCDEF") == 0);
	TEST_SBUFF_USED(&sbuff, 41);
	TEST_SBUFF_LEN(&sbuff, 51);

	TEST_CASE("Print string - Add data to take us up to max");
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff, "GHIJKLMNO") == 9);
	TEST_CHECK(strcmp(fr_sbuff_start(&sbuff), "01234567890123456789012345678901234ABCDEFGHIJKLMNO") == 0);
	TEST_SBUFF_USED(&sbuff, 50);
	TEST_SBUFF_LEN(&sbuff, 51);

	TEST_CASE("Print string - Add single char, should fail");
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff, "P") == -1);
	TEST_CHECK(strcmp(fr_sbuff_start(&sbuff), "01234567890123456789012345678901234ABCDEFGHIJKLMNO") == 0);
	TEST_SBUFF_USED(&sbuff, 50);
	TEST_SBUFF_LEN(&sbuff, 51);

	TEST_CASE("Trim to strlen (should be noop)");
	TEST_CHECK(fr_sbuff_trim_talloc(&sbuff, SIZE_MAX) == 0);
	TEST_CHECK(strcmp(fr_sbuff_start(&sbuff), "01234567890123456789012345678901234ABCDEFGHIJKLMNO") == 0);
	TEST_SBUFF_USED(&sbuff, 50);
	TEST_SBUFF_LEN(&sbuff, 51);

	talloc_free(sbuff.buff);
}

static void test_talloc_extend_init_zero(void)
{
	fr_sbuff_t		sbuff;
	fr_sbuff_uctx_talloc_t	tctx;

	TEST_CASE("Initial allocation");
	MEM(fr_sbuff_init_talloc(NULL, &sbuff, &tctx, 0, 50));
	TEST_SBUFF_USED(&sbuff, 0);
	TEST_SBUFF_LEN(&sbuff, 1);

	TEST_CASE("Print string - Should alloc one byte");
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff, "A") == 1);
	TEST_CHECK(strcmp(fr_sbuff_start(&sbuff), "A") == 0);
	TEST_SBUFF_USED(&sbuff, 1);
	TEST_SBUFF_LEN(&sbuff, 2);

	TEST_CASE("Print string - Should alloc two bytes");
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff, "BC") == 2);
	TEST_CHECK(strcmp(fr_sbuff_start(&sbuff), "ABC") == 0);
	TEST_SBUFF_USED(&sbuff, 3);
	TEST_SBUFF_LEN(&sbuff, 4);

	TEST_CASE("Print string - Should alloc three bytes");
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff, "D") == 1);
	TEST_CHECK(strcmp(fr_sbuff_start(&sbuff), "ABCD") == 0);
	TEST_SBUFF_USED(&sbuff, 4);
	TEST_SBUFF_LEN(&sbuff, 7);

	talloc_free(sbuff.buff);
}

static void test_talloc_extend_multi_level(void)
{
	fr_sbuff_t		sbuff_0, sbuff_1;
	fr_sbuff_uctx_talloc_t	tctx;

	TEST_CASE("Initial allocation");
	MEM(fr_sbuff_init_talloc(NULL, &sbuff_0, &tctx, 0, 50));
	TEST_SBUFF_USED(&sbuff_0, 0);
	TEST_SBUFF_LEN(&sbuff_0, 1);

	sbuff_1 = FR_SBUFF_BIND_CURRENT(&sbuff_0);
	TEST_CASE("Check sbuff_1 has extend fields set");
	TEST_CHECK(sbuff_0.extend == sbuff_1.extend);
	TEST_CHECK(sbuff_0.uctx == sbuff_1.uctx);
	TEST_CHECK(sbuff_1.parent == &sbuff_0);
	TEST_SBUFF_USED(&sbuff_1, 0);
	TEST_SBUFF_LEN(&sbuff_1, 1);

	TEST_CASE("Print string - Should alloc one byte");
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff_1, "A") == 1);
	TEST_CHECK(strcmp(fr_sbuff_start(&sbuff_1), "A") == 0);
	TEST_SBUFF_USED(&sbuff_0, 1);
	TEST_SBUFF_LEN(&sbuff_0, 2);
	TEST_SBUFF_USED(&sbuff_1, 1);
	TEST_SBUFF_LEN(&sbuff_1, 2);

	TEST_CHECK(sbuff_0.start == sbuff_1.start);
	TEST_CHECK(sbuff_0.end == sbuff_1.end);
	TEST_CHECK(sbuff_0.p == sbuff_1.p);

	talloc_free(sbuff_0.buff);
}

static void test_talloc_extend_with_marker(void)
{
	fr_sbuff_t		sbuff_0, sbuff_1;
	fr_sbuff_marker_t	marker_0, marker_1;
	fr_sbuff_uctx_talloc_t	tctx;

	TEST_CASE("Initial allocation");
	MEM(fr_sbuff_init_talloc(NULL, &sbuff_0, &tctx, 0, 50));
	TEST_SBUFF_USED(&sbuff_0, 0);
	TEST_SBUFF_LEN(&sbuff_0, 1);

	TEST_CASE("Print string - Should alloc one byte");
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff_0, "A") == 1);
	TEST_CHECK_STRCMP(fr_sbuff_start(&sbuff_0), "A");
	TEST_SBUFF_USED(&sbuff_0, 1);
	TEST_SBUFF_LEN(&sbuff_0, 2);

	fr_sbuff_marker(&marker_0, &sbuff_0);
	TEST_CHECK((marker_0.p - sbuff_0.start) == 1);

	TEST_CASE("Print string - Ensure marker is updated");
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff_0, "B") == 1);
	TEST_CHECK_STRCMP(fr_sbuff_start(&sbuff_0), "AB");
	TEST_SBUFF_USED(&sbuff_0, 2);
	TEST_SBUFF_LEN(&sbuff_0, 3);
	TEST_CHECK((marker_0.p - sbuff_0.start) == 1);

	TEST_CASE("Print string - Copy sbuff");
	sbuff_1 = FR_SBUFF_BIND_CURRENT(&sbuff_0);	/* Dup sbuff_0 */
	TEST_CHECK(sbuff_0.p == sbuff_1.start);
	fr_sbuff_marker(&marker_1, &sbuff_1);

	TEST_CHECK((marker_1.p - sbuff_1.start) == 0);
	TEST_CHECK((marker_1.p - sbuff_0.start) == 2);
	TEST_CHECK(sbuff_0.p == sbuff_1.start);

	TEST_CASE("Print string - Trigger re-alloc, ensure all pointers are updated");
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff_1, "C") == 1);
	TEST_CHECK_STRCMP(fr_sbuff_start(&sbuff_1), "C");
	TEST_CHECK(sbuff_0.buff == sbuff_1.buff);
	TEST_CHECK(sbuff_0.p == sbuff_1.start + 1);
	TEST_CHECK((marker_1.p - sbuff_1.start) == 0);
	TEST_CHECK((marker_1.p - sbuff_0.start) == 2);
	TEST_SBUFF_USED(&sbuff_0, 3);
	TEST_SBUFF_LEN(&sbuff_0, 5);

	talloc_free(sbuff_0.buff);
}

static void test_talloc_extend_with_shift(void)
{
	fr_sbuff_t		sbuff;
	fr_sbuff_uctx_talloc_t	tctx;

	TEST_CASE("Intermix shift and extend");
	MEM(fr_sbuff_init_talloc(NULL, &sbuff, &tctx, 4, 8));
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff, "0123") == 4);
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff, "5678") == 4);
	TEST_CHECK(fr_sbuff_shift(&sbuff, 4, false) == 4);
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff, "AAAA") == 4);
	TEST_CHECK(fr_sbuff_shift(&sbuff, 8, false) == 8);
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff, "BBBBBBBB") == 8);

	talloc_free(sbuff.buff);
}

/*
 *	fr_sbuff_used() counts from the sbuff's start pointer to its current
 *	position.  fr_sbuff_used_total() adds the "shifted" counter, which
 *	records how much data has been moved out of the buffer and discarded.
 *
 *	The two come apart as soon as anything is shifted, and which one a
 *	caller wants is not obvious, so pin the behaviour down here.
 */
static void test_shift_used_accounting(void)
{
	fr_sbuff_t		sbuff;
	fr_sbuff_uctx_talloc_t	tctx;

	TEST_CASE("Before any shift, used() and used_total() agree");
	MEM(fr_sbuff_init_talloc(NULL, &sbuff, &tctx, 8, 32));
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff, "01234567") == 8);

	TEST_CHECK_LEN(fr_sbuff_used(&sbuff), 8);
	TEST_CHECK_LEN(fr_sbuff_used_total(&sbuff), 8);
	TEST_CHECK_LEN(fr_sbuff_shifted(&sbuff), 0);

	TEST_CASE("A shift moves data out of the buffer");
	TEST_CHECK_LEN(fr_sbuff_shift(&sbuff, 4, false), 4);

	/*
	 *	This sbuff's start pointer is the beginning of the buffer, so the
	 *	shift cannot move it back any further.  fr_sbuff_shift() adds the
	 *	whole shift to "shifted" instead (sbuff.c).
	 *
	 *	The result is that used() forgets the shifted data and
	 *	used_total() does not.  used_total() is therefore the count which
	 *	survives a shift.
	 */
	TEST_CASE("used() forgets the shifted data");
	TEST_CHECK_LEN(fr_sbuff_used(&sbuff), 4);

	TEST_CASE("used_total() remembers it, and is unchanged by the shift");
	TEST_CHECK_LEN(fr_sbuff_used_total(&sbuff), 8);
	TEST_CHECK_LEN(fr_sbuff_shifted(&sbuff), 4);

	TEST_CASE("used_total() stays whole across a second shift");
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff, "89AB") == 4);
	TEST_CHECK_LEN(fr_sbuff_used_total(&sbuff), 12);
	TEST_CHECK_LEN(fr_sbuff_shift(&sbuff, 4, false), 4);
	TEST_CHECK_LEN(fr_sbuff_used_total(&sbuff), 12);
	TEST_CHECK_LEN(fr_sbuff_shifted(&sbuff), 8);

	/*
	 *	The sum is the point: whatever the shift did, the two halves of
	 *	the count still add up to everything ever written.
	 */
	TEST_CASE("used() plus shifted() equals used_total()");
	TEST_CHECK_LEN(fr_sbuff_used(&sbuff) + fr_sbuff_shifted(&sbuff),
		       fr_sbuff_used_total(&sbuff));

	talloc_free(sbuff.buff);
}

/*
 *	fr_sbuff_marker_update_end() places a marker at the point where a
 *	budget of "max" bytes runs out, and is called again after every buffer
 *	extension.  It reads the budget already spent with
 *	fr_sbuff_used_total(), which is the count that survives a shift.
 */
static void test_marker_update_end(void)
{
	fr_sbuff_t		sbuff;
	fr_sbuff_marker_t	end;
	char			buff[16];

	TEST_CASE("SIZE_MAX means no constraint, so the marker sits at the end");
	fr_sbuff_init_in(&sbuff, "0123456789", 10);
	fr_sbuff_marker(&end, &sbuff);
	TEST_CHECK(fr_sbuff_marker_update_end(&end, SIZE_MAX) == fr_sbuff_end(&sbuff));
	fr_sbuff_marker_release(&end);

	TEST_CASE("A budget smaller than the buffer stops the marker short");
	fr_sbuff_init_in(&sbuff, "0123456789", 10);
	fr_sbuff_marker(&end, &sbuff);
	TEST_CHECK(fr_sbuff_marker_update_end(&end, 4) == fr_sbuff_current(&sbuff) + 4);
	fr_sbuff_marker_release(&end);

	TEST_CASE("Data already consumed comes off the budget");
	fr_sbuff_init_in(&sbuff, "0123456789", 10);
	TEST_CHECK(fr_sbuff_advance(&sbuff, 3) > 0);
	fr_sbuff_marker(&end, &sbuff);
	TEST_CHECK_LEN(fr_sbuff_used_total(&sbuff), 3);

	/*
	 *	Three of the six are already spent, so three are left.
	 */
	TEST_CHECK(fr_sbuff_marker_update_end(&end, 6) == fr_sbuff_current(&sbuff) + 3);
	fr_sbuff_marker_release(&end);

	TEST_CASE("A budget which exactly matches what was consumed leaves nothing");
	fr_sbuff_init_in(&sbuff, "0123456789", 10);
	TEST_CHECK(fr_sbuff_advance(&sbuff, 4) > 0);
	fr_sbuff_marker(&end, &sbuff);
	TEST_CHECK(fr_sbuff_marker_update_end(&end, 4) == fr_sbuff_current(&sbuff));
	fr_sbuff_marker_release(&end);

	/*
	 *	"max - used" is computed in size_t, so an overspent budget does
	 *	not go negative.  Without a clamp it wraps to an enormous number,
	 *	which compares greater than fr_sbuff_remaining(), and the marker
	 *	lands on the end of the buffer: the budget is overspent, and the
	 *	marker then permits everything which is left.
	 *
	 *	fr_sbuff_marker_update_end() checks for that case, so the marker
	 *	stays at the current position and allows nothing more.
	 */
	TEST_CASE("An overspent budget allows nothing more");
	fr_sbuff_init_in(&sbuff, "0123456789", 10);
	TEST_CHECK(fr_sbuff_advance(&sbuff, 6) > 0);
	fr_sbuff_marker(&end, &sbuff);
	TEST_CHECK_LEN(fr_sbuff_used_total(&sbuff), 6);
	TEST_CHECK(fr_sbuff_marker_update_end(&end, 2) == fr_sbuff_current(&sbuff));
	TEST_MSG("marker is %zu past the current position, expected 0",
		 (size_t) (fr_sbuff_current(&end) - fr_sbuff_current(&sbuff)));
	TEST_CHECK(fr_sbuff_current(&end) != fr_sbuff_end(&sbuff));
	fr_sbuff_marker_release(&end);

	TEST_CASE("A budget overspent by a single byte allows nothing more");
	fr_sbuff_init_in(&sbuff, "0123456789", 10);
	TEST_CHECK(fr_sbuff_advance(&sbuff, 4) > 0);
	fr_sbuff_marker(&end, &sbuff);
	TEST_CHECK(fr_sbuff_marker_update_end(&end, 3) == fr_sbuff_current(&sbuff));
	fr_sbuff_marker_release(&end);

	TEST_CASE("A zero budget allows nothing, whether or not anything was used");
	fr_sbuff_init_in(&sbuff, "0123456789", 10);
	fr_sbuff_marker(&end, &sbuff);
	TEST_CHECK(fr_sbuff_marker_update_end(&end, 0) == fr_sbuff_current(&sbuff));
	fr_sbuff_marker_release(&end);

	fr_sbuff_init_in(&sbuff, "0123456789", 10);
	TEST_CHECK(fr_sbuff_advance(&sbuff, 5) > 0);
	fr_sbuff_marker(&end, &sbuff);
	TEST_CHECK(fr_sbuff_marker_update_end(&end, 0) == fr_sbuff_current(&sbuff));
	fr_sbuff_marker_release(&end);

	/*
	 *	fr_sbuff_out_unescape_until() calls fr_sbuff_marker_update_end()
	 *	once per extension, with the same budget every time.  Repeated
	 *	calls on an overspent budget must keep giving the same answer.
	 */
	TEST_CASE("Repeated updates on an overspent budget stay put");
	fr_sbuff_init_in(&sbuff, "0123456789", 10);
	TEST_CHECK(fr_sbuff_advance(&sbuff, 7) > 0);
	fr_sbuff_marker(&end, &sbuff);
	TEST_CHECK(fr_sbuff_marker_update_end(&end, 2) == fr_sbuff_current(&sbuff));
	TEST_CHECK(fr_sbuff_marker_update_end(&end, 2) == fr_sbuff_current(&sbuff));
	TEST_CHECK(fr_sbuff_marker_update_end(&end, 2) == fr_sbuff_current(&sbuff));
	fr_sbuff_marker_release(&end);

	/*
	 *	Nothing is left in the buffer, so "allow nothing more" and "allow
	 *	everything which is left" are the same position.  The overspend
	 *	is invisible here, which is why the cases above use a buffer with
	 *	data still in it.
	 */
	TEST_CASE("An overspent budget at the end of the buffer");
	fr_sbuff_init_in(&sbuff, "0123456789", 10);
	TEST_CHECK(fr_sbuff_advance(&sbuff, 10) > 0);
	fr_sbuff_marker(&end, &sbuff);
	TEST_CHECK_LEN(fr_sbuff_remaining(&sbuff), 0);
	TEST_CHECK(fr_sbuff_marker_update_end(&end, 4) == fr_sbuff_current(&sbuff));
	TEST_CHECK(fr_sbuff_current(&end) == fr_sbuff_end(&sbuff));
	fr_sbuff_marker_release(&end);

	/*
	 *	Keep the compiler honest about buff being used.
	 */
	fr_sbuff_init_out(&sbuff, buff, sizeof(buff));
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff, "x") == 1);
}

/** Check that the budget is measured with fr_sbuff_used_total(), not fr_sbuff_used()
 *
 * fr_sbuff_shift() moves data out of the buffer and adds the amount which
 * fr_sbuff_start() can no longer account for to fr_sbuff_shifted().  So
 * fr_sbuff_used_total() does not change across a shift, while fr_sbuff_used()
 * shrinks.  See test_shift_used_accounting().
 *
 * fr_sbuff_out_unescape_until() re-runs fr_sbuff_marker_update_end() after every
 * extension, and an extension is exactly when a shift happens.  Measuring the
 * budget with fr_sbuff_used() would therefore reset the budget on every shift,
 * and the operation could copy more than it was allowed to.
 *
 * The budget below is larger than fr_sbuff_used() but smaller than
 * fr_sbuff_used_total(), so the two accessors give different answers.
 */
static void test_marker_update_end_after_shift(void)
{
	fr_sbuff_t		sbuff;
	fr_sbuff_uctx_talloc_t	tctx;
	fr_sbuff_marker_t	end;
	size_t			used, used_total;

	/*
	 *	The buffer has to have room left in it.  fr_sbuff_remaining() is
	 *	what an unclamped overspend gets compared against, so with a full
	 *	buffer "allow nothing more" and "allow everything left" are the
	 *	same position, and the overspend cannot be seen.
	 */
	TEST_CASE("Set up a buffer which has shifted, and which has room left");
	MEM(fr_sbuff_init_talloc(NULL, &sbuff, &tctx, 16, 32));
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff, "01234567") == 8);
	TEST_CHECK_LEN(fr_sbuff_shift(&sbuff, 4, true), 4);

	used = fr_sbuff_used(&sbuff);
	used_total = fr_sbuff_used_total(&sbuff);

	TEST_CHECK_LEN(used, 4);
	TEST_CHECK_LEN(fr_sbuff_shifted(&sbuff), 4);
	TEST_CHECK_LEN(used_total, 8);
	TEST_CHECK(fr_sbuff_remaining(&sbuff) > 0);

	/*
	 *	A budget of 6 is more than the 4 which fr_sbuff_used() reports,
	 *	and less than the 8 which fr_sbuff_used_total() reports.
	 */
	TEST_CASE("A budget between used and used_total is already overspent");
	fr_sbuff_marker(&end, &sbuff);
	TEST_CHECK(fr_sbuff_marker_update_end(&end, 6) == fr_sbuff_current(&sbuff));
	TEST_MSG("marker is %zu past the current position, expected 0.  "
		 "Measuring the budget with fr_sbuff_used() would give 2, "
		 "and not clamping the overspend would give %zu",
		 (size_t) (fr_sbuff_current(&end) - fr_sbuff_current(&sbuff)),
		 fr_sbuff_remaining(&sbuff));
	fr_sbuff_marker_release(&end);

	/*
	 *	A budget larger than used_total still has room in it, and the
	 *	room left is measured from used_total, not from used.
	 */
	TEST_CASE("A budget larger than used_total leaves used_total's worth of room");
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff, "89") == 2);
	used_total = fr_sbuff_used_total(&sbuff);
	TEST_CHECK_LEN(fr_sbuff_used(&sbuff), 6);
	TEST_CHECK_LEN(used_total, 10);
	TEST_CHECK(fr_sbuff_remaining(&sbuff) > 1);

	fr_sbuff_marker(&end, &sbuff);
	TEST_CHECK(fr_sbuff_marker_update_end(&end, used_total + 1) == fr_sbuff_current(&sbuff) + 1);
	TEST_MSG("marker is %zu past the current position, expected 1.  "
		 "Measuring the budget with fr_sbuff_used() would give 5",
		 (size_t) (fr_sbuff_current(&end) - fr_sbuff_current(&sbuff)));
	fr_sbuff_marker_release(&end);

	talloc_free(sbuff.buff);
}

static void test_file_extend(void)
{
	fr_sbuff_t	sbuff;
	fr_sbuff_t	our_sbuff, child_sbuff;
	fr_sbuff_uctx_file_t	fctx;
	FILE		*fp;
	char		buff[5];
	char		out[24] = "not written";	/* Not empty, so the checks for "" test the copy */
	char		fbuff[24];
	const char	PATTERN[] = "xyzzy";
#define PATTERN_LEN (sizeof(PATTERN) - 1)
	char		*post_ws;
	ssize_t		slen;
	size_t		len;

	static_assert(sizeof(buff) >= PATTERN_LEN, "Buffer must be sufficiently large to hold the pattern");
	static_assert((sizeof(fbuff) % sizeof(buff)) > 0, "sizeof buff must not be a multiple of fbuff");
	static_assert((sizeof(fbuff) % sizeof(buff)) < PATTERN_LEN, "remainder of sizeof(fbuff)/sizeof(buff) must be less than sizeof pattern");

	TEST_CASE("Initialization");
	memset(fbuff, ' ', sizeof(fbuff));
	memcpy(fbuff + sizeof(fbuff) - PATTERN_LEN, PATTERN, PATTERN_LEN);

	fp = fmemopen(fbuff, sizeof(fbuff), "r");
#ifdef __clang_analyzer__
	if (fp == NULL) return;
#endif

	TEST_CHECK(fp != NULL);
	TEST_CHECK(fr_sbuff_init_file(&sbuff, &fctx, buff, sizeof(buff), fp, 128) == &sbuff);
	our_sbuff = FR_SBUFF_BIND_CURRENT(&sbuff);

	TEST_CASE("Advance past whitespace, which will require shift/extend");
	TEST_CHECK_LEN(fr_sbuff_adv_past_whitespace(&our_sbuff, SIZE_MAX, NULL), sizeof(fbuff) - PATTERN_LEN);
	TEST_CASE("Verify extend on unused child buffer");
	child_sbuff = FR_SBUFF(&our_sbuff);
	slen = fr_sbuff_extend_file(NULL, &child_sbuff, 0);
	TEST_CHECK_SLEN(slen, sizeof(fbuff) % PATTERN_LEN);
	TEST_CASE("Verify that we passed all and only whitespace");
	TEST_CHECK_RET(fr_sbuff_out_abstrncpy(NULL, &post_ws, NULL, &our_sbuff, 24), FR_SBUFF_OK);
	TEST_CHECK_STRCMP(post_ws, PATTERN);
	talloc_free(post_ws);
	TEST_CASE("Verify parent buffer end");
	TEST_CHECK(sbuff.end == our_sbuff.end);

	TEST_CASE("Verify that we do not read shifted buffer past eof");
	TEST_CHECK_RET(fr_sbuff_out_bstrncpy(&len, &FR_SBUFF_OUT(out, sizeof(out)), &our_sbuff, SIZE_MAX), FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 0);
	TEST_CHECK_RET(fr_sbuff_out_bstrncpy_exact(&FR_SBUFF_OUT(out, sizeof(out)), &our_sbuff, SIZE_MAX), FR_SBUFF_OK);
	TEST_CHECK_STRCMP(out, "");
	TEST_CHECK_RET(fr_sbuff_out_bstrncpy_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &our_sbuff, SIZE_MAX, NULL, NULL), FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 0);
	TEST_CHECK_RET(fr_sbuff_out_bstrncpy_allowed(&len, &FR_SBUFF_OUT(out, sizeof(out)), &our_sbuff, SIZE_MAX, allow_lowercase_and_space), FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 0);

	fclose(fp);

	TEST_CASE("Verify fr_sbuff_out_bstrncpy_until() extends from file properly");
	fp = fmemopen(fbuff, sizeof(fbuff), "r");
#ifdef __clang_analyzer__
	if (fp == NULL) return;
#endif

	TEST_CHECK(fp != NULL);
	TEST_CHECK(fr_sbuff_init_file(&sbuff, &fctx, buff, sizeof(buff), fp, 128) == &sbuff);
	our_sbuff = FR_SBUFF_BIND_CURRENT(&sbuff);
	TEST_CHECK_RET(fr_sbuff_out_bstrncpy_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &our_sbuff, SIZE_MAX, &FR_SBUFF_TERM("x"), NULL), FR_SBUFF_OK);
	TEST_CHECK_LEN(len, sizeof(fbuff) - PATTERN_LEN);

	fclose(fp);
}

static void test_file_extend_max(void)
{
	fr_sbuff_t	sbuff;
	fr_sbuff_uctx_file_t	fctx;
	FILE		*fp;
	char		buff[16];
	char		fbuff[] = "                        xyzzy";
	char		*post_ws;
	size_t		len;

	TEST_CASE("Initialization");
	fp = fmemopen(fbuff, sizeof(fbuff) - 1, "r");
#ifdef __clang_analyzer__
	if (fp == NULL) return;
#endif
	TEST_CHECK(fp != NULL);
	TEST_CHECK(fr_sbuff_init_file(&sbuff, &fctx, buff, sizeof(buff), fp, sizeof(fbuff) - 8) == &sbuff);

	TEST_CASE("Confirm that max stops us from seeing xyzzy");
	TEST_CHECK_SLEN(fr_sbuff_adv_past_whitespace(&sbuff, SIZE_MAX, NULL), sizeof(fbuff) - 8);
	TEST_CHECK_RET(fr_sbuff_out_abstrncpy(NULL, &post_ws, &len, &sbuff, 24), FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 0);
	TEST_CHECK_STRCMP(post_ws, "");
	talloc_free(post_ws);
	fclose(fp);
}

/** A read error on the file backing an sbuff is reported, not treated as the end of the input
 *
 * Reading from a stream opened for writing fails, which sets the stream's
 * error indicator without reaching EOF.
 */
static void test_file_extend_error(void)
{
	fr_sbuff_t		sbuff;
	fr_sbuff_uctx_file_t	fctx;
	FILE			*fp;
	char			buff[16];
	char			out[16] = "not written";	/* Not empty, so the checks for "" test the copy */
	size_t			len = 1;

	TEST_CASE("Initialization");
	fp = fopen("/dev/null", "w");
#ifdef __clang_analyzer__
	if (fp == NULL) return;
#endif
	TEST_CHECK(fp != NULL);
	TEST_CHECK(fr_sbuff_init_file(&sbuff, &fctx, buff, sizeof(buff), fp, SIZE_MAX) == &sbuff);

	TEST_CASE("Copy reports the read error");
	TEST_CHECK_RET(fr_sbuff_out_bstrncpy(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, SIZE_MAX), FR_SBUFF_ERR_EXTEND);
	TEST_CHECK_LEN(len, 0);
	TEST_CHECK_STRCMP(out, "");

	TEST_CASE("Copy until reports the read error");
	TEST_CHECK_RET(fr_sbuff_out_bstrncpy_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &sbuff, SIZE_MAX,
						   &FR_SBUFF_TERM(","), NULL), FR_SBUFF_ERR_EXTEND);
	TEST_CHECK_LEN(len, 0);

	TEST_CASE("Exact copy reports the read error");
	TEST_CHECK_RET(fr_sbuff_out_bstrncpy_exact(&FR_SBUFF_OUT(out, sizeof(out)), &sbuff, 4), FR_SBUFF_ERR_EXTEND);

	fclose(fp);
}

/** A file sbuff tells the end of the input apart from a full buffer
 *
 */
static void test_file_extend_full(void)
{
	fr_sbuff_t			sbuff;
	fr_sbuff_uctx_file_t		fctx;
	fr_sbuff_marker_t		m;
	fr_sbuff_extend_status_t	status = FR_SBUFF_FLAG_NONE;
	FILE				*fp;
	char				buff[8];
	char				fbuff[] = "0123456789abcdef";
	size_t				len;

	fp = fmemopen(fbuff, sizeof(fbuff) - 1, "r");
#ifdef __clang_analyzer__
	if (fp == NULL) return;
#endif
	TEST_CHECK(fp != NULL);
	TEST_CHECK(fr_sbuff_init_file(&sbuff, &fctx, buff, sizeof(buff), fp, SIZE_MAX) == &sbuff);

	TEST_CASE("A full buffer which a marker stops from shifting reports an error, and is not EOF");
	len = fr_sbuff_extend(&sbuff);
	TEST_CHECK(len > 0);
	fr_sbuff_marker(&m, &sbuff);
	TEST_CHECK_LEN(fr_sbuff_advance(&sbuff, len), len);
	TEST_CHECK_LEN(fr_sbuff_extend_lowat(&status, &sbuff, 1), 0);
	TEST_CHECK((status & FR_SBUFF_FLAG_EXTEND_ERROR) != 0);
	TEST_CHECK(!fctx.eof);
	TEST_CHECK(fr_sbuff_is_extendable(&sbuff));

	TEST_CASE("Once the marker is released, the buffer is refilled");
	fr_sbuff_marker_release(&m);
	status = FR_SBUFF_FLAG_NONE;
	TEST_CHECK(fr_sbuff_extend_lowat(&status, &sbuff, 1) > 0);
	TEST_CHECK((status & FR_SBUFF_FLAG_EXTEND_ERROR) == 0);
	fclose(fp);

	TEST_CASE("Reading max bytes sets EOF");
	fp = fmemopen(fbuff, sizeof(fbuff) - 1, "r");
#ifdef __clang_analyzer__
	if (fp == NULL) return;
#endif
	TEST_CHECK(fp != NULL);
	TEST_CHECK(fr_sbuff_init_file(&sbuff, &fctx, buff, sizeof(buff), fp, 4) == &sbuff);
	TEST_CHECK_LEN(fr_sbuff_extend(&sbuff), 4);
	TEST_CHECK_LEN(fr_sbuff_advance(&sbuff, 4), 4);
	status = FR_SBUFF_FLAG_NONE;
	TEST_CHECK_LEN(fr_sbuff_extend_lowat(&status, &sbuff, 1), 0);
	TEST_CHECK((status & FR_SBUFF_FLAG_EXTEND_ERROR) == 0);
	TEST_CHECK(fctx.eof);
	TEST_CHECK(!fr_sbuff_is_extendable(&sbuff));
	fclose(fp);
}

static void test_out_int(void)
{
	fr_sbuff_t	sbuff;
	int8_t		i8 = 0;

	TEST_CASE("In range, input advanced past the number");
	fr_sbuff_init_in(&sbuff, "-12,", 4);
	TEST_CHECK_RET(fr_sbuff_out(&i8, &sbuff), FR_SBUFF_OK);
	TEST_CHECK(i8 == -12);
	TEST_CHECK_STRCMP(sbuff.p, ",");

	TEST_CASE("Overflow, out is the maximum and input is not advanced");
	fr_sbuff_init_in(&sbuff, "300", 3);
	TEST_CHECK_RET(fr_sbuff_out(&i8, &sbuff), FR_SBUFF_ERR_OVERFLOW);
	TEST_CHECK(i8 == INT8_MAX);
	TEST_CHECK(sbuff.p == sbuff.start);

	TEST_CASE("Underflow, out is the minimum");
	fr_sbuff_init_in(&sbuff, "-300", 4);
	TEST_CHECK_RET(fr_sbuff_out(&i8, &sbuff), FR_SBUFF_ERR_UNDERFLOW);
	TEST_CHECK(i8 == INT8_MIN);
	TEST_CHECK(sbuff.p == sbuff.start);

	TEST_CASE("Not a number");
	fr_sbuff_init_in(&sbuff, "xyz", 3);
	TEST_CHECK_RET(fr_sbuff_out(&i8, &sbuff), FR_SBUFF_ERR_NOT_FOUND);
	TEST_CHECK(sbuff.p == sbuff.start);

	TEST_CASE("Empty input");
	fr_sbuff_init_in(&sbuff, "", 0);
	TEST_CHECK_RET(fr_sbuff_out(&i8, &sbuff), FR_SBUFF_ERR_INPUT_EMPTY);
}

static void test_out_uint(void)
{
	fr_sbuff_t	sbuff;
	uint8_t		u8 = 0;

	TEST_CASE("In range");
	fr_sbuff_init_in(&sbuff, "255,", 4);
	TEST_CHECK_RET(fr_sbuff_out(&u8, &sbuff), FR_SBUFF_OK);
	TEST_CHECK(u8 == 255);
	TEST_CHECK_STRCMP(sbuff.p, ",");

	TEST_CASE("Leading minus is underflow");
	fr_sbuff_init_in(&sbuff, "-1", 2);
	TEST_CHECK_RET(fr_sbuff_out(&u8, &sbuff), FR_SBUFF_ERR_UNDERFLOW);
	TEST_CHECK(sbuff.p == sbuff.start);

	TEST_CASE("Hex, more digits than the type can hold is trailing data");
	fr_sbuff_init_in(&sbuff, "1234", 4);
	TEST_CHECK_RET(fr_sbuff_out_uint8_hex(&u8, &sbuff, true), FR_SBUFF_ERR_TRAILING);
	TEST_CHECK(u8 == UINT8_MAX);
	TEST_CHECK(sbuff.p == sbuff.start);

	TEST_CASE("Hex, trailing digits allowed, input advanced past the two consumed");
	fr_sbuff_init_in(&sbuff, "1234", 4);
	TEST_CHECK_RET(fr_sbuff_out_uint8_hex(&u8, &sbuff, false), FR_SBUFF_OK);
	TEST_CHECK(u8 == 0x12);
	TEST_CHECK_STRCMP(sbuff.p, "34");
}

static void test_out_float(void)
{
	fr_sbuff_t	sbuff;
	float		f = 0;

	TEST_CASE("In range");
	fr_sbuff_init_in(&sbuff, "1.5,", 4);
	TEST_CHECK_RET(fr_sbuff_out(&f, &sbuff), FR_SBUFF_OK);
	TEST_CHECK(f == 1.5f);
	TEST_CHECK_STRCMP(sbuff.p, ",");

	TEST_CASE("Not a number");
	fr_sbuff_init_in(&sbuff, "xyz", 3);
	TEST_CHECK_RET(fr_sbuff_out(&f, &sbuff), FR_SBUFF_ERR_NOT_FOUND);
	TEST_CHECK(sbuff.p == sbuff.start);

	TEST_CASE("Empty input");
	fr_sbuff_init_in(&sbuff, "", 0);
	TEST_CHECK_RET(fr_sbuff_out(&f, &sbuff), FR_SBUFF_ERR_INPUT_EMPTY);
}

static void test_out_bool(void)
{
	fr_sbuff_t	sbuff;
	bool		b = false;

	TEST_CASE("True, input advanced past the value");
	fr_sbuff_init_in(&sbuff, "yes,", 4);
	TEST_CHECK_RET(fr_sbuff_out(&b, &sbuff), FR_SBUFF_OK);
	TEST_CHECK(b == true);
	TEST_CHECK_STRCMP(sbuff.p, ",");

	TEST_CASE("False");
	fr_sbuff_init_in(&sbuff, "False", 5);
	TEST_CHECK_RET(fr_sbuff_out(&b, &sbuff), FR_SBUFF_OK);
	TEST_CHECK(b == false);
	TEST_CHECK(sbuff.p == sbuff.end);

	TEST_CASE("Not a truth value, out is false and input is not advanced");
	b = true;
	fr_sbuff_init_in(&sbuff, "maybe", 5);
	TEST_CHECK_RET(fr_sbuff_out(&b, &sbuff), FR_SBUFF_ERR_NOT_FOUND);
	TEST_CHECK(b == false);
	TEST_CHECK(sbuff.p == sbuff.start);

	TEST_CASE("Empty input");
	fr_sbuff_init_in(&sbuff, "", 0);
	TEST_CHECK_RET(fr_sbuff_out(&b, &sbuff), FR_SBUFF_ERR_INPUT_EMPTY);
}

static void test_adv_past_str(void)
{
	fr_sbuff_t	sbuff;
	char const	in[] = "i am a test string";

	TEST_CASE("Check for token at beginning of string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_past_str(&sbuff, "i am a", SIZE_MAX), 6);
	TEST_CHECK_STRCMP(sbuff.p, " test string");

	TEST_CASE("Check for token not at beginning of string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_past_str(&sbuff, " am a", SIZE_MAX), 0);
	TEST_CHECK_STRCMP(sbuff.p, "i am a test string");

	TEST_CASE("Check for token larger than the string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_past_str(&sbuff, "i am a test string ", SIZE_MAX), 0);
	TEST_CHECK_STRCMP(sbuff.p, "i am a test string");

	TEST_CASE("Check for token with zero length string");
	fr_sbuff_init_in(&sbuff, in, 0);
	TEST_CHECK_LEN(fr_sbuff_adv_past_str(&sbuff, "i am a", SIZE_MAX), 0);

	TEST_CASE("Check for token that is the string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_past_str(&sbuff, "i am a test string", SIZE_MAX), 18);
	TEST_CHECK_STRCMP(sbuff.p, "");
	TEST_CHECK(sbuff.p == sbuff.end);
}

static void test_adv_past_strcase(void)
{
	fr_sbuff_t	sbuff;
	char const	in[] = "i am a test string";

	TEST_CASE("Check for token at beginning of string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_past_strcase(&sbuff, "i AM a", SIZE_MAX), 6);
	TEST_CHECK_STRCMP(sbuff.p, " test string");

	TEST_CASE("Check for token not at beginning of string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_past_strcase(&sbuff, " AM a", SIZE_MAX), 0);
	TEST_CHECK_STRCMP(sbuff.p, "i am a test string");

	TEST_CASE("Check for token larger than the string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_past_strcase(&sbuff, "i AM a TEST string ", SIZE_MAX), 0);
	TEST_CHECK_STRCMP(sbuff.p, "i am a test string");

	TEST_CASE("Check for token with zero length string");
	fr_sbuff_init_in(&sbuff, in, 0);
	TEST_CHECK_LEN(fr_sbuff_adv_past_strcase(&sbuff, "i AM a", SIZE_MAX), 0);

	TEST_CASE("Check for token that is the string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_past_strcase(&sbuff, "i AM a TEST string", SIZE_MAX), 18);
	TEST_CHECK_STRCMP(sbuff.p, "");
	TEST_CHECK(sbuff.p == sbuff.end);
}

static void test_adv_past_whitespace(void)
{
	fr_sbuff_t	sbuff;
	char const	in[] = "     i am a         test string";
	char const	in_ns[] = "i am a test string";
	char const	in_ws[] = "     ";

	TEST_CASE("Check for token at beginning of string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_past_whitespace(&sbuff, SIZE_MAX, NULL), 5);
	TEST_CHECK_STRCMP(sbuff.p, "i am a         test string");

	TEST_CASE("Check for token not at beginning of string");
	fr_sbuff_init_in(&sbuff, in_ns, sizeof(in_ns) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_past_whitespace(&sbuff, SIZE_MAX, NULL), 0);
	TEST_CHECK_STRCMP(sbuff.p, "i am a test string");

	TEST_CASE("Check for token with zero length string");
	fr_sbuff_init_in(&sbuff, in, 0);
	TEST_CHECK_LEN(fr_sbuff_adv_past_whitespace(&sbuff, SIZE_MAX, NULL), 0);

	TEST_CASE("Check for token that is the string");
	fr_sbuff_init_in(&sbuff, in_ws, sizeof(in_ws) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_past_whitespace(&sbuff, SIZE_MAX, NULL), 5);

	TEST_CASE("Length constraint with token match");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_past_whitespace(&sbuff, 2, NULL), 2);
	TEST_CHECK_STRCMP(sbuff.p, "   i am a         test string");

	TEST_CASE("Length constraint without token match");
	fr_sbuff_init_in(&sbuff, in_ns, sizeof(in_ns) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_past_whitespace(&sbuff, 2, NULL), 0);
	TEST_CHECK_STRCMP(sbuff.p, "i am a test string");
}

static void test_adv_past_allowed(void)
{
	fr_sbuff_t	sbuff;
	char const	in[] = "     i am a         test string";
	char const	in_ns[] = "i am a test string";
	char const	in_ws[] = "     ";

	TEST_CASE("Check for token at beginning of string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_past_allowed(&sbuff, SIZE_MAX, (bool[SBUFF_CHAR_CLASS]){ [' '] = true }, NULL), 5);
	TEST_CHECK_STRCMP(sbuff.p, "i am a         test string");

	TEST_CASE("Check for token not at beginning of string");
	fr_sbuff_init_in(&sbuff, in_ns, sizeof(in_ns) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_past_allowed(&sbuff, SIZE_MAX, (bool[SBUFF_CHAR_CLASS]){ [' '] = true }, NULL), 0);
	TEST_CHECK_STRCMP(sbuff.p, "i am a test string");

	TEST_CASE("Check for token with zero length string");
	fr_sbuff_init_in(&sbuff, in, 0);
	TEST_CHECK_LEN(fr_sbuff_adv_past_allowed(&sbuff, SIZE_MAX, (bool[SBUFF_CHAR_CLASS]){ [' '] = true }, NULL), 0);
	TEST_CHECK(sbuff.p == sbuff.start);

	TEST_CASE("Check for token at the end of the string");
	fr_sbuff_init_in(&sbuff, in_ws, sizeof(in_ws) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_past_allowed(&sbuff, SIZE_MAX, (bool[SBUFF_CHAR_CLASS]){ [' '] = true }, NULL), 5);
	TEST_CHECK(sbuff.p == sbuff.end);

	TEST_CASE("Length constraint with token match");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_past_allowed(&sbuff, 2, (bool[SBUFF_CHAR_CLASS]){ [' '] = true }, NULL), 2);
	TEST_CHECK_STRCMP(sbuff.p, "   i am a         test string");

	TEST_CASE("Length constraint with token match");
	fr_sbuff_init_in(&sbuff, in_ns, sizeof(in_ns) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_past_allowed(&sbuff, 2, (bool[SBUFF_CHAR_CLASS]){ [' '] = true }, NULL), 0);
	TEST_CHECK_STRCMP(sbuff.p, "i am a test string");
}

static void test_adv_until(void)
{
	fr_sbuff_t	sbuff;
	char const	in[] = " abcdefgh ijklmnopp";

	TEST_CASE("Check for token at beginning of string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_until(&sbuff, SIZE_MAX, &FR_SBUFF_TERM(" "), '\0'), 0);
	TEST_CHECK_STRCMP(sbuff.p, " abcdefgh ijklmnopp");

	TEST_CASE("Check for token not at beginning of string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_until(&sbuff, SIZE_MAX, &FR_SBUFF_TERM("a"), '\0'), 1);
	TEST_CHECK_STRCMP(sbuff.p, "abcdefgh ijklmnopp");

	TEST_CASE("Check for token with zero length string");
	fr_sbuff_init_in(&sbuff, in, 0);
	TEST_CHECK_LEN(fr_sbuff_adv_until(&sbuff, SIZE_MAX, &FR_SBUFF_TERM("a"), '\0'), 0);
	TEST_CHECK(sbuff.p == sbuff.start);

	TEST_CASE("Check for token that is not in the string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_until(&sbuff, SIZE_MAX, &FR_SBUFF_TERM("|"), '\0'), 19);
	TEST_CHECK(sbuff.p == sbuff.end);

	TEST_CASE("Check escapes");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_until(&sbuff, SIZE_MAX, &FR_SBUFF_TERM("p"), 'o'), 18);
	TEST_CHECK_STRCMP(sbuff.p, "p");

	TEST_CASE("Check for token that is not in the string with length constraint");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK_LEN(fr_sbuff_adv_until(&sbuff, 5, &FR_SBUFF_TERM("|"), '\0'), 5);
	TEST_CHECK(sbuff.p == (sbuff.start + 5));
}

static void test_adv_to_utf8(void)
{
	fr_sbuff_t	sbuff;
	char const	in[] = "🥺🥺🥺🥺🍪😀";
	char		*p;

	TEST_CASE("Check for token at beginning of string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_chr_utf8(&sbuff, SIZE_MAX, "🥺");
	TEST_CHECK(p == sbuff.p);
	TEST_CHECK_STRCMP(sbuff.p, "🥺🥺🥺🥺🍪😀");

	TEST_CASE("Check for token not at beginning of string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_chr_utf8(&sbuff, SIZE_MAX, "🍪");
	TEST_CHECK(p == (sbuff.start + (sizeof("🥺🥺🥺🥺") - 1)));
	TEST_CHECK_STRCMP(p, "🍪😀");

	TEST_CASE("Check for token with zero length string");
	fr_sbuff_init_in(&sbuff, in, 0);
	p = fr_sbuff_adv_to_chr_utf8(&sbuff, SIZE_MAX, "🍪");
	TEST_CHECK(p == NULL);
	TEST_CHECK(sbuff.start == sbuff.p);

	TEST_CASE("Check for token at the end of the string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_chr_utf8(&sbuff, SIZE_MAX, "😀");
	TEST_CHECK(p == sbuff.start + (sizeof("🥺🥺🥺🥺🍪") - 1));

	TEST_CASE("Check for token not in the string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_chr_utf8(&sbuff, SIZE_MAX, "🍆 ");
	TEST_CHECK(p == NULL);

	TEST_CASE("Check for token at the end of the string within len constraints");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_chr_utf8(&sbuff, (sizeof("🥺🥺🥺🥺🍪😀") - 1), "😀");
	TEST_CHECK(p == sbuff.start + (sizeof("🥺🥺🥺🥺🍪") - 1));

	TEST_CASE("Check for token at the end of the string outside len constraints #1");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK(!fr_sbuff_adv_to_chr_utf8(&sbuff, (sizeof("🥺🥺🥺🥺🍪😀") - 2), "😀"));
	TEST_CHECK(sbuff.p == sbuff.start);

	TEST_CASE("Check for token at the end of the string outside len constraints #2");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK(!fr_sbuff_adv_to_chr_utf8(&sbuff, (sizeof("🥺🥺🥺🥺🍪😀") - 3), "😀"));
	TEST_CHECK(sbuff.p == sbuff.start);

	TEST_CASE("Check for token at the end of the string outside len constraints #3");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK(!fr_sbuff_adv_to_chr_utf8(&sbuff, (sizeof("🥺🥺🥺🥺🍪😀") - 4), "😀"));
	TEST_CHECK(sbuff.p == sbuff.start);

	TEST_CASE("Check for token at the end of the string outside len constraints #4");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK(!fr_sbuff_adv_to_chr_utf8(&sbuff, (sizeof("🥺🥺🥺🥺🍪😀") - 5), "😀"));
	TEST_CHECK(sbuff.p == sbuff.start);
}

static void test_adv_to_chr(void)
{
	fr_sbuff_t	sbuff;
	char const	in[] = "AAAAbC";
	char		*p;

	TEST_CASE("Check for token at beginning of string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_chr(&sbuff, SIZE_MAX, 'A');
	TEST_CHECK(p == sbuff.p);
	TEST_CHECK_STRCMP(sbuff.p, "AAAAbC");

	TEST_CASE("Check for token not at beginning of string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_chr(&sbuff, SIZE_MAX, 'b');
	TEST_CHECK(p == (sbuff.start + (sizeof("AAAA") - 1)));
	TEST_CHECK_STRCMP(p, "bC");

	TEST_CASE("Check for token with zero length string");
	fr_sbuff_init_in(&sbuff, in, 0);
	TEST_CHECK(!fr_sbuff_adv_to_chr(&sbuff, SIZE_MAX, 'b'));
	TEST_CHECK(sbuff.start == sbuff.p);

	TEST_CASE("Check for token at the end of the string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_chr(&sbuff, SIZE_MAX, 'C');
	TEST_CHECK(p == sbuff.start + (sizeof("AAAAb") - 1));

	TEST_CASE("Check for token not in the string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_chr(&sbuff, SIZE_MAX, 'D');
	TEST_CHECK(p == NULL);

	TEST_CASE("Check for token not at beginning of string within length constraints");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_chr(&sbuff, 5, 'b');
	TEST_CHECK(p == (sbuff.start + (sizeof("AAAA") - 1)));
	TEST_CHECK_STRCMP(p, "bC");

	TEST_CASE("Check for token not at beginning of string outside length constraints");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK(!fr_sbuff_adv_to_chr(&sbuff, 4, 'b'));
	TEST_CHECK(sbuff.p == sbuff.start);
}

static void test_adv_to_str(void)
{
	fr_sbuff_t	sbuff;
	char const	in[] = "i am a test string";
	char		*p;

	TEST_CASE("Check for token at beginning of string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_str(&sbuff, SIZE_MAX, "i am a test", SIZE_MAX);
	TEST_CHECK(sbuff.p == p);
	TEST_CHECK_STRCMP(sbuff.p, "i am a test string");

	TEST_CASE("Check for token not at beginning of string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_str(&sbuff, SIZE_MAX, "test", SIZE_MAX);
	TEST_CHECK(sbuff.p == p);
	TEST_CHECK_STRCMP(sbuff.p, "test string");

	TEST_CASE("Check for token at the end of string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_str(&sbuff, SIZE_MAX, "ing", SIZE_MAX);
	TEST_CHECK(sbuff.p == p);
	TEST_CHECK_STRCMP(sbuff.p, "ing");

	TEST_CASE("Check for token larger than the string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_str(&sbuff, SIZE_MAX, "i am a test string ", SIZE_MAX);
	TEST_CHECK(sbuff.p == sbuff.start);
	TEST_CHECK(p == NULL);

	TEST_CASE("Check for token shorter than string, not in the string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_strcase(&sbuff, SIZE_MAX, "ng ", SIZE_MAX);
	TEST_CHECK(sbuff.p == sbuff.start);
	TEST_CHECK(p == NULL);

	TEST_CASE("Check for token with zero length string");
	fr_sbuff_init_in(&sbuff, in, 0);
	p = fr_sbuff_adv_to_str(&sbuff, SIZE_MAX, "i am a", SIZE_MAX);
	TEST_CHECK(sbuff.p == sbuff.start);
	TEST_CHECK(p == NULL);

	TEST_CASE("Check for token that is the string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_str(&sbuff, SIZE_MAX, "i am a test string", SIZE_MAX);
	TEST_CHECK(sbuff.p == sbuff.start);
	TEST_CHECK(sbuff.p == p);
	TEST_CHECK_STRCMP(p, "i am a test string");

	TEST_CASE("Check for token not at beginning of string within length constraints");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_str(&sbuff, 11, "test", SIZE_MAX);
	TEST_CHECK(sbuff.p == p);
	TEST_CHECK_STRCMP(sbuff.p, "test string");

	TEST_CASE("Check for token not at beginning of string outside length constraints");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK(!fr_sbuff_adv_to_str(&sbuff, 10, "test", SIZE_MAX));
	TEST_CHECK(sbuff.p == sbuff.start);
}

static void test_adv_to_strcase(void)
{
	fr_sbuff_t	sbuff;
	char const	in[] = "i am a test string";
	char		*p;

	TEST_CASE("Check for token at beginning of string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_strcase(&sbuff, SIZE_MAX, "i AM a TEST", SIZE_MAX);
	TEST_CHECK(sbuff.p == p);
	TEST_CHECK_STRCMP(sbuff.p, "i am a test string");

	TEST_CASE("Check for token not at beginning of string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_strcase(&sbuff, SIZE_MAX, "tEst", SIZE_MAX);
	TEST_CHECK(sbuff.p == p);
	TEST_CHECK_STRCMP(sbuff.p, "test string");

	TEST_CASE("Check for token at the end of string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_strcase(&sbuff, SIZE_MAX, "Ing", SIZE_MAX);
	TEST_CHECK(sbuff.p == p);
	TEST_CHECK_STRCMP(sbuff.p, "ing");

	TEST_CASE("Check for token larger than the string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_strcase(&sbuff, SIZE_MAX, "i aM a tEst stRIng ", SIZE_MAX);
	TEST_CHECK(sbuff.p == sbuff.start);
	TEST_CHECK(p == NULL);

	TEST_CASE("Check for token shorter than string, not in the string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_strcase(&sbuff, SIZE_MAX, "nG ", SIZE_MAX);
	TEST_CHECK(sbuff.p == sbuff.start);
	TEST_CHECK(p == NULL);

	TEST_CASE("Check for token with zero length string");
	fr_sbuff_init_in(&sbuff, in, 0);
	p = fr_sbuff_adv_to_strcase(&sbuff, SIZE_MAX, "i AM a", SIZE_MAX);
	TEST_CHECK(sbuff.p == sbuff.start);
	TEST_CHECK(p == NULL);

	TEST_CASE("Check for token that is the string");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_strcase(&sbuff, SIZE_MAX, "i AM a teST stRIng", SIZE_MAX);
	TEST_CHECK(sbuff.p == sbuff.start);
	TEST_CHECK(sbuff.p == p);
	TEST_CHECK_STRCMP(p, "i am a test string");

	TEST_CASE("Check for token not at beginning of string within length constraints");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	p = fr_sbuff_adv_to_strcase(&sbuff, 11, "tEst", SIZE_MAX);
	TEST_CHECK(sbuff.p == p);
	TEST_CHECK_STRCMP(sbuff.p, "test string");

	TEST_CASE("Check for token not at beginning of string outside length constraints");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK(!fr_sbuff_adv_to_strcase(&sbuff, 10, "tEst", SIZE_MAX));
	TEST_CHECK(sbuff.p == sbuff.start);
}

static void test_next_if_char(void)
{
	fr_sbuff_t	sbuff;
	char const	in[] = "i ";

	TEST_CASE("Check for advancement on match");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK(fr_sbuff_next_if_char(&sbuff, 'i') == true);
	TEST_CHECK_STRCMP(sbuff.p, " ");

	TEST_CASE("Check for non-advancement on non-match");
	TEST_CHECK(fr_sbuff_next_if_char(&sbuff, 'i') == false);
	TEST_CHECK_STRCMP(sbuff.p, " ");

	TEST_CASE("Check for advancement at end");
	TEST_CHECK(fr_sbuff_next_if_char(&sbuff, ' ') == true);
	TEST_CHECK_STRCMP(sbuff.p, "");

	TEST_CASE("Check we can't advance off the end of the buffer");
	TEST_CHECK(fr_sbuff_next_if_char(&sbuff, ' ') == false);
	TEST_CHECK_STRCMP(sbuff.p, "");
}

static void test_next_unless_char(void)
{
	fr_sbuff_t	sbuff;
	char const	in[] = "i ";

	TEST_CASE("Check for advancement on non-match");
	fr_sbuff_init_in(&sbuff, in, sizeof(in) - 1);
	TEST_CHECK(fr_sbuff_next_unless_char(&sbuff, ' ') == true);
	TEST_CHECK_STRCMP(sbuff.p, " ");

	TEST_CASE("Check for non-advancement on match");
	TEST_CHECK(fr_sbuff_next_unless_char(&sbuff, ' ') == false);
	TEST_CHECK_STRCMP(sbuff.p, " ");

	TEST_CASE("Check for advancement at end");
	TEST_CHECK(fr_sbuff_next_unless_char(&sbuff, '_') == true);
	TEST_CHECK_STRCMP(sbuff.p, "");

	TEST_CASE("Check we can't advance off the end of the buffer");
	TEST_CHECK(fr_sbuff_next_unless_char(&sbuff, '_') == false);
	TEST_CHECK_STRCMP(sbuff.p, "");
}

static void test_is_terminal_shared_prefix(void)
{
	fr_sbuff_t	sbuff;
	fr_sbuff_term_t	tt = FR_SBUFF_TERMS(
				L("a"),
				L("ab")
			);
	fr_sbuff_term_t	tt_cmp = FR_SBUFF_TERMS(
				L("<"),
				L("<="),
				L("="),
				L("=="),
				L(">"),
				L(">=")
			);

	TEST_CASE("A terminal is found when a longer terminal shares its first byte");
	fr_sbuff_init_in(&sbuff, "ac", 2);
	TEST_CHECK(fr_sbuff_is_terminal(&sbuff, &tt) == true);

	fr_sbuff_init_in(&sbuff, "ab", 2);
	TEST_CHECK(fr_sbuff_is_terminal(&sbuff, &tt) == true);

	fr_sbuff_init_in(&sbuff, "b", 1);
	TEST_CHECK(fr_sbuff_is_terminal(&sbuff, &tt) == false);

	TEST_CASE("Comparison operators are found before any following character");
	fr_sbuff_init_in(&sbuff, "<a", 2);
	TEST_CHECK(fr_sbuff_is_terminal(&sbuff, &tt_cmp) == true);

	fr_sbuff_init_in(&sbuff, ">a", 2);
	TEST_CHECK(fr_sbuff_is_terminal(&sbuff, &tt_cmp) == true);

	fr_sbuff_init_in(&sbuff, "=a", 2);
	TEST_CHECK(fr_sbuff_is_terminal(&sbuff, &tt_cmp) == true);
}

static void test_talloc_reset(void)
{
	fr_sbuff_t		sbuff;
	fr_sbuff_uctx_talloc_t	tctx;
	char			fill[3000];

	memset(fill, 'a', sizeof(fill));

	TEST_CASE("A reset after the buffer grows restores the initial size, and keeps start at the buffer");
	TEST_CHECK(fr_sbuff_init_talloc(NULL, &sbuff, &tctx, 16, 4096) == &sbuff);
	TEST_CHECK_SLEN(fr_sbuff_in_bstrncpy(&sbuff, fill, sizeof(fill)), sizeof(fill));
	TEST_CHECK(fr_sbuff_reset_talloc(&sbuff) == 0);
	TEST_CHECK(sbuff.start == sbuff.buff);
	TEST_CHECK(sbuff.p == sbuff.buff);
	TEST_CHECK_LEN(fr_sbuff_remaining(&sbuff), 16);
	TEST_CHECK_LEN(talloc_array_length(sbuff.buff), 17);
	talloc_free(sbuff.buff);

	TEST_CASE("A reset of a buffer at its initial size keeps the full capacity");
	TEST_CHECK(fr_sbuff_init_talloc(NULL, &sbuff, &tctx, 8, 8) == &sbuff);
	TEST_CHECK(fr_sbuff_reset_talloc(&sbuff) == 0);
	TEST_CHECK_LEN(fr_sbuff_remaining(&sbuff), 8);
	TEST_CHECK_SLEN(fr_sbuff_in_bstrncpy(&sbuff, fill, 8), 8);
	TEST_CHECK(fr_sbuff_reset_talloc(&sbuff) == 0);
	TEST_CHECK_SLEN(fr_sbuff_in_bstrncpy(&sbuff, fill, 8), 8);
	talloc_free(sbuff.buff);
}

static void test_unsigned_negative_after_space(void)
{
	uint8_t		out8;
	uint64_t	out64;

	TEST_CASE("Unsigned parsers reject a minus sign which follows white space");
	TEST_CHECK(fr_sbuff_out_uint64(&out64, &FR_SBUFF_IN_STR(" -1"), false) == FR_SBUFF_ERR_UNDERFLOW);
	TEST_CHECK(fr_sbuff_out_uint8(&out8, &FR_SBUFF_IN_STR("\t-1"), false) == FR_SBUFF_ERR_UNDERFLOW);

	TEST_CASE("Unsigned parsers still accept white space before a number");
	TEST_CHECK(fr_sbuff_out_uint64(&out64, &FR_SBUFF_IN_STR(" 1"), false) == FR_SBUFF_OK);
	TEST_CHECK(out64 == 1);
}

static void test_unescape_hex_strict(void)
{
	char				out[8] = {};
	size_t				len;
	fr_sbuff_unescape_rules_t	rules = {
						.chr = '\\',
						.do_hex = true
					};

	TEST_CASE("A hex escape with two hex digits is decoded");
	TEST_CHECK_RET(fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &FR_SBUFF_IN_STR("\\x41"),
						   SIZE_MAX, NULL, &rules), FR_SBUFF_OK);
	TEST_CHECK_LEN(len, 1);
	TEST_CHECK(out[0] == 'A');

	TEST_CASE("A hex escape with white space or a sign before the digits is not decoded");
	TEST_CHECK(fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &FR_SBUFF_IN_STR("\\x 5"),
						SIZE_MAX, NULL, &rules) == FR_SBUFF_OK);
	TEST_CHECK((len == 0) || (out[0] != 0x05));

	TEST_CHECK(fr_sbuff_out_unescape_until(&len, &FR_SBUFF_OUT(out, sizeof(out)), &FR_SBUFF_IN_STR("\\x+5"),
						SIZE_MAX, NULL, &rules) == FR_SBUFF_OK);
	TEST_CHECK((len == 0) || (out[0] != 0x05));
}

static void test_adv_past_allowed_multi_terminal(void)
{
	fr_sbuff_t	sbuff;
	bool		allowed[SBUFF_CHAR_CLASS] = {
				SBUFF_CHAR_CLASS_ALPHA_NUM,
				['-'] = true,
				['='] = true
			};
	fr_sbuff_term_t	tt = FR_SBUFF_TERMS(
				L("-=")
			);
	fr_sbuff_term_t	tt_single = FR_SBUFF_TERMS(
				L("-"),
				L("-=")
			);

	TEST_CASE("The scan stops at an allowed character which starts a multi-character terminal");
	fr_sbuff_init_in(&sbuff, "Framed-=User", 12);
	TEST_CHECK_LEN(fr_sbuff_adv_past_allowed(&sbuff, SIZE_MAX, allowed, &tt), 6);

	TEST_CASE("The scan continues past an allowed character which is not part of a terminal");
	fr_sbuff_init_in(&sbuff, "Framed-User", 11);
	TEST_CHECK_LEN(fr_sbuff_adv_past_allowed(&sbuff, SIZE_MAX, allowed, &tt), 11);

	TEST_CASE("An allowed character which is also a one-character terminal is consumed");
	fr_sbuff_init_in(&sbuff, "Framed-=User", 12);
	TEST_CHECK_LEN(fr_sbuff_adv_past_allowed(&sbuff, SIZE_MAX, allowed, &tt_single), 12);
}

static void test_marker_release_dropped(void)
{
	fr_sbuff_t		sbuff;
	fr_sbuff_marker_t	a, b, c;

	fr_sbuff_init_in(&sbuff, "abcdefgh", 8);

	TEST_CASE("Releasing a marker also releases the markers added after it");
	fr_sbuff_marker(&a, &sbuff);
	fr_sbuff_marker(&b, &sbuff);
	fr_sbuff_marker(&c, &sbuff);
	fr_sbuff_marker_release(&b);
	TEST_CHECK(sbuff.m == &a);

	TEST_CASE("Releasing a marker which was already released does not relink it");
	fr_sbuff_marker_release(&c);
	TEST_CHECK(sbuff.m == &a);

	TEST_CASE("The oldest marker can be released after the others");
	fr_sbuff_marker_release(&a);
	TEST_CHECK(sbuff.m == NULL);

	TEST_CASE("Releasing the same marker twice does nothing");
	fr_sbuff_marker(&a, &sbuff);
	fr_sbuff_marker(&b, &sbuff);
	fr_sbuff_marker_release(&b);
	fr_sbuff_marker_release(&b);
	TEST_CHECK(sbuff.m == &a);
	fr_sbuff_marker_release(&a);
	TEST_CHECK(sbuff.m == NULL);
}

static void test_talloc_extend_max(void)
{
	fr_sbuff_t		sbuff;
	fr_sbuff_uctx_talloc_t	tctx;

	TEST_CHECK(fr_sbuff_init_talloc(NULL, &sbuff, &tctx, 4, 8) == &sbuff);

	TEST_CASE("A talloc sbuff holds max bytes of data");
	TEST_CHECK_SLEN(fr_sbuff_in_strcpy(&sbuff, "01234567"), 8);
	TEST_CHECK_LEN(talloc_array_length(sbuff.buff), 9);

	TEST_CASE("Writing past max fails, and says why");
	fr_strerror_clear();
	TEST_CHECK(fr_sbuff_in_strcpy(&sbuff, "8") < 0);
	TEST_CHECK(fr_strerror_peek()[0] != '\0');
	TEST_CHECK_STRCMP(sbuff.start, "01234567");
	talloc_free(sbuff.buff);

	TEST_CASE("A talloc sbuff whose size is one less than max can still grow by one byte");
	TEST_CHECK(fr_sbuff_init_talloc(NULL, &sbuff, &tctx, 7, 8) == &sbuff);
	TEST_CHECK_SLEN(fr_sbuff_in_strcpy(&sbuff, "01234567"), 8);
	talloc_free(sbuff.buff);

	TEST_CASE("A talloc sbuff with a max of SIZE_MAX can grow");
	TEST_CHECK(fr_sbuff_init_talloc(NULL, &sbuff, &tctx, 4, SIZE_MAX) == &sbuff);
	TEST_CHECK_SLEN(fr_sbuff_in_strcpy(&sbuff, "0123456789"), 10);
	talloc_free(sbuff.buff);
}

static void test_abs_children(void)
{
	fr_sbuff_t	sbuff, child;

	fr_sbuff_init_in(&sbuff, "abcdef", 6);
	TEST_CHECK_LEN(fr_sbuff_advance(&sbuff, 2), 2);

	TEST_CASE("An absolute child starts at the start of its parent, and does not move its parent");
	child = FR_SBUFF_ABS(&sbuff);
	TEST_CHECK(fr_sbuff_start(&child) == fr_sbuff_start(&sbuff));
	TEST_CHECK(fr_sbuff_current(&child) == fr_sbuff_current(&sbuff));
	TEST_CHECK_LEN(fr_sbuff_advance(&child, 2), 2);
	TEST_CHECK_LEN(fr_sbuff_used(&sbuff), 2);

	TEST_CASE("A bound absolute child starts at the start of its parent, and moves its parent");
	child = FR_SBUFF_BIND_CURRENT_ABS(&sbuff);
	TEST_CHECK(fr_sbuff_start(&child) == fr_sbuff_start(&sbuff));
	TEST_CHECK_LEN(fr_sbuff_advance(&child, 2), 2);
	TEST_CHECK_LEN(fr_sbuff_used(&sbuff), 4);
}

static void test_talloc_trim_reset_markers(void)
{
	fr_sbuff_t		sbuff;
	fr_sbuff_uctx_talloc_t	tctx;
	fr_sbuff_marker_t	m;

	TEST_CHECK(fr_sbuff_init_talloc(NULL, &sbuff, &tctx, 4, 64) == &sbuff);
	TEST_CHECK_SLEN(fr_sbuff_in_strcpy(&sbuff, "0123456789"), 10);

	TEST_CASE("Trimming moves a marker which is past the new end to the new end");
	fr_sbuff_marker(&m, &sbuff);
	TEST_CHECK(fr_sbuff_trim_talloc(&sbuff, 4) == 0);
	TEST_CHECK(fr_sbuff_current(&m) == fr_sbuff_end(&sbuff));
	TEST_CHECK_LEN(fr_sbuff_end(&sbuff) - fr_sbuff_start(&sbuff), 4);

	TEST_CASE("Resetting removes every marker");
	TEST_CHECK(fr_sbuff_reset_talloc(&sbuff) == 0);
	TEST_CHECK(sbuff.m == NULL);
	talloc_free(sbuff.buff);
}

TEST_LIST = {
	/*
	 *	Basic tests
	 */
	{ "fr_sbuff_init",			test_parse_init },
	{ "fr_sbuff_is_char",			test_is_char },
	{ "fr_sbuff_out_bstrncpy_exact",	test_bstrncpy_exact },
	{ "fr_sbuff_out_bstrncpy",		test_bstrncpy },
	{ "fr_sbuff_out_bstrncpy_allowed",	test_bstrncpy_allowed },
	{ "fr_sbuff_out_bstrncpy_until",	test_bstrncpy_until },
	{ "multi-char terminals",		test_unescape_multi_char_terminals },
	{ "fr_sbuff_out_unescape_until",	test_unescape_until },
	{ "fr_sbuff_out_unescape_until_escape_bounds",	test_unescape_until_escape_bounds },
	{ "fr_sbuff_terminal_eof",		test_eof_terminal },
	{ "terminal search past visible end",	test_terminal_search_past_visible_end },
	{ "terminal search at end no overrun",	test_terminal_search_at_end_no_overrun },
	{ "terminal merge",			test_terminal_merge },

	/*
	 *	Extending buffer
	 */
	{ "fr_sbuff_talloc_extend",		test_talloc_extend },
	{ "fr_sbuff_talloc_extend_init_zero",	test_talloc_extend_init_zero },
	{ "fr_sbuff_talloc_extend_multi_level",	test_talloc_extend_multi_level },
	{ "fr_sbuff_talloc_extend_with_marker",	test_talloc_extend_with_marker },
	{ "fr_sbuff_talloc_extend_with_shift",	test_talloc_extend_with_shift},
	{ "fr_sbuff_shift_used_accounting",	test_shift_used_accounting},
	{ "fr_sbuff_marker_update_end",	test_marker_update_end},
	{ "fr_sbuff_marker_update_end_after_shift",	test_marker_update_end_after_shift},
	{ "fr_sbuff_file_extend",		test_file_extend },
	{ "fr_sbuff_file_extend_max",		test_file_extend_max },
	{ "fr_sbuff_file_extend_error",		test_file_extend_error },

	/*
	 *	Typed parsing
	 */
	{ "fr_sbuff_out_int",			test_out_int },
	{ "fr_sbuff_out_uint",			test_out_uint },
	{ "fr_sbuff_out_float",			test_out_float },
	{ "fr_sbuff_out_bool",			test_out_bool },

	{ "fr_sbuff_no_advance",		test_no_advance },

	/*
	 *	Token skipping
	 */
	{ "fr_sbuff_adv_past_str", 		test_adv_past_str },
	{ "fr_sbuff_adv_past_strcase", 		test_adv_past_strcase },
	{ "fr_sbuff_adv_past_whitespace",	test_adv_past_whitespace },
	{ "fr_sbuff_adv_past_allowed",		test_adv_past_allowed },
	{ "fr_sbuff_adv_until",			test_adv_until },

	/*
	 *	Token searching
	 */
	{ "fr_sbuff_adv_to_utf8",		test_adv_to_utf8 },
	{ "fr_sbuff_adv_to_chr",		test_adv_to_chr },
	{ "fr_sbuff_adv_to_str",		test_adv_to_str },
	{ "fr_sbuff_adv_to_strcase",		test_adv_to_strcase },

	/*
	 *	Advancement
	 */
	{ "fr_sbuff_next_if_char",		test_next_if_char },
	{ "fr_sbuff_next_unless_char", 		test_next_unless_char },
	{ "fr_sbuff_is_terminal_shared_prefix",	test_is_terminal_shared_prefix },
	{ "fr_sbuff_talloc_reset",		test_talloc_reset },
	{ "fr_sbuff_unsigned_negative_space",	test_unsigned_negative_after_space },
	{ "fr_sbuff_file_extend_full",		test_file_extend_full },
	{ "fr_sbuff_unescape_hex_strict",	test_unescape_hex_strict },
	{ "fr_sbuff_adv_past_allowed_multi",	test_adv_past_allowed_multi_terminal },
	{ "fr_sbuff_marker_release_dropped",	test_marker_release_dropped },
	{ "fr_sbuff_talloc_extend_max",		test_talloc_extend_max },
	{ "fr_sbuff_abs_children",		test_abs_children },
	{ "fr_sbuff_talloc_trim_reset_markers",	test_talloc_trim_reset_markers },

	TEST_TERMINATOR
};
