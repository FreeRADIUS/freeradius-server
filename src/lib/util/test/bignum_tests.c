/*
 *   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation; either version 2 of the License, or
 *   (at your option) any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program; if not, write to the Free Software
 *   Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

/** Tests for arbitrary precision integers stored as big-endian two's complement
 *
 * @file src/lib/util/test/bignum_tests.c
 *
 * @copyright 2026 Arran Cudbard-Bell ("a.cudbardb@freeradius.org")
 */

static void test_init(void);
#define TEST_GLOBAL_INIT test_init()

#include "acutest_common_init.h"
#include "acutest_helpers.h"

#include <freeradius-devel/util/bignum.h>
#include <freeradius-devel/util/version.h>

/*
 *	The clang static analyser does not see that a failed TEST_CHECK()
 *	fails the test.  The analyser follows the path where a function
 *	under test returned an error and wrote nothing, and reports the
 *	next read of the output buffer as a read of an undefined value.
 *
 *	Each test initialises its output buffer to zero.
 */

static TALLOC_CTX *autofree;

static void test_init(void)
{
	autofree = talloc_autofree_context();
	if (!autofree) {
		fr_perror("bignum_tests");
		fr_exit_now(EXIT_FAILURE);
	}

	if (fr_check_lib_magic(RADIUSD_MAGIC_NUMBER) < 0) {
		fr_perror("bignum_tests");
		fr_exit_now(EXIT_FAILURE);
	}
}

/*
 *	The serial number of raddb/certs/rsa/ca.pem, 160 bits.
 */
static uint8_t const serial[] = {
	0x46, 0xf0, 0xe1, 0xa1, 0xb4, 0x19, 0xce, 0x63, 0xb2, 0x36,
	0x9c, 0x95, 0x33, 0xa9, 0x3b, 0x13, 0x34, 0xfe, 0x16, 0xa0
};

#ifdef HAVE_OPENSSL_BN_H
/*
 *	A BIGNUM test which expects a first byte of zero from the first
 *	write initialises the first byte of its output buffer to POISON.
 *	A function which writes nothing then still fails the test.
 */
#define POISON 0xa5

/*
 *	The negative of `serial`, in 20-byte two's complement.  Only the
 *	BIGNUM tests use the negative serial.
 */
static uint8_t const serial_neg[] = {
	0xb9, 0x0f, 0x1e, 0x5e, 0x4b, 0xe6, 0x31, 0x9c, 0x4d, 0xc9,
	0x63, 0x6a, 0xcc, 0x56, 0xc4, 0xec, 0xcb, 0x01, 0xe9, 0x60
};
#endif

static uint8_t const empty[1] = { 0x00 };

/** Initialise a dbuff over a byte array, and return the dbuff
 *
 * Because `FR_DBUFF_TMP()` expands the `_start` argument several times, a
 * compound literal passed directly to `FR_DBUFF_TMP()` creates one array per
 * expansion.  The pointers in the resulting dbuff would then point into
 * different arrays.
 */
static fr_dbuff_t *in_dbuff(fr_dbuff_t *dbuff, uint8_t const *bytes, size_t len)
{
	*dbuff = FR_DBUFF_TMP(bytes, len);
	return dbuff;
}

/*
 *	Return a pointer to a dbuff over the bytes in the macro arguments.
 *	The dbuff and the bytes are compound literals, which last until the
 *	end of the enclosing block.
 */
#define IN(...)	in_dbuff(&(fr_dbuff_t){}, (uint8_t const []){ __VA_ARGS__ }, sizeof((uint8_t const []){ __VA_ARGS__ }))

static void test_trim(void)
{
	TEST_CHECK(fr_bignum_trim((uint8_t const []){ 0x00, 0x00, 0x7f }, 3) == 1);
	TEST_CHECK(fr_bignum_trim((uint8_t const []){ 0x00, 0x80 }, 2) == 2);
	TEST_CHECK(fr_bignum_trim((uint8_t const []){ 0xff, 0xff, 0x80 }, 3) == 1);
	TEST_CHECK(fr_bignum_trim((uint8_t const []){ 0xff, 0x7f }, 2) == 2);
	TEST_CHECK(fr_bignum_trim((uint8_t const []){ 0x00, 0x00 }, 2) == 1);
	TEST_CHECK(fr_bignum_trim(NULL, 0) == 0);
}

static void test_copy_fixed(void)
{
	uint8_t		buff[4] = {};
	fr_dbuff_t	out;
	fr_dbuff_t	*in;
	ssize_t		slen;

	out = FR_DBUFF_TMP(buff, sizeof(buff));
	in = IN(0x80);
	TEST_CHECK(fr_bignum_copy_fixed(&out, sizeof(buff), in) == 4);
	TEST_CHECK(memcmp(buff, (uint8_t const []){ 0xff, 0xff, 0xff, 0x80 }, 4) == 0);
	TEST_CHECK(fr_dbuff_remaining(in) == 0);

	out = FR_DBUFF_TMP(buff, sizeof(buff));
	TEST_CHECK(fr_bignum_copy_fixed(&out, sizeof(buff), IN(0x00, 0x00, 0x00, 0x00, 0x7f)) == 4);
	TEST_CHECK(memcmp(buff, (uint8_t const []){ 0x00, 0x00, 0x00, 0x7f }, 4) == 0);

	out = FR_DBUFF_TMP(buff, sizeof(buff));
	TEST_CHECK(fr_bignum_copy_fixed(&out, sizeof(buff), &FR_DBUFF_TMP(empty, 0)) == 4);
	TEST_CHECK(memcmp(buff, (uint8_t const []){ 0x00, 0x00, 0x00, 0x00 }, 4) == 0);

	/*
	 *	`fr_bignum_copy_fixed()` returns `FR_BIGNUM_ERROR` for 255 in
	 *	one byte, and does not consume the integer.
	 */
	out = FR_DBUFF_TMP(buff, sizeof(buff));
	in = IN(0x00, 0xff);
	TEST_CHECK(fr_bignum_copy_fixed(&out, 1, in) == FR_BIGNUM_ERROR);
	TEST_CHECK(fr_dbuff_remaining(in) == 2);

	/*
	 *	When the output buffer is shorter than `outlen`,
	 *	`fr_bignum_copy_fixed()` returns the shortfall, negated, and
	 *	does not consume the integer.
	 */
	out = FR_DBUFF_TMP(buff, 2);
	in = IN(0x01);
	slen = fr_bignum_copy_fixed(&out, 4, in);
	TEST_CHECK(slen == -2);
	TEST_MSG("Expected -2, got %zd", slen);
	TEST_CHECK(fr_dbuff_remaining(in) == 1);
}

static void test_cmp(void)
{
	uint8_t const	minus_one[] = { 0xff };
	uint8_t const	zero[] = { 0x00 };
	uint8_t const	one[] = { 0x01 };
	uint8_t const	p127[] = { 0x7f };
	uint8_t const	p128[] = { 0x00, 0x80 };
	uint8_t const	m128[] = { 0x80 };
	uint8_t const	m129[] = { 0xff, 0x7f };
	uint8_t const	padded_one[] = { 0x00, 0x00, 0x01 };

	TEST_CHECK(fr_bignum_cmp(minus_one, 1, zero, 1) == CMP_LT);
	TEST_CHECK(fr_bignum_cmp(zero, 1, one, 1) == CMP_LT);
	TEST_CHECK(fr_bignum_cmp(one, 1, minus_one, 1) == CMP_GT);
	TEST_CHECK(fr_bignum_cmp(p128, 2, p127, 1) == CMP_GT);
	TEST_CHECK(fr_bignum_cmp(p127, 1, p128, 2) == CMP_LT);
	TEST_CHECK(fr_bignum_cmp(m129, 2, m128, 1) == CMP_LT);
	TEST_CHECK(fr_bignum_cmp(m128, 1, m129, 2) == CMP_GT);
	TEST_CHECK(fr_bignum_cmp(padded_one, 3, one, 1) == CMP_EQ);
	TEST_CHECK(fr_bignum_cmp(serial, sizeof(serial), p128, 2) == CMP_GT);

	/*
	 *	An empty integer is zero.
	 */
	TEST_CHECK(fr_bignum_cmp(zero, 0, zero, 1) == CMP_EQ);
	TEST_CHECK(fr_bignum_cmp(zero, 1, zero, 0) == CMP_EQ);
	TEST_CHECK(fr_bignum_cmp(zero, 0, one, 1) == CMP_LT);
	TEST_CHECK(fr_bignum_cmp(minus_one, 1, zero, 0) == CMP_LT);
}

#ifdef HAVE_OPENSSL_BN_H
/** Check a round trip of an integer through a `BIGNUM`
 *
 * Loads `in` into a `BIGNUM`, then checks the decimal value, the minimal
 * length, and the bytes that `fr_bignum_from_bn()` writes back.
 */
static void check_round_trip(uint8_t const *in, size_t inlen, char const *dec, size_t minlen)
{
	BN_CTX	*ctx = fr_bignum_bn_ctx();
	BIGNUM	*bn;
	char	*out_dec;
	uint8_t	out[64] = { POISON };

	TEST_ASSERT(ctx != NULL);
	BN_CTX_start(ctx);
	bn = BN_CTX_get(ctx);
	TEST_ASSERT(bn != NULL);

	TEST_CHECK(fr_bignum_to_bn(bn, &FR_DBUFF_TMP(in, inlen)) == 0);

	out_dec = BN_bn2dec(bn);
	TEST_CHECK(strcmp(out_dec, dec) == 0);
	TEST_MSG("Expected %s, got %s", dec, out_dec);
	OPENSSL_free(out_dec);

	TEST_CHECK(fr_bignum_bn_len(bn) == minlen);
	TEST_MSG("Expected minimal length %zu, got %zu for %s", minlen, fr_bignum_bn_len(bn), dec);

	TEST_CHECK(fr_bignum_from_bn(&FR_DBUFF_TMP(out, sizeof(out)), minlen, bn) == (ssize_t)minlen);
	TEST_CHECK(memcmp(out, in, minlen) == 0);

	BN_CTX_end(ctx);
}

static void test_bn_round_trip(void)
{
	check_round_trip((uint8_t const []){ 0x00 }, 1, "0", 1);
	check_round_trip((uint8_t const []){ 0x01 }, 1, "1", 1);
	check_round_trip((uint8_t const []){ 0xff }, 1, "-1", 1);
	check_round_trip((uint8_t const []){ 0x7f }, 1, "127", 1);
	check_round_trip((uint8_t const []){ 0x00, 0x80 }, 2, "128", 2);
	check_round_trip((uint8_t const []){ 0x80 }, 1, "-128", 1);
	check_round_trip((uint8_t const []){ 0xff, 0x7f }, 2, "-129", 2);
	check_round_trip((uint8_t const []){ 0x00, 0xff }, 2, "255", 2);
	check_round_trip((uint8_t const []){ 0xff, 0x00 }, 2, "-256", 2);
	check_round_trip(serial, sizeof(serial), "405001188094506869314745773965586777842074392224", sizeof(serial));
	check_round_trip(serial_neg, sizeof(serial_neg), "-405001188094506869314745773965586777842074392224",
			 sizeof(serial_neg));
}

static void test_to_bn_reuse(void)
{
	BN_CTX	*ctx = fr_bignum_bn_ctx();
	BIGNUM	*bn;
	uint8_t	out[1] = { POISON };

	TEST_ASSERT(ctx != NULL);
	BN_CTX_start(ctx);
	bn = BN_CTX_get(ctx);
	TEST_ASSERT(bn != NULL);

	/*
	 *	Loading zero, as 00 00 or as an empty integer, into a negative
	 *	`BIGNUM` must clear the sign of the `BIGNUM`.
	 */
	TEST_CHECK(fr_bignum_to_bn(bn, IN(0xfb)) == 0);
	TEST_CHECK(BN_is_negative(bn));
	TEST_CHECK(fr_bignum_to_bn(bn, IN(0x00, 0x00)) == 0);
	TEST_CHECK(!BN_is_negative(bn));
	TEST_CHECK(fr_bignum_from_bn(&FR_DBUFF_TMP(out, sizeof(out)), sizeof(out), bn) == 1);
	TEST_CHECK(out[0] == 0x00);

	TEST_CHECK(fr_bignum_to_bn(bn, IN(0xfb)) == 0);
	TEST_CHECK(fr_bignum_to_bn(bn, &FR_DBUFF_TMP(empty, 0)) == 0);
	TEST_CHECK(!BN_is_negative(bn));
	TEST_CHECK(fr_bignum_from_bn(&FR_DBUFF_TMP(out, sizeof(out)), sizeof(out), bn) == 1);
	TEST_CHECK(out[0] == 0x00);

	BN_CTX_end(ctx);
}

static void test_from_bn_fixed(void)
{
	BN_CTX	*ctx = fr_bignum_bn_ctx();
	BIGNUM	*bn;
	uint8_t	out[4] = {};
	ssize_t	slen;

	TEST_ASSERT(ctx != NULL);
	BN_CTX_start(ctx);
	bn = BN_CTX_get(ctx);
	TEST_ASSERT(bn != NULL);

	TEST_CHECK(BN_set_word(bn, 2) == 1);
	BN_set_negative(bn, 1);
	TEST_CHECK(fr_bignum_from_bn(&FR_DBUFF_TMP(out, sizeof(out)), sizeof(out), bn) == 4);
	TEST_CHECK(memcmp(out, (uint8_t const []){ 0xff, 0xff, 0xff, 0xfe }, 4) == 0);

	TEST_CHECK(BN_set_word(bn, 256) == 1);
	TEST_CHECK(fr_bignum_from_bn(&FR_DBUFF_TMP(out, sizeof(out)), 1, bn) == FR_BIGNUM_ERROR);

	/*
	 *	When the output buffer is shorter than `outlen`,
	 *	`fr_bignum_from_bn()` returns the shortfall, negated.
	 */
	slen = fr_bignum_from_bn(&FR_DBUFF_TMP(out, 2), 4, bn);
	TEST_CHECK(slen == -2);
	TEST_MSG("Expected -2, got %zd", slen);

	/*
	 *	With an `outlen` of 0, `fr_bignum_from_bn()` writes the minimal
	 *	encoding.
	 */
	TEST_CHECK(BN_set_word(bn, 129) == 1);
	BN_set_negative(bn, 1);
	TEST_CHECK(fr_bignum_from_bn(&FR_DBUFF_TMP(out, sizeof(out)), 0, bn) == 2);
	TEST_CHECK(memcmp(out, (uint8_t const []){ 0xff, 0x7f }, 2) == 0);

	BN_zero(bn);
	TEST_CHECK(fr_bignum_from_bn(&FR_DBUFF_TMP(out, sizeof(out)), 0, bn) == 1);
	TEST_CHECK(out[0] == 0x00);

	BN_CTX_end(ctx);
}

static void test_print(void)
{
	char		buffer[128];
	fr_sbuff_t	sbuff = FR_SBUFF_OUT(buffer, sizeof(buffer));
	fr_dbuff_t	*in = IN(0xff, 0x7f);

	TEST_CHECK(fr_bignum_print(&sbuff, in) == 4);
	fr_sbuff_terminate(&sbuff);
	TEST_CHECK(strcmp(buffer, "-129") == 0);
	TEST_CHECK(fr_dbuff_remaining(in) == 2);

	fr_sbuff_set_to_start(&sbuff);
	TEST_CHECK(fr_bignum_print(&sbuff, &FR_DBUFF_TMP(serial, sizeof(serial))) == 48);
	fr_sbuff_terminate(&sbuff);
	TEST_CHECK(strcmp(buffer, "405001188094506869314745773965586777842074392224") == 0);

	sbuff = FR_SBUFF_OUT(buffer, 3);
	TEST_CHECK(fr_bignum_print(&sbuff, &FR_DBUFF_TMP(serial, sizeof(serial))) < 0);
}

/** Parse a string, then check the return value and the parsed value
 */
static void check_parse(char const *in, fr_slen_t expect_slen, char const *dec)
{
	BN_CTX		*ctx = fr_bignum_bn_ctx();
	BIGNUM		*bn;
	fr_slen_t	slen;

	TEST_ASSERT(ctx != NULL);
	BN_CTX_start(ctx);
	bn = BN_CTX_get(ctx);
	TEST_ASSERT(bn != NULL);

	slen = fr_bignum_bn_from_substr(bn, &FR_SBUFF_IN(in, strlen(in)), NULL);
	TEST_CHECK(slen == expect_slen);
	TEST_MSG("Parsing \"%s\": expected %zd, got %zd", in, expect_slen, slen);

	if ((slen > 0) && dec) {
		char *out_dec = BN_bn2dec(bn);

		TEST_CHECK(strcmp(out_dec, dec) == 0);
		TEST_MSG("Parsing \"%s\": expected %s, got %s", in, dec, out_dec);
		OPENSSL_free(out_dec);
	}

	BN_CTX_end(ctx);
}

static void test_parse(void)
{
	check_parse("123", 3, "123");
	check_parse("+5", 2, "5");
	check_parse("-0x10", 5, "-16");
	check_parse("0X1f", 4, "31");
	check_parse("017", 3, "15");
	check_parse("0", 1, "0");
	check_parse("-0", 2, "0");
	check_parse("08", 1, "0");
	check_parse("405001188094506869314745773965586777842074392224", 48,
		    "405001188094506869314745773965586777842074392224");
	check_parse("0x46F0E1A1B419CE63B2369C9533A93B1334FE16A0 trailing", 42,
		    "405001188094506869314745773965586777842074392224");

	check_parse("", -1, NULL);
	check_parse("abc", -1, NULL);
	check_parse("-", -2, NULL);
	check_parse("0x", -3, NULL);
}

static void test_parse_terminals(void)
{
	BN_CTX			*ctx = fr_bignum_bn_ctx();
	BIGNUM			*bn;
	fr_sbuff_term_t		tt = FR_SBUFF_TERM(" ");

	TEST_ASSERT(ctx != NULL);
	BN_CTX_start(ctx);
	bn = BN_CTX_get(ctx);
	TEST_ASSERT(bn != NULL);

	TEST_CHECK(fr_bignum_bn_from_substr(bn, &FR_SBUFF_IN_STR("42 more"), &tt) == 2);
	TEST_CHECK(fr_bignum_bn_from_substr(bn, &FR_SBUFF_IN_STR("42"), &tt) == 2);
	TEST_CHECK(fr_bignum_bn_from_substr(bn, &FR_SBUFF_IN_STR("42x"), &tt) < 0);

	BN_CTX_end(ctx);
}

/** Build a hexadecimal integer string for the length tests
 *
 * The string is an optional `-`, then `0x`, then `first`, then `fill_count`
 * copies of `fill`.  `check_parse_len()` frees the string.
 */
static char *make_hex(bool negative, char const *first, char const *fill, size_t fill_count)
{
	char	*out;
	size_t	i;

	out = talloc_asprintf(autofree, "%s0x%s", negative ? "-" : "", first);
	for (i = 0; i < fill_count; i++) {
		out = talloc_strdup_append_buffer(out, fill);
	}

	return out;
}

static void check_parse_len(char *in, bool ok)
{
	BN_CTX		*ctx = fr_bignum_bn_ctx();
	BIGNUM		*bn;
	fr_slen_t	slen;

	TEST_ASSERT(ctx != NULL);
	BN_CTX_start(ctx);
	bn = BN_CTX_get(ctx);
	TEST_ASSERT(bn != NULL);

	slen = fr_bignum_bn_from_substr(bn, &FR_SBUFF_IN(in, strlen(in)), NULL);
	if (ok) {
		TEST_CHECK(slen == (fr_slen_t)strlen(in));
		TEST_CHECK(fr_bignum_bn_len(bn) <= FR_BIGNUM_MAX_LEN);
	} else {
		TEST_CHECK(slen < 0);
	}
	TEST_MSG("%zu character integer: expected %s, got %zd", strlen(in), ok ? "success" : "failure", slen);

	BN_CTX_end(ctx);
	talloc_free(in);
}

static void test_parse_too_long(void)
{
	/*
	 *	A positive 8192-bit integer with the high bit set needs a sign
	 *	byte.  The minimal encoding is `FR_BIGNUM_MAX_LEN` (1025) bytes.
	 */
	check_parse_len(make_hex(false, "ff", "ff", FR_BIGNUM_MAX_LEN - 2), true);

	/*
	 *	2^8199 (80 followed by 1024 bytes of 00) has a 1025-byte
	 *	magnitude, which passes the magnitude check in the parse loop.
	 *	The positive integer also needs a sign byte, 1026 bytes in all,
	 *	and `fr_bignum_bn_from_substr()` rejects the integer.
	 */
	check_parse_len(make_hex(false, "80", "00", FR_BIGNUM_MAX_LEN - 1), false);

	/*
	 *	Because the minimal encoding of a negative power of two does not
	 *	need a sign byte, -2^8199 fits in 1025 bytes.
	 */
	check_parse_len(make_hex(true, "80", "00", FR_BIGNUM_MAX_LEN - 1), true);

	/*
	 *	`fr_bignum_bn_from_substr()` returns an error as soon as the
	 *	magnitude exceeds `FR_BIGNUM_MAX_LEN` bytes, without reading the
	 *	rest of the input.
	 */
	check_parse_len(make_hex(false, "ff", "ff", FR_BIGNUM_MAX_LEN * 2), false);
}
#endif

TEST_LIST = {
	/* Byte string operations, which do not need OpenSSL */
	{ "trim",				test_trim },
	{ "copy_fixed",				test_copy_fixed },
	{ "cmp",				test_cmp },

#ifdef HAVE_OPENSSL_BN_H
	/* Conversion to and from BIGNUM */
	{ "bn_round_trip",			test_bn_round_trip },
	{ "to_bn_reuse",			test_to_bn_reuse },
	{ "from_bn_fixed",			test_from_bn_fixed },

	/* Printing in decimal, parsing in decimal, octal, and hexadecimal */
	{ "print",				test_print },
	{ "parse",				test_parse },
	{ "parse_terminals",			test_parse_terminals },
	{ "parse_too_long",			test_parse_too_long },
#endif

	TEST_TERMINATOR
};
