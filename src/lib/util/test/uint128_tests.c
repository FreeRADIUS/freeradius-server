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

/** Tests for the 128 bit unsigned integer functions
 *
 * Every test builds the expected value with `uint128_new()` and compares with
 * `uint128_eq()`.  The same assertions then check the native operators on a
 * build with 128 bit integers, and the fallback functions on a build without.
 *
 * @file src/lib/util/test/uint128_tests.c
 *
 * @copyright 2026 Arran Cudbard-Bell ("a.cudbardb@freeradius.org")
 */
#include "acutest_common_init.h"

#include <freeradius-devel/util/uint128.h>

#define CHECK_U128(_got, _h, _l) \
do { \
	uint128_t _g = (_got); \
	TEST_CHECK(uint128_eq(_g, uint128_new(_h, _l))); \
	TEST_MSG("Expected %016" PRIx64 "%016" PRIx64 ", got %016" PRIx64 "%016" PRIx64, \
		 (uint64_t)(_h), (uint64_t)(_l), uint128_to_64(uint128_rshift(_g, 64)), uint128_to_64(_g)); \
} while (0)

static void test_gen_mask(void)
{
	CHECK_U128(uint128_gen_mask(0), 0, 0);
	CHECK_U128(uint128_gen_mask(3), 0, 0x7);
	CHECK_U128(uint128_gen_mask(63), 0, UINT64_MAX >> 1);
	CHECK_U128(uint128_gen_mask(64), 0, UINT64_MAX);
	CHECK_U128(uint128_gen_mask(65), 0x1, UINT64_MAX);
	CHECK_U128(uint128_gen_mask(127), UINT64_MAX >> 1, UINT64_MAX);
	CHECK_U128(uint128_gen_mask(128), UINT64_MAX, UINT64_MAX);
}

static void test_increment_decrement(void)
{
	CHECK_U128(uint128_increment(uint128_new(0, 1)), 0, 2);
	CHECK_U128(uint128_increment(uint128_new(0, UINT64_MAX)), 1, 0);
	CHECK_U128(uint128_decrement(uint128_new(0, 2)), 0, 1);
	CHECK_U128(uint128_decrement(uint128_new(1, 0)), 0, UINT64_MAX);
}

static void test_add_sub(void)
{
	CHECK_U128(uint128_add(uint128_new(0, UINT64_MAX), uint128_new(0, 1)), 1, 0);
	CHECK_U128(uint128_add(uint128_new(1, 2), uint128_new(3, 4)), 4, 6);
	CHECK_U128(uint128_sub(uint128_new(1, 0), uint128_new(0, 1)), 0, UINT64_MAX);
	CHECK_U128(uint128_sub(uint128_new(4, 6), uint128_new(3, 4)), 1, 2);
}

static void test_mul(void)
{
	CHECK_U128(uint128_mul64(UINT64_MAX, UINT64_MAX), UINT64_MAX - 1, 1);
	CHECK_U128(uint128_mul64(1ULL << 32, 1ULL << 32), 1, 0);
	CHECK_U128(uint128_mul(uint128_new(1, 2), uint128_new(0, 3)), 3, 6);
	CHECK_U128(uint128_mul(uint128_new(0, UINT64_MAX), uint128_new(0, 2)), 1, UINT64_MAX - 1);
}

static void test_lshift(void)
{
	CHECK_U128(uint128_lshift(uint128_new(0x12, 0x34), 0), 0x12, 0x34);
	CHECK_U128(uint128_lshift(uint128_new(0, 1), 1), 0, 2);
	CHECK_U128(uint128_lshift(uint128_new(0, 1), 63), 0, 1ULL << 63);
	CHECK_U128(uint128_lshift(uint128_new(0, 0xff), 60), 0xf, 0xfULL << 60);
	CHECK_U128(uint128_lshift(uint128_new(0, 1), 64), 1, 0);
	CHECK_U128(uint128_lshift(uint128_new(0, 3), 100), 3ULL << 36, 0);
	CHECK_U128(uint128_lshift(uint128_new(0, 1), 127), 1ULL << 63, 0);
}

static void test_rshift(void)
{
	CHECK_U128(uint128_rshift(uint128_new(0x12, 0x34), 0), 0x12, 0x34);
	CHECK_U128(uint128_rshift(uint128_new(0, 2), 1), 0, 1);
	CHECK_U128(uint128_rshift(uint128_new(0xf, 0xfULL << 60), 60), 0, 0xff);
	CHECK_U128(uint128_rshift(uint128_new(1, 0), 64), 0, 1);
	CHECK_U128(uint128_rshift(uint128_new(3ULL << 36, 0), 100), 0, 3);
	CHECK_U128(uint128_rshift(uint128_new(1ULL << 63, 0), 127), 0, 1);
}

static void test_bitwise(void)
{
	CHECK_U128(uint128_band(uint128_new(0xff00, 0x0ff0), uint128_new(0x0ff0, 0xff00)), 0x0f00, 0x0f00);
	CHECK_U128(uint128_bor(uint128_new(0xff00, 0x0ff0), uint128_new(0x0ff0, 0xff00)), 0xfff0, 0xfff0);
}

static void test_compare(void)
{
	TEST_CHECK(uint128_eq(uint128_new(1, 2), uint128_new(1, 2)));
	TEST_CHECK(!uint128_eq(uint128_new(1, 2), uint128_new(2, 1)));

	TEST_CHECK(uint128_gt(uint128_new(1, 0), uint128_new(0, UINT64_MAX)));
	TEST_CHECK(!uint128_gt(uint128_new(0, UINT64_MAX), uint128_new(1, 0)));
	TEST_CHECK(uint128_gt(uint128_new(1, 2), uint128_new(1, 1)));
	TEST_CHECK(!uint128_gt(uint128_new(1, 1), uint128_new(1, 1)));
}

static void test_to_64(void)
{
	TEST_CHECK(uint128_to_64(uint128_new(UINT64_MAX, 0x1234)) == 0x1234);
}

TEST_LIST = {
	{ "gen_mask",				test_gen_mask },
	{ "increment_decrement",		test_increment_decrement },
	{ "add_sub",				test_add_sub },
	{ "mul",				test_mul },
	{ "lshift",				test_lshift },
	{ "rshift",				test_rshift },
	{ "bitwise",				test_bitwise },
	{ "compare",				test_compare },
	{ "to_64",				test_to_64 },

	TEST_TERMINATOR
};
