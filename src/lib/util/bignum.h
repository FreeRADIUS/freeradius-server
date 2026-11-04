#pragma once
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

/** Arbitrary precision integers stored as big-endian two's complement
 *
 * An integer is a big-endian two's complement byte string, the same as the
 * content octets of a Distinguished Encoding Rules (DER) INTEGER.  An empty
 * integer is zero.
 *
 * Functions which only examine an integer take a pointer and a length.
 * Functions which consume or write an integer take an `fr_dbuff_t`, and use
 * the remaining bytes.
 *
 * Trimming, fixed-width copying, and comparison work on the bytes directly.
 * Conversion to and from an OpenSSL `BIGNUM`, printing, and parsing require
 * OpenSSL.
 *
 * @file src/lib/util/bignum.h
 *
 * @copyright 2026 Arran Cudbard-Bell (a.cudbardb@freeradius.org)
 */
RCSIDH(bignum_h, "$Id$")

#ifdef __cplusplus
extern "C" {
#endif

#include <freeradius-devel/build.h>
#include <freeradius-devel/missing.h>
#include <freeradius-devel/util/dbuff.h>
#include <freeradius-devel/util/sbuff.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef HAVE_OPENSSL_BN_H
#  include <freeradius-devel/tls/openssl_user_macros.h>
#  include <openssl/bn.h>
#endif

/** Longest integer, in bytes, that `fr_bignum_bn_from_substr()` accepts
 *
 * 1025 bytes hold a positive integer of up to 8192 bits, such as a
 * Rivest-Shamir-Adleman (RSA) modulus, plus the sign byte that the integer
 * needs when the high bit is set.
 */
#define FR_BIGNUM_MAX_LEN	((size_t) 1025)

/** Error return of `fr_bignum_copy_fixed()` and `fr_bignum_from_bn()`
 *
 * Both functions return `FR_BIGNUM_ERROR` when the integer does not fit in
 * `outlen` bytes, or on any other error.  Any other negative return value is
 * the number of bytes by which the output buffer was too short, negated.
 */
#define FR_BIGNUM_ERROR		SSIZE_MIN

/** Whether a big-endian two's complement integer is negative
 *
 * @param[in] in	Integer to test, at least one byte long.
 * @return true if the high bit of the first byte is set.
 */
static inline bool fr_bignum_is_negative(uint8_t const *in)
{
	return (in[0] & 0x80) != 0;
}

size_t		fr_bignum_trim(uint8_t const *in, size_t inlen);

ssize_t		fr_bignum_copy_fixed(fr_dbuff_t *out, size_t outlen, fr_dbuff_t *in) CC_HINT(nonnull);

fr_cmp_ret_t	fr_bignum_cmp(uint8_t const *a, size_t alen, uint8_t const *b, size_t blen);

#ifdef HAVE_OPENSSL_BN_H
BN_CTX		*fr_bignum_bn_ctx(void);

int		fr_bignum_to_bn(BIGNUM *out, fr_dbuff_t *in) CC_HINT(nonnull);

size_t		fr_bignum_bn_len(BIGNUM const *in) CC_HINT(nonnull);

ssize_t		fr_bignum_from_bn(fr_dbuff_t *out, size_t outlen, BIGNUM const *in) CC_HINT(nonnull);

fr_slen_t	fr_bignum_print(fr_sbuff_t *out, fr_dbuff_t *in) CC_HINT(nonnull);

fr_slen_t	fr_bignum_bn_from_substr(BIGNUM *out, fr_sbuff_t *in, fr_sbuff_term_t const *tt) CC_HINT(nonnull(1,2));
#endif

#ifdef __cplusplus
}
#endif
