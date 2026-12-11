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
 * @file src/lib/util/bignum.c
 *
 * @copyright 2026 Arran Cudbard-Bell (a.cudbardb@freeradius.org)
 */
RCSID("$Id$")

#include <freeradius-devel/util/bignum.h>
#include <freeradius-devel/util/strerror.h>

#ifdef HAVE_OPENSSL_BN_H
#  include <freeradius-devel/util/atexit.h>
#  include <openssl/crypto.h>
#endif

/** Find the minimal encoding of an integer
 *
 * The high bit of the first byte is the sign bit.  A set high bit makes the
 * integer negative, and a clear high bit makes the integer zero or positive.
 *
 * A leading 0x00 or 0xff byte is redundant when the high bit of the next byte
 * already gives the same sign.  Skips each leading 0x00 byte that precedes a
 * byte with the high bit clear, and each leading 0xff byte that precedes a
 * byte with the high bit set.  For example, 00 7f (127) trims to 7f, but
 * 00 80 (128) stays as 00 80, because 80 alone is -128.  A non-empty integer
 * keeps at least one byte.
 *
 * @param[in] in	Integer to trim.
 * @param[in] inlen	Length of `in`.
 * @return The length of the minimal encoding, which is the last bytes of `in`.
 */
size_t fr_bignum_trim(uint8_t const *in, size_t inlen)
{
	size_t skip = 0;

	while (((inlen - skip) > 1) &&
	       (((in[skip] == 0x00) && !(in[skip + 1] & 0x80)) || ((in[skip] == 0xff) && (in[skip + 1] & 0x80)))) {
		skip++;
	}

	return inlen - skip;
}

/** Write an integer into a fixed number of bytes
 *
 * Use `fr_bignum_copy_fixed()` when the integer must occupy a fixed width.
 * For example, an `int32` in network byte order needs exactly 4 bytes.  Two
 * integers also need the same length before a byte-by-byte operation, such as
 * a bitwise AND of the two integers.
 *
 * Trims the integer to the minimal encoding, then pads the minimal encoding on
 * the left to exactly `outlen` bytes.  The padding bytes are 0xff for a
 * negative integer, and 0x00 for zero or a positive integer.  The padding
 * bytes do not change the value.
 *
 * `fr_bignum_copy_fixed()` never truncates.  When the minimal encoding is
 * longer than `outlen`, `fr_bignum_copy_fixed()` writes nothing to `out`, does
 * not consume `in`, and returns `FR_BIGNUM_ERROR`.
 *
 * @param[out] out	Where to write the integer.  Must not overlap `in`.
 * @param[in] outlen	Number of bytes to write.
 * @param[in,out] in	Integer to write, consumed on success.
 * @return
 *	- `outlen` on success.
 *	- `FR_BIGNUM_ERROR` if the integer does not fit in `outlen` bytes.
 *	- < 0 the number of bytes by which `out` was too short, negated.
 */
ssize_t fr_bignum_copy_fixed(fr_dbuff_t *out, size_t outlen, fr_dbuff_t *in)
{
	fr_dbuff_t	our_out = FR_DBUFF(out);
	uint8_t const	*p = fr_dbuff_current(in);
	size_t		inlen = fr_dbuff_remaining(in);
	size_t		len = fr_bignum_trim(p, inlen);
	uint8_t		pad;

	p += inlen - len;

	if (len > outlen) {
		fr_strerror_printf("Integer needs %zu bytes, but only %zu bytes are available", len, outlen);
		return FR_BIGNUM_ERROR;
	}

	FR_DBUFF_EXTEND_LOWAT_OR_RETURN(&our_out, outlen);

	pad = ((len > 0) && fr_bignum_is_negative(p)) ? 0xff : 0x00;
	FR_DBUFF_MEMSET_RETURN(&our_out, pad, outlen - len);
	FR_DBUFF_IN_MEMCPY_RETURN(&our_out, p, len);

	(void)fr_dbuff_advance(in, inlen);

	return fr_dbuff_set(out, &our_out);
}

/** Compare two integers
 *
 * @param[in] a		First integer.
 * @param[in] alen	Length of `a`.
 * @param[in] b		Second integer.
 * @param[in] blen	Length of `b`.
 * @return
 *	- CMP_LT if a is less than b.
 *	- CMP_EQ if a equals b.
 *	- CMP_GT if a is greater than b.
 */
fr_cmp_ret_t fr_bignum_cmp(uint8_t const *a, size_t alen, uint8_t const *b, size_t blen)
{
	/*
	 *	An array of one, not a single byte, because `a` and `b` are used as arrays below.
	 */
	static uint8_t const	zero[1] = { 0x00 };
	size_t			amin, bmin;
	bool			a_neg, b_neg;

	if (alen == 0) {
		a = zero;
		alen = 1;
	}
	if (blen == 0) {
		b = zero;
		blen = 1;
	}

	amin = fr_bignum_trim(a, alen);
	bmin = fr_bignum_trim(b, blen);
	a += alen - amin;
	b += blen - bmin;

	a_neg = fr_bignum_is_negative(a);
	b_neg = fr_bignum_is_negative(b);

	if (a_neg != b_neg) return a_neg ? CMP_LT : CMP_GT;

	/*
	 *	When both integers have the same sign, a longer minimal encoding
	 *	means a greater value for zero or positive integers, and a
	 *	lesser value for negative integers.  For example, 256 (01 00) is
	 *	greater than 127 (7f), but -256 (ff 00) is less than -128 (80).
	 */
	if (amin != bmin) return ((amin > bmin) != a_neg) ? CMP_GT : CMP_LT;

	/*
	 *	For two's complement integers of the same sign and length,
	 *	`memcmp()` of the bytes gives the same order as a comparison of
	 *	the values.
	 */
	return CMP(memcmp(a, b, amin), 0);
}

#ifdef HAVE_OPENSSL_BN_H
static _Thread_local BN_CTX *fr_bignum_ctx;

static int _fr_bignum_ctx_free_on_exit(void *arg)
{
	BN_CTX_free(arg);
	return 0;
}

/** Return the calling thread's `BN_CTX`, allocating the `BN_CTX` on first use
 *
 * @return
 *	- The `BN_CTX` for the calling thread.
 *	- NULL if `BN_CTX_new()` fails.
 */
BN_CTX *fr_bignum_bn_ctx(void)
{
	BN_CTX *ctx;

	if (likely(fr_bignum_ctx != NULL)) return fr_bignum_ctx;

	ctx = BN_CTX_new();
	if (unlikely(!ctx)) {
		fr_strerror_const("Failed allocating BN_CTX");
		return NULL;
	}
	fr_atexit_thread_local(fr_bignum_ctx, _fr_bignum_ctx_free_on_exit, ctx);

	return ctx;
}

/** Return 2^(8 * len), to convert negative values to and from two's complement
 *
 * @param[in] ctx	Context to take the scratch `BIGNUM` from.  The caller
 *			must have called `BN_CTX_start()` on `ctx`, and must
 *			call `BN_CTX_end()` once the `BIGNUM` is no longer
 *			needed.
 * @param[in] len	Length of the two's complement integer, in bytes.
 * @return
 *	- 2^(8 * len), in a scratch `BIGNUM`.
 *	- NULL on allocation failure.
 */
static BIGNUM *fr_bignum_modulus(BN_CTX *ctx, size_t len)
{
	BIGNUM *modulus = BN_CTX_get(ctx);

	/*
	 *	Because `BN_bin2bn()` and `BN_bn2binpad()` read and write bytes
	 *	as an unsigned number, neither function handles a negative two's
	 *	complement integer.  Adding or subtracting 2^(8 * len) converts
	 *	between the unsigned number and the negative value.
	 *
	 *	For example, `BN_bin2bn()` reads the bytes ff 7f as 65407.
	 *	Subtracting 2^16 (65536) gives -129, the value that ff 7f
	 *	encodes.  To write -129 as two bytes, add 65536 to get 65407,
	 *	then write 65407 with `BN_bn2binpad()`.
	 */
	if (!modulus || !BN_set_word(modulus, 1) || !BN_lshift(modulus, modulus, (int)(len * 8))) return NULL;

	return modulus;
}

/** Load an integer into a BIGNUM
 *
 * @param[out] out	BIGNUM to load the integer into.
 * @param[in,out] in	Integer to load, consumed on success.
 * @return
 *	- 0 on success.
 *	- -1 on error.
 */
int fr_bignum_to_bn(BIGNUM *out, fr_dbuff_t *in)
{
	uint8_t const	*p = fr_dbuff_current(in);
	size_t		len = fr_dbuff_remaining(in);
#if OPENSSL_VERSION_NUMBER < 0x30200000L
	BN_CTX		*ctx;
	BIGNUM		*modulus;
#endif

	if (len > (INT_MAX / 8)) {
		fr_strerror_printf("Integer of %zu bytes is longer than the %d byte limit", len, INT_MAX / 8);
		return -1;
	}

	/*
	 *	When every byte is zero, neither `BN_bin2bn()` nor
	 *	`BN_signed_bin2bn()` clears the sign of a negative `out`.
	 */
	BN_zero(out);
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
	if (!BN_signed_bin2bn(p, (int)len, out)) {
		fr_strerror_const("Failed loading integer into BIGNUM");
		return -1;
	}
#else
	if (!BN_bin2bn(p, (int)len, out)) {
	error:
		fr_strerror_const("Failed loading integer into BIGNUM");
		return -1;
	}

	/*
	 *	When the high bit is set, `BN_bin2bn()` reads a value
	 *	2^(8 * len) greater than the negative value that the bytes
	 *	encode.
	 */
	if ((len > 0) && fr_bignum_is_negative(p)) {
		ctx = fr_bignum_bn_ctx();
		if (!ctx) return -1;

		BN_CTX_start(ctx);
		modulus = fr_bignum_modulus(ctx, len);
		if (!modulus || !BN_sub(out, out, modulus)) {
			BN_CTX_end(ctx);
			goto error;
		}
		BN_CTX_end(ctx);
	}
#endif

	(void)fr_dbuff_advance(in, len);

	return 0;
}

/** Return the length of the minimal encoding of a BIGNUM
 *
 * @param[in] in	BIGNUM to measure.
 * @return The smallest `outlen` that `fr_bignum_from_bn()` accepts for `in`.
 */
size_t fr_bignum_bn_len(BIGNUM const *in)
{
	int	bits = BN_num_bits(in);
	int	i;

	if (bits == 0) return 1;

	/*
	 *	`bits` is the length of the magnitude, in bits.  A positive
	 *	integer needs one more bit, for the sign.  `bits + 1` bits,
	 *	rounded up to whole bytes, is `bits / 8 + 1` bytes.
	 */
	if (!BN_is_negative(in)) return ((size_t)bits / 8) + 1;

	/*
	 *	A negative integer also needs `bits + 1` bits, unless the
	 *	magnitude is a power of two.  A negative power of two needs only
	 *	`bits` bits.  For example, -129 (ff 7f) needs two bytes, and
	 *	-128 (80) needs one byte.
	 */
	for (i = 0; i < (bits - 1); i++) {
		if (BN_is_bit_set(in, i)) return ((size_t)bits / 8) + 1;
	}

	return ((size_t)bits + 7) / 8;
}

/** Write a BIGNUM as an integer
 *
 * @param[out] out	Where to write the integer.
 * @param[in] outlen	Number of bytes to write, or 0 to write the minimal
 *			encoding.  A non-zero `outlen` pads the minimal encoding
 *			on the left to exactly `outlen` bytes.  The padding
 *			bytes are 0xff for a negative integer, and 0x00 for zero
 *			or a positive integer.
 * @param[in] in	`BIGNUM` to write.
 * @return
 *	- The number of bytes written on success.
 *	- `FR_BIGNUM_ERROR` if the integer does not fit in `outlen` bytes, or on
 *	  any other error.
 *	- < 0 the number of bytes by which `out` was too short, negated.
 */
ssize_t fr_bignum_from_bn(fr_dbuff_t *out, size_t outlen, BIGNUM const *in)
{
	fr_dbuff_t	our_out = FR_DBUFF(out);
	size_t		needed = fr_bignum_bn_len(in);
	BN_CTX		*ctx;
	BIGNUM		*twos;

	if (outlen == 0) outlen = needed;

	if (needed > outlen) {
		fr_strerror_printf("Integer needs %zu bytes, but only %zu bytes are available", needed, outlen);
		return FR_BIGNUM_ERROR;
	}
	if (outlen > (INT_MAX / 8)) {
		fr_strerror_printf("Output length of %zu bytes is longer than the %d byte limit", outlen, INT_MAX / 8);
		return FR_BIGNUM_ERROR;
	}

	FR_DBUFF_EXTEND_LOWAT_OR_RETURN(&our_out, outlen);

	if (!BN_is_negative(in)) {
		if (BN_bn2binpad(in, fr_dbuff_current(&our_out), (int)outlen) < 0) {
		error:
			fr_strerror_const("Failed writing integer from BIGNUM");
			return FR_BIGNUM_ERROR;
		}
		goto done;
	}

	/*
	 *	As of OpenSSL 3.5, `BN_signed_bn2bin()` sizes a negative value
	 *	from the magnitude, and refuses to write -1 into one byte.
	 *	Instead of calling `BN_signed_bn2bin()`, `fr_bignum_from_bn()`
	 *	adds 2^(8 * outlen) to the negative value, then writes the sum
	 *	as an unsigned number with `BN_bn2binpad()`.
	 */
	ctx = fr_bignum_bn_ctx();
	if (!ctx) return FR_BIGNUM_ERROR;

	BN_CTX_start(ctx);
	twos = fr_bignum_modulus(ctx, outlen);
	if (!twos || !BN_add(twos, twos, in) || (BN_bn2binpad(twos, fr_dbuff_current(&our_out), (int)outlen) < 0)) {
		BN_CTX_end(ctx);
		goto error;
	}
	BN_CTX_end(ctx);

done:
	(void)fr_dbuff_advance(&our_out, outlen);

	return fr_dbuff_set(out, &our_out);
}

/** Print an integer in decimal
 *
 * @param[out] out	Where to write the decimal string.
 * @param[in] in	Integer to print.
 * @return
 *	- >= 0 the number of bytes written to `out`.
 *	- `FR_BIGNUM_ERROR` on error.
 *	- < 0 if `out` is too small.
 */
fr_slen_t fr_bignum_print(fr_sbuff_t *out, fr_dbuff_t *in)
{
	fr_dbuff_t	our_in = FR_DBUFF(in);
	BN_CTX		*ctx = fr_bignum_bn_ctx();
	BIGNUM		*bn;
	char		*dec;
	fr_slen_t	slen;

	if (!ctx) return FR_BIGNUM_ERROR;

	BN_CTX_start(ctx);
	bn = BN_CTX_get(ctx);
	if (!bn) {
		fr_strerror_const("Failed allocating BIGNUM");
	error:
		BN_CTX_end(ctx);
		return FR_BIGNUM_ERROR;
	}
	if (fr_bignum_to_bn(bn, &our_in) < 0) goto error;

	dec = BN_bn2dec(bn);
	if (!dec) {
		fr_strerror_const("Failed converting integer to decimal");
		goto error;
	}
	BN_CTX_end(ctx);

	slen = fr_sbuff_in_bstrncpy(out, dec, strlen(dec));
	OPENSSL_free(dec);

	return slen;
}

/** Parse an integer into a BIGNUM
 *
 * Accepts the same forms as `strtoll()` with a base of 0:
 *	- An optional `-` or `+`.
 *	- Then one of:
 *	  - `0x` or `0X` followed by hexadecimal digits.
 *	  - `0` followed by octal digits.
 *	  - Decimal digits.
 *
 * Unlike `strtoll()`, `fr_bignum_bn_from_substr()` rejects leading whitespace
 * and a bare `0x`.
 *
 * @param[out] out	`BIGNUM` to write the integer to.
 * @param[in] in	String to parse.
 * @param[in] tt	Terminal sequences, one of which, or the end of `in`,
 *			must follow the integer.  NULL if any text may follow.
 * @return
 *	- > 0 the number of bytes parsed.
 *	- < 0 the offset of the parse error, plus one, negated.
 */
fr_slen_t fr_bignum_bn_from_substr(BIGNUM *out, fr_sbuff_t *in, fr_sbuff_term_t const *tt)
{
	fr_sbuff_t	our_in = FR_SBUFF(in);
	bool		negative = false;
	unsigned int	base = 10;
	size_t		digits = 0;

	if (fr_sbuff_next_if_char(&our_in, '-')) {
		negative = true;
	} else {
		(void)fr_sbuff_next_if_char(&our_in, '+');
	}

	if (fr_sbuff_adv_past_strcase_literal(&our_in, "0x")) {
		base = 16;
	} else if (fr_sbuff_extend(&our_in) && (*fr_sbuff_current(&our_in) == '0')) {
		base = 8;
	}

	BN_zero(out);
	while (fr_sbuff_extend(&our_in)) {
		char		c = *fr_sbuff_current(&our_in);
		unsigned int	digit;

		if ((c >= '0') && (c <= '9')) {
			digit = (unsigned int)(c - '0');
		} else if ((c >= 'a') && (c <= 'f')) {
			digit = (unsigned int)(c - 'a') + 10;
		} else if ((c >= 'A') && (c <= 'F')) {
			digit = (unsigned int)(c - 'A') + 10;
		} else {
			break;
		}
		if (digit >= base) break;

		if (!BN_mul_word(out, base) || !BN_add_word(out, digit)) {
			fr_strerror_const("Failed allocating BIGNUM");
			FR_SBUFF_ERROR_RETURN(&our_in);
		}
		if ((size_t)BN_num_bytes(out) > FR_BIGNUM_MAX_LEN) {
			fr_strerror_printf("Integer is longer than %zu bytes", FR_BIGNUM_MAX_LEN);
			FR_SBUFF_ERROR_RETURN(&our_in);
		}

		digits++;
		fr_sbuff_advance(&our_in, 1);
	}

	if (digits == 0) {
		fr_strerror_const("Expected an integer");
		FR_SBUFF_ERROR_RETURN(&our_in);
	}

	if (tt && fr_sbuff_extend(&our_in) && !fr_sbuff_is_terminal(&our_in, tt)) {
		fr_strerror_const("Unexpected text after integer");
		FR_SBUFF_ERROR_RETURN(&our_in);
	}

	if (negative) BN_set_negative(out, 1);

	if (fr_bignum_bn_len(out) > FR_BIGNUM_MAX_LEN) {
		fr_strerror_printf("Integer is longer than %zu bytes", FR_BIGNUM_MAX_LEN);
		FR_SBUFF_ERROR_RETURN(&our_in);
	}

	FR_SBUFF_SET_RETURN(in, &our_in);
}
#endif
