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

/**
 * $Id$
 *
 * @file protocols/radius/bio.c
 * @brief Functions to support RADIUS bio handlers
 *
 * @copyright 2024 Network RADIUS SAS (legal@networkradius.com)
 */
RCSID("$Id$")

#include <freeradius-devel/radius/bio.h>
#include <freeradius-devel/bio/dedup.h>

/** Callback for RADIUS packet verification.
 *
 */
fr_bio_verify_action_t fr_radius_bio_verify(UNUSED fr_bio_t *bio, void *verify_ctx, UNUSED void *packet_ctx, const void *data, size_t *size)
{
	fr_radius_decode_fail_t	failure;
	size_t		in_buffer = *size;
	fr_radius_bio_verify_t *uctx = verify_ctx;
	uint8_t const	*hdr = data;
	size_t		want;

	if (in_buffer < 20) {
		*size = RADIUS_HEADER_LENGTH;
		return FR_BIO_VERIFY_WANT_MORE;
	}
	want = *size;

	/*
	 *	See if we need to discard the packet.
	 */
	if (!fr_radius_ok(data, &want, uctx->max_attributes, uctx->require_message_authenticator, false, &failure)) {
		if (want) {
			*size = want;

			if (uctx->max_packet_size && (want > uctx->max_packet_size)) {
				return FR_BIO_VERIFY_ERROR_CLOSE;
			}

			if (failure == FR_RADIUS_FAIL_MIN_LENGTH_MISMATCH) {
				return FR_BIO_VERIFY_WANT_MORE;
			}

			return FR_BIO_VERIFY_DISCARD;
		}

		return FR_BIO_VERIFY_ERROR_CLOSE;
	}
	*size = want;

	if (!uctx->allowed[hdr[0]]) return FR_BIO_VERIFY_DISCARD;

	/*
	 *	The packet is too large, we can't process it.  Close the socket.
	 */
	if (uctx->max_packet_size && (want > uctx->max_packet_size)) {
		return FR_BIO_VERIFY_ERROR_CLOSE;
	}

	/*
	 *	On input, *size is how much data we have.  On output, *size is how much data we want.
	 */
	return (in_buffer >= *size) ? FR_BIO_VERIFY_OK : FR_BIO_VERIFY_WANT_MORE;
}

/** And verify a datagram packet.
 *
 */
fr_bio_verify_action_t fr_radius_bio_verify_datagram(UNUSED fr_bio_t *bio, void *verify_ctx, UNUSED void *packet_ctx, const void *data, size_t *size)
{
	fr_radius_decode_fail_t	failure;
	size_t		in_buffer = *size;
	fr_radius_bio_verify_t *uctx = verify_ctx;
	uint8_t const	*hdr = data;
	size_t		want;

	if (in_buffer < RADIUS_HEADER_LENGTH) return FR_BIO_VERIFY_DISCARD;

	want = fr_nbo_to_uint16(hdr + 2);
	if (uctx->max_packet_size && (want > uctx->max_packet_size)) {
		return FR_BIO_VERIFY_DISCARD;
	}

	/*
	 *	See if we need to discard the packet.
	 *
	 *	@todo - move the "allowed" list to this function
	 */
	if (!fr_radius_ok(data, size, uctx->max_attributes, uctx->require_message_authenticator, false, &failure)) {
		return FR_BIO_VERIFY_DISCARD;
	}

	if (!uctx->allowed[hdr[0]]) return FR_BIO_VERIFY_DISCARD;

	/*
	 *	On input, *size is how much data we have.  On output, *size is how much data we want.
	 */
	return (in_buffer >= *size) ? FR_BIO_VERIFY_OK : FR_BIO_VERIFY_DISCARD;
}

/** Create the RADIUS dedup context of a packet
 *
 *  The dedup context is a copy of the RADIUS header.  The packet has already been validated.
 *
 *  @param ctx		talloc ctx for the dedup context.  The dedup bio passes the entry.
 *  @param packet	the packet that the dedup bio read
 *  @param packet_len	length of the packet
 *  @param uctx		unused
 *  @return
 *	- NULL to discard the packet
 *	- the dedup context, a #fr_radius_bio_dedup_ctx_t
 */
void *fr_radius_bio_dedup_ctx(TALLOC_CTX *ctx, uint8_t const *packet, size_t packet_len, UNUSED void *uctx)
{
	fr_radius_bio_dedup_ctx_t *dedup_ctx;

	if (packet_len < RADIUS_HEADER_LENGTH) return NULL;

	dedup_ctx = talloc(ctx, fr_radius_bio_dedup_ctx_t);
	if (!dedup_ctx) return NULL;

	memcpy(dedup_ctx->header, packet, RADIUS_HEADER_LENGTH);

	return dedup_ctx;
}

/** Compare the RADIUS dedup contexts of two entries, for the dedup tree
 *
 *  The tree is ordered by ID, which is (hopefully) pseudo-randomly distributed, and then by Code.
 */
fr_cmp_ret_t fr_radius_bio_dedup_cmp(void const *one, void const *two)
{
	fr_bio_dedup_entry_t const *a = one, *b = two;
	fr_radius_bio_dedup_ctx_t const *a_ctx = talloc_get_type_abort_const(a->dedup_ctx, fr_radius_bio_dedup_ctx_t);
	fr_radius_bio_dedup_ctx_t const *b_ctx = talloc_get_type_abort_const(b->dedup_ctx, fr_radius_bio_dedup_ctx_t);
	fr_cmp_ret_t ret;

	ret = CMP(a_ctx->header[1], b_ctx->header[1]);
	if (ret != 0) return ret;

	return CMP(a_ctx->header[0], b_ctx->header[0]);
}

/** Check whether two entries with the same key hold the same packet
 *
 *  A packet with the same Code and ID, but a different Length or Authenticator, is a conflicting
 *  packet, and not a duplicate.
 *
 *  @return
 *	- 0 the entries hold the same packet
 *	- non-zero the new packet conflicts with the old packet
 */
fr_cmp_ret_t fr_radius_bio_duplicate_cmp(void const *one, void const *two)
{
	fr_bio_dedup_entry_t const *a = one, *b = two;
	fr_radius_bio_dedup_ctx_t const *a_ctx = talloc_get_type_abort_const(a->dedup_ctx, fr_radius_bio_dedup_ctx_t);
	fr_radius_bio_dedup_ctx_t const *b_ctx = talloc_get_type_abort_const(b->dedup_ctx, fr_radius_bio_dedup_ctx_t);

	return CMP(memcmp(a_ctx->header, b_ctx->header, sizeof(a_ctx->header)), 0);
}
