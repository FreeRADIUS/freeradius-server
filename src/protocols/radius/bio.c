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

#include "attrs.h"

/** Check whether a packet holds a well-formed RADIUS packet
 *
 *  @param uctx		a #fr_radius_bio_verify_t
 *  @param[out] want	how many octets the packet needs.  Always set.
 *			- on return 0, the total number of octets which `data` must hold before the caller
 *			  calls this function again.
 *			- on return 1, the length of the packet.
 *			- on return <0, the length of the bad packet, which the caller can skip.  When the
 *			  packet is larger than #fr_radius_bio_verify_t.max_packet_size, `*want` is larger than
 *			  `max_packet_size`.  When the Length field is less than a header, or fr_radius_ok()
 *			  treats the error as fatal, `*want` is 0 and the caller must not skip the packet.
 *  @param data		the data which has been read
 *  @param data_len	how much data has been read
 *  @return
 *	- <0 the packet is malformed, too large, or not allowed
 *	- 0 the packet is incomplete, read until there are `*want` octets
 *	- 1 the first `*want` octets of `data` are a complete, well-formed packet
 */
int fr_radius_bio_validate(void *uctx, size_t *want, uint8_t const *data, size_t data_len)
{
	fr_radius_bio_verify_t const *verify = uctx;
	size_t total_len, packet_len;

	if (data_len < RADIUS_HEADER_LENGTH) {
		*want = RADIUS_HEADER_LENGTH;
		return 0;
	}

	total_len = fr_nbo_to_uint16(data + 2);

	/*
	 *	The Length field is wrong, so we can't tell where the next packet starts.
	 */
	if (total_len < RADIUS_HEADER_LENGTH) {
		*want = 0;
		return -1;
	}

	*want = total_len;

	if (verify->max_packet_size && (total_len > verify->max_packet_size)) return -1;

	if (data_len < total_len) return 0;

	/*
	 *	fr_radius_ok() sets packet_len to 0 for an error which fr_radius_ok() treats as fatal, and
	 *	leaves packet_len as total_len for an error which only affects this packet.
	 */
	packet_len = total_len;
	if (!fr_radius_ok(data, &packet_len, verify->max_attributes, verify->require_message_authenticator,
			  false, NULL)) {
		*want = packet_len;
		return -1;
	}

	if (!data[0] || (data[0] >= FR_RADIUS_CODE_MAX)) {
		return -1;
	}

	if (!verify->allowed[data[0]]) return -1;

	return 1;
}

/** Callback for RADIUS packet verification on a stream transport.
 *
 *  The callback closes the connection for a packet which is larger than `max_packet_size`, for a packet
 *  whose Length field is less than a header, and for a packet which fr_radius_ok() treats as fatal: a
 *  bad attribute, or a Message-Authenticator which is missing, the wrong length, or repeated.  The
 *  callback discards any other bad packet, and keeps the packets after the discarded packet.
 */
fr_bio_verify_action_t fr_radius_bio_verify(UNUSED fr_bio_t *bio, void *verify_ctx, UNUSED void *packet_ctx, const void *data, size_t *size)
{
	fr_radius_bio_verify_t *uctx = verify_ctx;
	size_t		want;

	switch (fr_radius_bio_validate(uctx, &want, data, *size)) {
	case 1:
		*size = want;
		return FR_BIO_VERIFY_OK;

	case 0:
		*size = want;
		return FR_BIO_VERIFY_WANT_MORE;

	default:
		break;
	}

	if (!want) return FR_BIO_VERIFY_ERROR_CLOSE;

	if (uctx->max_packet_size && (want > uctx->max_packet_size)) return FR_BIO_VERIFY_ERROR_CLOSE;

	*size = want;
	return FR_BIO_VERIFY_DISCARD;
}

/** Callback for RADIUS packet verification on a datagram transport.
 *
 *  A datagram holds one packet.  The callback discards any packet for which fr_radius_bio_validate()
 *  does not return 1.
 */
fr_bio_verify_action_t fr_radius_bio_verify_datagram(UNUSED fr_bio_t *bio, void *verify_ctx, UNUSED void *packet_ctx, const void *data, size_t *size)
{
	size_t		want;
	fr_radius_bio_verify_t *uctx = verify_ctx;

	uctx->datagram = true;	/* @todo - hack until the callers are updated */

	if (fr_radius_bio_validate(verify_ctx, &want, data, *size) != 1) return FR_BIO_VERIFY_DISCARD;

	*size = want;
	return FR_BIO_VERIFY_OK;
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

/** Decode a RADIUS packet into pairs
 *
 *  The decoder builds the RADIUS decode context from the settings in `uctx`, in the same way as
 *  mod_decode() in proto_radius.c.  The decoder verifies the packet when the settings have a shared
 *  secret.  The decoder adds `Packet-Type` for the Code of the packet, before the other pairs.
 *
 *  The caller MUST pass a packet which the receive path has already checked, e.g. with
 *  fr_radius_bio_validate(), and `packet_len` MUST be the Length field of the packet.  Anything else is a
 *  programming error.  Debug builds assert on both, and check the packet again with fr_radius_ok().
 *
 *  fr_radius_decode() changes the packet while verifying the packet, so the decoder decodes a copy.
 *
 *  @param ctx		talloc ctx for the pairs.
 *  @param[out] out	where the decoded pairs go.
 *  @param packet	the packet to decode, which has already been checked.
 *  @param packet_len	length of the packet, which is the same as the Length field of the packet.
 *  @param original	the request, when decoding a reply.  NULL when decoding a request.
 *  @param original_len	length of the request.
 *  @param uctx		a #fr_radius_bio_verify_t
 *  @return
 *	- <0 on error.
 *	- the number of octets decoded.
 */
ssize_t fr_radius_bio_decode(TALLOC_CTX *ctx, fr_pair_list_t *out,
			     uint8_t const *packet, size_t packet_len,
			     uint8_t const *original, size_t original_len, void *uctx)
{
	fr_radius_bio_verify_t const	*verify = uctx;
	fr_radius_decode_ctx_t		decode_ctx;
	fr_pair_t			*vp;
	uint8_t const			*request = original;
	uint8_t				*copy;
	ssize_t				slen;

	if (original && (original_len < RADIUS_HEADER_LENGTH)) {
		fr_strerror_const("Original packet is too short");
		return -1;
	}

	/*
	 *	The caller MUST already have verified the packet.  We do that again here, to catch programming
	 *	errors.
	 */
	fr_assert(packet_len >= RADIUS_HEADER_LENGTH);
	fr_assert(fr_nbo_to_uint16(packet + 2) == packet_len);

#ifndef NDEBUG
	{
		size_t check_len = packet_len;

		fr_assert(fr_radius_ok(packet, &check_len, verify->max_attributes,
				       verify->require_message_authenticator, false, NULL));
	}
#endif

	decode_ctx = (fr_radius_decode_ctx_t) {
		.common = &verify->common,
		.tmp_ctx = talloc(ctx, uint8_t),
		.request_authenticator = request ? request + 4 : NULL,	/* NULL: decode finds it */
		.request_code = request ? request[0] : 0,
		.verify = (verify->common.secret != NULL),
	};

	if (!decode_ctx.tmp_ctx) {
	oom:
		fr_strerror_const("Out of memory");
		talloc_free(decode_ctx.tmp_ctx);
		return -1;
	}

	copy = talloc_memdup(decode_ctx.tmp_ctx, packet, packet_len);
	if (!copy) goto oom;

	decode_ctx.end = copy + packet_len;

	/*
	 *	As in mod_decode(), fr_radius_verify() applies the Message-Authenticator and Proxy-State
	 *	checks only to Access-Request packets.
	 *
	 *	@todo - fr_radius_bio_validate() applies `require_message_authenticator` to every packet code,
	 *	and that is wrong.
	 */
	if (copy[0] == FR_RADIUS_CODE_ACCESS_REQUEST) {
		decode_ctx.require_message_authenticator = verify->require_message_authenticator;
		decode_ctx.limit_proxy_state = verify->limit_proxy_state;
	}

	slen = fr_radius_decode(ctx, out, copy, packet_len, &decode_ctx);
	talloc_free(decode_ctx.tmp_ctx);

	if (slen < 0) {
		fr_strerror_printf_push("Failed decoding packet - %s",
					fr_radius_decode_fail_reason[decode_ctx.reason]);
		return -1;
	}

	MEM(vp = fr_pair_afrom_da(ctx, attr_packet_type));
	vp->vp_uint32 = packet[0];
	fr_pair_prepend(out, vp);

	return slen;
}

/** Encode pairs into a RADIUS reply
 *
 *  The encoder takes the Code from `Packet-Type` in `list`, and the ID and the Request Authenticator from
 *  `original`.  The encoder builds the RADIUS encode context from the settings in `uctx`, in the same way
 *  as fr_radius_packet_encode().  The encoder then signs the packet with fr_radius_sign(), so the settings
 *  MUST have a shared secret.
 *
 *  Only pass a reply code in `Packet-Type`.  The encoder always copies the ID from `original`, and a
 *  request needs an ID of its own.  The encoder does not check that `Packet-Type` is a reply code.
 *
 *  @param out		where the packet goes.
 *  @param outlen	the size of `out`.
 *  @param list		the pairs to encode, including `Packet-Type`.
 *  @param original	the request.
 *  @param original_len	length of the request.
 *  @param uctx		a #fr_radius_bio_verify_t
 *  @return
 *	- <0 on error.
 *	- the length of the packet.
 */
ssize_t fr_radius_bio_encode(uint8_t *out, size_t outlen, fr_pair_list_t *list,
			     uint8_t const *original, size_t original_len, void *uctx)
{
	fr_radius_bio_verify_t const	*verify = uctx;
	fr_radius_encode_ctx_t		encode_ctx;
	fr_pair_t const			*vp;
	uint8_t const			*request = original;
	ssize_t				slen;

	if (!original || (original_len < RADIUS_HEADER_LENGTH)) {
		fr_strerror_const("Cannot encode a packet without the original request");
		return -1;
	}

	if (!verify->common.secret) {
		fr_strerror_const("Cannot sign a packet without a shared secret");
		return -1;
	}

	vp = fr_pair_find_by_da(list, NULL, attr_packet_type);
	if (!vp) {
		fr_strerror_const("No Packet-Type to encode");
		return -1;
	}

	if (!FR_RADIUS_PACKET_CODE_VALID(vp->vp_uint32)) {
		fr_strerror_printf("Invalid packet code %u", vp->vp_uint32);
		return -1;
	}

	encode_ctx = (fr_radius_encode_ctx_t) {
		.common = &verify->common,
		.request_authenticator = request + 4,
		.rand_ctx = (fr_fast_rand_t) {
			.a = fr_rand(),
			.b = fr_rand(),
		},
		.request_code = request[0],
		.code = vp->vp_uint32,
		.id = request[1],
	};

	slen = fr_radius_encode(&FR_DBUFF_TMP(out, outlen), list, &encode_ctx);
	if (slen < 0) return slen;

	if (fr_radius_sign(out, request + 4, (uint8_t const *) verify->common.secret,
			   verify->common.secret_length) < 0) return -1;

	return slen;
}

/** The RADIUS settings and functions for managing packets.
 *
 */
fr_bio_protocol_t libfreeradius_radius_bio_protocol = {
	.name			= "radius",

	.min_packet_size	= RADIUS_HEADER_LENGTH,
	.max_packet_size	= RADIUS_MAX_PACKET_SIZE,

	.track_duplicates = {
		.udp		= true,
		.tcp		= false,
	},

	.cleanup_delay = {
		.dflt		= fr_time_delta_wrap((int64_t) 5 * NSEC),
		.min		= fr_time_delta_wrap((int64_t) 1 * NSEC),
		.max		= fr_time_delta_wrap((int64_t) 30 * NSEC),
	},

	.validate		= fr_radius_bio_validate,
	.dedup_ctx		= fr_radius_bio_dedup_ctx,
	.dedup_cmp		= fr_radius_bio_dedup_cmp,
	.duplicate_cmp		= fr_radius_bio_duplicate_cmp,

	.decode			= fr_radius_bio_decode,
	.encode			= fr_radius_bio_encode,
};
