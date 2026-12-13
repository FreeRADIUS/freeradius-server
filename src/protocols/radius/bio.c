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

#include "bio_priv.h"

/*
 *	This file is in libfreeradius-radius-bio.  The dictionary pointers in attrs.h are private to
 *	libfreeradius-radius, so this library loads its own.  bio_priv.h declares the pointers for the
 *	other files of this library.
 */
static uint32_t instance_count = 0;

fr_dict_t const *dict_radius;

static fr_dict_autoload_t radius_bio_dict[] = {
	{ .out = &dict_radius, .proto = "radius" },

	DICT_AUTOLOAD_TERMINATOR
};

fr_dict_attr_t const *attr_packet_type;

static fr_dict_attr_autoload_t radius_bio_dict_attr[] = {
	{ .out = &attr_packet_type, .name = "Packet-Type", .type = FR_TYPE_UINT32, .dict = &dict_radius },

	DICT_AUTOLOAD_TERMINATOR
};

/** Load the dictionary attributes which the functions in this library use
 *
 *  Each call increments a count.  Only the first call loads the attributes.
 *
 * @return
 *	- <0 on error.
 *	- 0 on success.
 */
int fr_radius_bio_global_init(void)
{
	if (instance_count > 0) {
		instance_count++;
		return 0;
	}

	if (fr_dict_autoload(radius_bio_dict) < 0) return -1;

	if (fr_dict_attr_autoload(radius_bio_dict_attr) < 0) {
		fr_dict_autofree(radius_bio_dict);
		return -1;
	}

	instance_count++;
	return 0;
}

/** Release the dictionary which fr_radius_bio_global_init() loaded
 *
 *  Each call decrements the count.  The last call frees the dictionary.
 */
void fr_radius_bio_global_free(void)
{
	if (instance_count == 0) return;

	if (--instance_count > 0) return;

	fr_dict_autofree(radius_bio_dict);
}

/** Check whether a packet holds a well-formed RADIUS packet
 *
 *  @param uctx		a #fr_radius_ctx_t
 *  @param[out] want	how many octets the packet needs.  Always set.
 *    - on return 0, how many octets we want to get before there's a complete packet
 *    - on return 1, how many octets there are in the packet (will be <= data_len_
 *    - on return <0, the length of the bad packet, which the caller can skip.  When the
 *      packet is larger than #fr_radius_bio_verify_t.max_packet_size, `*want` is larger than
 *      `max_packet_size`.  When the Length field is less than a header, or fr_radius_ok()
 *      treats the error as fatal, `*want` is `0`, which indicates a fatal error.
 *  @param data		the data which has been read
 *  @param data_len	how much data has been read
 *  @return
 *	- <0 the packet is malformed, too large, or not allowed
 *	- 0 the packet is incomplete, read until there are `*want` octets
 *	- 1 the first `*want` octets of `data` are a complete, well-formed packet
 */
int fr_radius_bio_validate(void *uctx, size_t *want, uint8_t const *data, size_t data_len)
{
	fr_radius_ctx_t const *verify = uctx;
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

	/*
	 *	fr_radius_ok() decides by the packet code whether `require_message_authenticator` applies, but
	 *	it's a little forgiving because we don't know the request code.  We want this function to
	 *	discard bad packets quickly.
	 *
	 *	Once we've verified the packet and the source, fr_radius_decode() will apply the exact rule
	 *	for replies.
	 */
	if (!fr_radius_ok(data, &packet_len, verify->max_attributes, verify->require_message_authenticator,
			  verify->radius_1_1, NULL)) {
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
	fr_radius_ctx_t *uctx = verify_ctx;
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
 *  The decoder puts `Packet-Type` first in `out`, with the Code of the packet.
 *
 *  When decoding a request, the decoder fills in the packet context from the header of the request, so
 *  that the caller can pass the same packet context to fr_radius_bio_encode() for the reply.  When decoding
 *  a reply, the packet context MUST describe the request, e.g. from fr_radius_bio_encode().
 *
 *  The caller MUST pass a packet which the receive path has already checked, e.g. with
 *  fr_radius_bio_validate().  `data_len` MUST be the same as the Length field of the packet.  Any other input
 *  is a programming error.  Debug builds assert both conditions, and check the packet again with
 *  fr_radius_ok().
 *
 *  fr_radius_verify() writes to the packet while verifying the packet, and puts the original contents
 *  back before returning.
 *
 *  @param ctx		talloc ctx for the pairs.
 *  @param[out] out	the list which receives the decoded pairs.
 *  @param data		the packet to decode, which has already been checked.
 *  @param data_len	length of the packet, which is the same as the Length field of the packet.
 *  @param uctx		a #fr_radius_packet_ctx_t
 *  @return
 *	- <0 on error.
 *	- the number of octets decoded.
 */
ssize_t fr_radius_bio_decode(TALLOC_CTX *ctx, fr_pair_list_t *out, uint8_t *data, size_t data_len, void *uctx)
{
	fr_radius_packet_ctx_t		*packet_ctx = uctx;
	fr_pair_t			*vp;
	ssize_t				slen;
	uint8_t				code = data[0];

	/*
	 *	The caller MUST already have verified the packet.  We do that again here, to catch programming
	 *	errors.
	 */
	fr_assert(data_len >= RADIUS_HEADER_LENGTH);
	fr_assert(fr_nbo_to_uint16(data + 2) == data_len);

#ifndef NDEBUG
	{
		size_t check_len = data_len;

		fr_assert(fr_radius_ok(data, &check_len, UINT32_MAX, packet_ctx->common->require_message_authenticator,
				       packet_ctx->common->radius_1_1, NULL));
	}
#endif

	slen = fr_radius_decode(ctx, out, data, data_len, packet_ctx);
	if (slen < 0) {
		fr_strerror_printf_push("Failed decoding packet - %s",
					fr_radius_decode_fail_reason[packet_ctx->reason]);
		return -1;
	}

	MEM(vp = fr_pair_afrom_da(ctx, attr_packet_type));
	vp->vp_uint32 = code;
	fr_pair_prepend(out, vp);

	return slen;
}

/** Encode pairs into a RADIUS packet
 *
 *  The encoder takes the Code from `Packet-Type` in `in`.
 *
 *  When encoding a request, the caller sets `id`, `token`, and `add_proxy_state` in the packet context.  The
 *  encoder fills in the rest of the packet context from the encoded request, so that the caller can pass
 *  the same packet context to fr_radius_bio_decode() for the reply.  When encoding a reply, the packet
 *  context MUST describe the request, e.g. from fr_radius_bio_decode().
 *
 *  For legacy RADIUS, the encoder signs the packet with fr_radius_sign(), and the secret MUST be set.
 *  For RADIUS/1.1, the encoder skips signing the packet.
 *
 *  @param in		the pairs to encode, including `Packet-Type`.
 *  @param data		where the packet goes.
 *  @param data_len	the size of `data`.
 *  @param uctx		a #fr_radius_packet_ctx_t
 *  @return
 *	- <0 on error.
 *	- the length of the packet.
 */
ssize_t fr_radius_bio_encode(fr_pair_list_t *in, uint8_t *data, size_t data_len, void *uctx)
{
	fr_radius_packet_ctx_t		*packet_ctx = uctx;
	fr_pair_t const			*vp;

	vp = fr_pair_find_by_da(in, NULL, attr_packet_type);
	if (!vp) {
		fr_strerror_const("No Packet-Type to encode");
		return -1;
	}

	if (!FR_RADIUS_PACKET_CODE_VALID(vp->vp_uint32)) {
		fr_strerror_printf("Invalid packet code %u", vp->vp_uint32);
		return -1;
	}

	return fr_radius_encode(&FR_DBUFF_TMP(data, data_len), in, packet_ctx, vp->vp_uint32);
}

/** Allocate a RADIUS packet context, which points to the RADIUS settings in `uctx`
 *
 *  fr_radius_bio_decode() then fills in the rest of the packet context from the header of the request.
 *
 *  @param ctx		talloc ctx for the packet context.
 *  @param uctx		a #fr_radius_ctx_t, which MUST outlive the packet context.
 *  @return
 *	- NULL on error.
 *	- a #fr_radius_packet_ctx_t
 */
void *fr_radius_bio_packet_ctx_alloc(TALLOC_CTX *ctx, void *uctx)
{
	fr_radius_packet_ctx_t	*packet_ctx;

	packet_ctx = talloc_zero(ctx, fr_radius_packet_ctx_t);
	if (!packet_ctx) return NULL;

	packet_ctx->common = talloc_get_type_abort_const(uctx, fr_radius_ctx_t);

	return packet_ctx;
}

/** The RADIUS settings and functions for managing packets.
 *
 */
fr_bio_protocol_t libfreeradius_radius_bio_protocol = {
	.name			= "radius",

	.init			= fr_radius_bio_global_init,
	.free			= fr_radius_bio_global_free,

	.config			= fr_radius_bio_config,
	.conf_size		= sizeof(fr_radius_bio_conf_t),
	.conf_type		= "fr_radius_bio_conf_t",
	.parse_type		= fr_radius_bio_parse_type,
	.instantiate		= fr_radius_bio_instantiate,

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

	.packet_ctx_alloc	= fr_radius_bio_packet_ctx_alloc,
	.decode			= fr_radius_bio_decode,
	.encode			= fr_radius_bio_encode,
};
