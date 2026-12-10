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

/**
 * $Id$
 * @file lib/bio/protocol.h
 * @brief Protocol-specific callbacks for the bios
 *
 * This header declares the callback types which each protocol library implements, so that a bio such as
 * the dedup bio can handle packets without knowing the protocol.  This header depends only on `lib/util`,
 * so that every protocol library can include this header.  This header MUST NOT include any other bio
 * header.
 *
 * @copyright 2026 Network RADIUS SAS (legal@networkradius.com)
 */
RCSIDH(lib_bio_protocol_h, "$Id$")

#include <freeradius-devel/util/talloc.h>
#include <freeradius-devel/util/time.h>
#include <freeradius-devel/util/misc.h>
#include <freeradius-devel/util/pair.h>

/** Check whether a packet is well-formed
 *
 *  @param uctx		protocol-specific settings, e.g. #fr_radius_ctx_t
 *  @param[out] want	how many octets the packet needs.  Set when returning 0 or 1.
 *  @param data		the data which has been read
 *  @param data_len	how much data has been read.  Always > 0.
 *  @return
 *	- <0 the packet is malformed
 *	- 0 the packet is incomplete, read until there are `*want` octets
 *	- 1 the first `*want` octets of `data` are a complete, well-formed packet
 */
typedef int (*fr_bio_protocol_validate_t)(void *uctx, size_t *want, uint8_t const *data, size_t data_len);

/** Create the dedup context of a packet
 *
 *  The dedup context holds the protocol data which the dedup tree compares, such as the RADIUS ID and
 *  Code.
 *
 *  @param ctx		talloc ctx for the dedup context.  The dedup bio passes the #fr_bio_dedup_entry_t.
 *			Allocate the dedup context under `ctx`.  The dedup bio frees every child of
 *			`ctx` when the dedup bio frees or reuses the entry.
 *  @param packet	the packet that the dedup bio read
 *  @param packet_len	length of the packet
 *  @param uctx		the `packet_ctx` of the read, e.g. #fr_bio_fd_packet_ctx_t
 *  @return
 *	- NULL to discard the packet
 *	- the dedup context, which the dedup bio stores in #fr_bio_dedup_entry_t.dedup_ctx
 */
typedef void *(*fr_protocol_dedup_ctx_t)(TALLOC_CTX *ctx, uint8_t const *packet, size_t packet_len, void *uctx);

/** Decode a packet into pairs
 *
 *  @param ctx		talloc ctx for the pairs.
 *  @param[out] out	the list which receives the decoded pairs.  The pairs include the protocol header
 *			pairs, e.g. `Packet-Type`.
 *  @param data		the packet to decode.  The decoder may change the packet while decoding.
 *  @param data_len	length of the packet.
 *  @param uctx		the protocol packet context, e.g. #fr_radius_packet_ctx_t.  The packet context
 *			points to the settings, and describes the request of one exchange.  When decoding
 *			a request, the decoder copies the header fields of the request into the packet
 *			context, e.g. the RADIUS Code, ID, and Authenticator.  When decoding a reply, the
 *			decoder reads the packet context.
 *  @return
 *	- <0 on error.
 *	- the number of octets decoded.
 */
typedef ssize_t (*fr_bio_protocol_decode_t)(TALLOC_CTX *ctx, fr_pair_list_t *out, uint8_t *data, size_t data_len,
					    void *uctx);

/** Encode pairs into a packet
 *
 *  @param in		the pairs to encode, including the protocol header pairs, e.g. `Packet-Type`.
 *  @param data		the buffer which receives the encoded packet.
 *  @param data_len	the size of `data`.
 *  @param uctx		the protocol packet context, e.g. #fr_radius_packet_ctx_t.  When encoding a
 *			reply, the packet context describes the request.  The same packet context can be
 *			passed to the decoder, and then to the encoder.
 *  @return
 *	- <0 on error.
 *	- the length of the packet.
 */
typedef ssize_t (*fr_bio_protocol_encode_t)(fr_pair_list_t *in, uint8_t *data, size_t data_len, void *uctx);

/** Initialise the bio library of a protocol
 *
 *  The caller calls the function once for each user of the library, after loading the library, and
 *  before calling any other function of the library.  The function must count the calls, as
 *  fr_radius_global_init() does.
 *
 * @return
 *	- <0 on error.
 *	- 0 on success.
 */
typedef int (*fr_bio_protocol_init_t)(void);

/** Free what the init function of the bio library of a protocol allocated
 *
 *  The caller calls the function once for each successful call to the init function.
 */
typedef void (*fr_bio_protocol_free_t)(void);

/** The settings and functions which define transport for a protocol.
 *
 *  Each protocol library can export one of these structures, as `libfreeradius_<name>_bio_protocol`.
 */
typedef struct {
	char const			*name;			//!< protocol name, e.g. "radius"

	fr_bio_protocol_init_t		init;			//!< initialise the library, NULL for none
	fr_bio_protocol_free_t		free;			//!< free what `init` allocated, NULL for none

	size_t				min_packet_size;	//!< smallest valid packet
	size_t				max_packet_size;	//!< largest valid packet

	struct {
		bool			udp;			//!< true if UDP transports track duplicates
		bool			tcp;			//!< true if TCP transports track duplicates
	} track_duplicates;

	struct {
		fr_time_delta_t		dflt;			//!< default `cleanup_delay`
		fr_time_delta_t		min;			//!< smallest allowed `cleanup_delay`
		fr_time_delta_t		max;			//!< largest allowed `cleanup_delay`
	} cleanup_delay;

	fr_bio_protocol_validate_t	validate;		//!< check whether a packet is well-formed
	fr_protocol_dedup_ctx_t		dedup_ctx;		//!< create the dedup context of a packet
	fr_cmp_t			dedup_cmp;		//!< compare the dedup contexts of two #fr_bio_dedup_entry_t
	fr_cmp_t			duplicate_cmp;		//!< 0 if two entries with the same key hold
								///< the same packet

	fr_bio_protocol_decode_t	decode;			//!< decode a packet into pairs
	fr_bio_protocol_encode_t	encode;			//!< encode pairs into a packet
} fr_bio_protocol_t;
