#pragma once
/*
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

/**
 * $Id$
 *
 * @file protocols/radius/bio.h
 * @brief RADIUS bio handlers
 *
 * @copyright 2024 Network RADIUS SAS (legal@networkradius.com)
 */
RCSIDH(radius_bio_h, "$Id$")

#include <freeradius-devel/radius/radius.h>
#include <freeradius-devel/bio/fd.h>
#include <freeradius-devel/bio/mem.h>
#include <freeradius-devel/bio/protocol.h>
#include <freeradius-devel/util/retry.h>

typedef struct {
	fr_radius_ctx_t	common;				//!< the shared secret, and the other settings which
							///< the RADIUS encoder and decoder share.

	uint32_t	max_attributes;
	uint32_t	max_packet_size;

	bool		allowed[FR_RADIUS_CODE_MAX];	//!< allowed outgoing packet types

	bool		require_message_authenticator;
	bool		limit_proxy_state;
	bool		datagram;	       		//!< is it a datagram socket?
} fr_radius_bio_verify_t;

int		fr_radius_bio_validate(void *uctx, size_t *want, uint8_t const *data, size_t data_len) CC_HINT(nonnull);

ssize_t		fr_radius_bio_decode(TALLOC_CTX *ctx, fr_pair_list_t *out,
				     uint8_t const *packet, size_t packet_len,
				     uint8_t const *original, size_t original_len, void *uctx) CC_HINT(nonnull(2,3,7));

ssize_t		fr_radius_bio_encode(uint8_t *out, size_t outlen, fr_pair_list_t *list,
				     uint8_t const *original, size_t original_len, void *uctx) CC_HINT(nonnull(1,3,6));

fr_bio_verify_action_t fr_radius_bio_verify(fr_bio_t *bio, void *verify_ctx, void *packet_ctx, const void *data, size_t *size) CC_HINT(nonnull(1,2,4));

fr_bio_verify_action_t fr_radius_bio_verify_datagram(fr_bio_t *bio, void *verify_ctx , void *packet_ctx, const void *data, size_t *size) CC_HINT(nonnull(1,2,4));

/** The RADIUS dedup context, which holds the protocol part of the key for the dedup tree
 *
 *  The dedup context holds only RADIUS data.  For an unconnected socket, the dedup bio compares the
 *  addresses itself.
 */
typedef struct {
	uint8_t		header[RADIUS_HEADER_LENGTH];	//!< Code, ID, Length, and Authenticator
} fr_radius_bio_dedup_ctx_t;

void		*fr_radius_bio_dedup_ctx(TALLOC_CTX *ctx, uint8_t const *packet, size_t packet_len, void *uctx) CC_HINT(nonnull(1,2));

fr_cmp_ret_t	fr_radius_bio_dedup_cmp(void const *one, void const *two) CC_HINT(nonnull);

fr_cmp_ret_t	fr_radius_bio_duplicate_cmp(void const *one, void const *two) CC_HINT(nonnull);

extern fr_bio_protocol_t libfreeradius_radius_bio_protocol;
