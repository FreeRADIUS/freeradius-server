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

int		fr_radius_bio_global_init(void);

void		fr_radius_bio_global_free(void);

int		fr_radius_bio_validate(void *uctx, size_t *want, uint8_t const *data, size_t data_len) CC_HINT(nonnull);

void		*fr_radius_bio_packet_ctx_alloc(TALLOC_CTX *ctx, void *uctx) CC_HINT(nonnull(2));

ssize_t		fr_radius_bio_decode(TALLOC_CTX *ctx, fr_pair_list_t *out, uint8_t *data, size_t data_len,
				     void *uctx) CC_HINT(nonnull);

ssize_t		fr_radius_bio_encode(fr_pair_list_t *in, uint8_t *data, size_t data_len, void *uctx) CC_HINT(nonnull);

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

/** The parsed configuration of the `radius` subsection of a `listen` section
 *
 *  The values are as the configuration file sets the values, including `auto`.
 *  fr_radius_bio_instantiate() builds the #fr_radius_ctx_t from the values.
 */
typedef struct {
	fr_radius_require_ma_t		require_message_authenticator;	//!< yes, no, or auto
	fr_radius_limit_proxy_state_t	limit_proxy_state;		//!< yes, no, or auto
	bool				tunnel_password_zeros;		//!< check for trailing zeros in
									///< Tunnel-Password
	uint32_t			max_attributes;			//!< 0 means no limit

	bool				allowed[FR_RADIUS_CODE_MAX];	//!< set by fr_radius_bio_parse_type()
} fr_radius_bio_conf_t;

int		fr_radius_bio_parse_type(TALLOC_CTX *ctx, void *out, void *parent,
					 struct cf_item *ci, struct conf_parser_s const *rule) CC_HINT(nonnull(3,4));

int		fr_radius_bio_instantiate(TALLOC_CTX *ctx, void **out, void const *conf) CC_HINT(nonnull);

extern fr_bio_protocol_t libfreeradius_radius_bio_protocol;
