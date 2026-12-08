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
 * @file src/protocols/radius/attrs.h
 * @brief RADIUS attributes
 *
 * @copyright 2018 The FreeRADIUS project
 * @copyright 2018 Arran Cudbard-Bell (a.cudbardb@freeradius.org)
 */
RCSIDH(radius_attrs_h, "$Id$")

#include <freeradius-devel/util/dict.h>
#include <freeradius-devel/radius/radius.h>

extern HIDDEN fr_dict_t const *dict_freeradius;
extern HIDDEN fr_dict_t const *dict_radius;

extern HIDDEN fr_dict_attr_t const *attr_packet_type;
extern HIDDEN fr_dict_attr_t const *attr_packet_authentication_vector;
extern HIDDEN fr_dict_attr_t const *attr_packet_token;
extern HIDDEN fr_dict_attr_t const *attr_packet_reserved;
extern HIDDEN fr_dict_attr_t const *attr_chap_challenge;
extern HIDDEN fr_dict_attr_t const *attr_chargeable_user_identity;
extern HIDDEN fr_dict_attr_t const *attr_eap_message;
extern HIDDEN fr_dict_attr_t const *attr_message_authenticator;
extern HIDDEN fr_dict_attr_t const *attr_state;
extern HIDDEN fr_dict_attr_t const *attr_vendor_specific;
extern HIDDEN fr_dict_attr_t const *attr_nas_filter_rule;

/** The value of an allowed_packets[] entry for a request code.
 */
#define FR_RADIUS_ALLOWED_REQUEST	(FR_RADIUS_CODE_DO_NOT_RESPOND)

extern HIDDEN const fr_radius_packet_code_t allowed_packets[FR_RADIUS_CODE_MAX];

/*
 *	The encoder and the decoder, with a scratch structure which the caller fills in.  The test points
 *	use these functions to set a fixed Request Authenticator, and a fixed random number generator.
 */
ssize_t		fr_radius_encode_scratch(fr_dbuff_t *dbuff, fr_pair_list_t *vps,
					 fr_radius_encode_ctx_t *encode_ctx) CC_HINT(nonnull) HIDDEN;

ssize_t		fr_radius_decode_scratch(TALLOC_CTX *ctx, fr_pair_list_t *out,
					 uint8_t *packet, size_t packet_len,
					 fr_radius_decode_ctx_t *decode_ctx) CC_HINT(nonnull) HIDDEN;
