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
 * @file protocols/radius/bio_conf.c
 * @brief Configuration of the `radius` subsection of a bio `listen` section
 *
 * This file uses the configuration parser, which is in libfreeradius-server.  The file is therefore in
 * libfreeradius-radius-bio, and not in libfreeradius-radius.
 *
 * @copyright 2026 Network RADIUS SAS (legal@networkradius.com)
 */
RCSID("$Id$")

#include <freeradius-devel/radius/bio.h>
#include <freeradius-devel/server/cf_parse.h>
#include <freeradius-devel/server/cf_util.h>

#include "bio_priv.h"

/** The rules for the `radius` subsection of a bio `listen` section
 *
 *  The defaults are the same as the defaults of proto_radius and proto_radius_udp.
 */
conf_parser_t const fr_radius_bio_config[] = {
	{ FR_CONF_OFFSET("require_message_authenticator", fr_radius_bio_conf_t, require_message_authenticator),
	  .func = cf_table_parse_uint8,
	  .uctx = &(cf_table_parse_ctx_t){ .table = fr_radius_require_ma_table, .len = &fr_radius_require_ma_table_len },
	  .dflt = "no" },

	{ FR_CONF_OFFSET("limit_proxy_state", fr_radius_bio_conf_t, limit_proxy_state),
	  .func = cf_table_parse_uint8,
	  .uctx = &(cf_table_parse_ctx_t){ .table = fr_radius_limit_proxy_state_table, .len = &fr_radius_limit_proxy_state_table_len },
	  .dflt = "auto" },

	/*
	 *	Check whether or not the *trailing* bits of a Tunnel-Password are zero, as they should be.
	 */
	{ FR_CONF_OFFSET("tunnel_password_zeros", fr_radius_bio_conf_t, tunnel_password_zeros), .dflt = "no" },

	{ FR_CONF_OFFSET("max_attributes", fr_radius_bio_conf_t, max_attributes), .dflt = STRINGIFY(RADIUS_MAX_ATTRIBUTES) },

	CONF_PARSER_TERMINATOR
};

/** Parse the value of one `type = ...` item
 *
 *  The function works in the same way as type_parse() in proto_radius.  The function looks up the value
 *  of the `type` item in the enumeration values of `Packet-Type`, and allows that packet code.
 *
 * @param[in] ctx	unused.
 * @param[out] out	unused.
 * @param[in] parent	the #fr_radius_bio_conf_t.
 * @param[in] ci	the `type` item.
 * @param[in] rule	unused.
 * @return
 *	- 0 on success.
 *	- -1 for an unknown packet name, or a packet code which RADIUS does not define.
 */
int fr_radius_bio_parse_type(UNUSED TALLOC_CTX *ctx, UNUSED void *out, void *parent,
			     struct cf_item *ci, UNUSED struct conf_parser_s const *rule)
{
	fr_radius_bio_conf_t		*conf = talloc_get_type_abort(parent, fr_radius_bio_conf_t);
	fr_dict_enum_value_t const	*dv;
	char const			*value;

	value = cf_pair_value(cf_item_to_pair(ci));
	if (!value) {
		cf_log_err(ci, "The 'type' item has no value");
		return -1;
	}

	dv = fr_dict_enum_by_name(attr_packet_type, value, -1);
	if (!dv || (dv->value->vb_uint32 >= FR_RADIUS_CODE_MAX)) {
		cf_log_err(ci, "Unknown RADIUS packet type '%s'", value);
		return -1;
	}

	conf->allowed[dv->value->vb_uint32] = true;

	return 0;
}

/** Build the RADIUS settings of a listener from the parsed configuration
 *
 *  Because the listener has no clients, the settings hold the listener values.  A configuration value of
 *  `auto` becomes `false`, as proto_radius does until a client changes the client value.
 *
 * @param[in] ctx	talloc ctx for the settings.
 * @param[out] out	the #fr_radius_ctx_t.
 * @param[in] conf	the #fr_radius_bio_conf_t.
 * @return 0.
 */
int fr_radius_bio_instantiate(TALLOC_CTX *ctx, void **out, void const *conf)
{
	fr_radius_bio_conf_t const	*radius_conf = talloc_get_type_abort_const(conf, fr_radius_bio_conf_t);
	fr_radius_ctx_t			*radius_ctx;

	MEM(radius_ctx = talloc_zero(ctx, fr_radius_ctx_t));

	/*
	 *	@todo - the secret must come from the client which sent the packet.
	 */
	radius_ctx->secret = "testing123";
	radius_ctx->secret_length = sizeof("testing123") - 1;

	radius_ctx->require_message_authenticator = (radius_conf->require_message_authenticator == FR_RADIUS_REQUIRE_MA_YES);
	radius_ctx->limit_proxy_state = (radius_conf->limit_proxy_state == FR_RADIUS_LIMIT_PROXY_STATE_YES);
	radius_ctx->tunnel_password_zeros = radius_conf->tunnel_password_zeros;
	radius_ctx->max_attributes = radius_conf->max_attributes;
	radius_ctx->max_packet_size = libfreeradius_radius_bio_protocol.max_packet_size;

	memcpy(radius_ctx->allowed, radius_conf->allowed, sizeof(radius_ctx->allowed));

	*out = radius_ctx;
	return 0;
}
