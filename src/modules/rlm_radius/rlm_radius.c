/*
 *   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation; either version 2 of the License, or (at
 *   your option) any later version.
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
 * @file rlm_radius.c
 * @brief A RADIUS client library.
 *
 * @copyright 2016 The FreeRADIUS server project
 * @copyright 2016 Network RADIUS SAS
 */
RCSID("$Id$")

#include <freeradius-devel/io/application.h>
#include <freeradius-devel/server/modpriv.h>
#include <freeradius-devel/unlang/xlat_func.h>
#include <freeradius-devel/util/debug.h>
#include <freeradius-devel/util/dlist.h>

#include "rlm_radius.h"

static int mode_parse(TALLOC_CTX *ctx, void *out, UNUSED void *parent, CONF_ITEM *ci, conf_parser_t const *rule);
static int type_parse(TALLOC_CTX *ctx, void *out, UNUSED void *parent, CONF_ITEM *ci, conf_parser_t const *rule);
static int status_check_type_parse(TALLOC_CTX *ctx, void *out, UNUSED void *parent, CONF_ITEM *ci, conf_parser_t const *rule);
static int status_check_update_parse(TALLOC_CTX *ctx, void *out, UNUSED void *parent, CONF_ITEM *ci, conf_parser_t const *rule);
static int radius_fixups(rlm_radius_t const *inst, request_t *request);

static conf_parser_t const status_check_config[] = {
	{ FR_CONF_OFFSET_TYPE_FLAGS("type", FR_TYPE_VOID, 0, rlm_radius_t, status_check),
	  .func = status_check_type_parse },

	{ FR_CONF_OFFSET("num_answers_to_alive", rlm_radius_t, num_answers_to_alive), .dflt = STRINGIFY(3) },

	CONF_PARSER_TERMINATOR
};

/*
 *	"update" is not required.
 *
 *	RFC 5997 Section 3 does not require the administrator provide anything:
 *	a Status-Server MUST carry Message-Authenticator, which the module adds
 *	to every packet, MAY carry NAS-Identifier and a NAS address, and SHOULD
 *	NOT carry anything else.  status_check_alloc() supplies the
 *	NAS-Identifier when the map is empty, so a conformant packet does not
 *	need additional attributes.
 */
static conf_parser_t const status_check_update_config[] = {
	{ FR_CONF_OFFSET_TYPE_FLAGS("update", FR_TYPE_VOID, CONF_FLAG_SUBSECTION, rlm_radius_t, status_check_map),
	  .name2 = CF_IDENT_ANY,
	  .func = status_check_update_parse },

	CONF_PARSER_TERMINATOR
};

/*
 *	Retransmission intervals for the packets we support.
 */
static conf_parser_t auth_config[] = {
	{ FR_CONF_OFFSET("initial_rtx_time", rlm_radius_t, retry[FR_RADIUS_CODE_ACCESS_REQUEST].irt), .dflt = STRINGIFY(2) },
	{ FR_CONF_OFFSET("max_rtx_time", rlm_radius_t, retry[FR_RADIUS_CODE_ACCESS_REQUEST].mrt), .dflt = STRINGIFY(16) },
	{ FR_CONF_OFFSET("max_rtx_count", rlm_radius_t, retry[FR_RADIUS_CODE_ACCESS_REQUEST].mrc), .dflt = STRINGIFY(5) },
	{ FR_CONF_OFFSET("max_rtx_duration", rlm_radius_t, retry[FR_RADIUS_CODE_ACCESS_REQUEST].mrd), .dflt = STRINGIFY(30) },
	CONF_PARSER_TERMINATOR
};

static conf_parser_t acct_config[] = {
	{ FR_CONF_OFFSET("initial_rtx_time", rlm_radius_t, retry[FR_RADIUS_CODE_ACCOUNTING_REQUEST].irt), .dflt = STRINGIFY(2) },
	{ FR_CONF_OFFSET("max_rtx_time", rlm_radius_t, retry[FR_RADIUS_CODE_ACCOUNTING_REQUEST].mrt), .dflt = STRINGIFY(5) },
	{ FR_CONF_OFFSET("max_rtx_count", rlm_radius_t, retry[FR_RADIUS_CODE_ACCOUNTING_REQUEST].mrc), .dflt = STRINGIFY(1) },
	{ FR_CONF_OFFSET("max_rtx_duration", rlm_radius_t, retry[FR_RADIUS_CODE_ACCOUNTING_REQUEST].mrd), .dflt = STRINGIFY(30) },
	CONF_PARSER_TERMINATOR
};

static conf_parser_t status_config[] = {
	{ FR_CONF_OFFSET("initial_rtx_time", rlm_radius_t, retry[FR_RADIUS_CODE_STATUS_SERVER].irt), .dflt = STRINGIFY(2) },
	{ FR_CONF_OFFSET("max_rtx_time", rlm_radius_t, retry[FR_RADIUS_CODE_STATUS_SERVER].mrt), .dflt = STRINGIFY(5) },
	{ FR_CONF_OFFSET("max_rtx_count", rlm_radius_t, retry[FR_RADIUS_CODE_STATUS_SERVER].mrc), .dflt = STRINGIFY(5) },
	{ FR_CONF_OFFSET("max_rtx_duration", rlm_radius_t, retry[FR_RADIUS_CODE_STATUS_SERVER].mrd), .dflt = STRINGIFY(30) },
	CONF_PARSER_TERMINATOR
};

static conf_parser_t coa_config[] = {
	{ FR_CONF_OFFSET("initial_rtx_time", rlm_radius_t, retry[FR_RADIUS_CODE_COA_REQUEST].irt), .dflt = STRINGIFY(2) },
	{ FR_CONF_OFFSET("max_rtx_time", rlm_radius_t, retry[FR_RADIUS_CODE_COA_REQUEST].mrt), .dflt = STRINGIFY(16) },
	{ FR_CONF_OFFSET("max_rtx_count", rlm_radius_t, retry[FR_RADIUS_CODE_COA_REQUEST].mrc), .dflt = STRINGIFY(5) },
	{ FR_CONF_OFFSET("max_rtx_duration", rlm_radius_t, retry[FR_RADIUS_CODE_COA_REQUEST].mrd), .dflt = STRINGIFY(30) },
	CONF_PARSER_TERMINATOR
};

static conf_parser_t disconnect_config[] = {
	{ FR_CONF_OFFSET("initial_rtx_time", rlm_radius_t, retry[FR_RADIUS_CODE_DISCONNECT_REQUEST].irt), .dflt = STRINGIFY(2) },
	{ FR_CONF_OFFSET("max_rtx_time", rlm_radius_t, retry[FR_RADIUS_CODE_DISCONNECT_REQUEST].mrt), .dflt = STRINGIFY(16) },
	{ FR_CONF_OFFSET("max_rtx_count", rlm_radius_t, retry[FR_RADIUS_CODE_DISCONNECT_REQUEST].mrc), .dflt = STRINGIFY(5) },
	{ FR_CONF_OFFSET("max_rtx_duration", rlm_radius_t, retry[FR_RADIUS_CODE_DISCONNECT_REQUEST].mrd), .dflt = STRINGIFY(30) },
	CONF_PARSER_TERMINATOR
};

#ifdef WITH_TLS
/*
 *
 * The `alpn` subsection has no rules of its own, as fr_tls_alpn_parse() does that work.  But we still need a
 * place-holder.
 */
static conf_parser_t const radius_alpn_config[] = {
	CONF_PARSER_TERMINATOR
};

/** The rules for the `tls` subsection
 *
 * The rules include the rules of the TLS library, and add the `alpn` subsection, which only rlm_radius can
 * add because only rlm_radius has the table.  `virtual_server` is at offset 0 of #fr_tls_conf_t, so the
 * rules of the library keep the offsets that they were written with.
 */
static conf_parser_t const radius_tls_config[] = {
	{ FR_CONF_OFFSET_REF(fr_tls_conf_t, virtual_server, fr_tls_client_config) },
	{ FR_CONF_OFFSET_SUBSECTION("alpn", CONF_FLAG_OK_MISSING, fr_tls_conf_t, alpn, radius_alpn_config),
	  .func = fr_tls_alpn_parse, .uctx = fr_radius_alpn_table },
	CONF_PARSER_TERMINATOR
};
#endif

static conf_parser_t const udp_config[] = {
	{ FR_CONF_OFFSET_FLAGS("secret", CONF_FLAG_SECRET, rlm_radius_t, secret) },

#ifdef WITH_TLS
	{ FR_CONF_SUBSECTION_ALLOC("tls", CONF_FLAG_OK_MISSING, rlm_radius_t, tls_conf, radius_tls_config),
	  .subcs_type = "fr_tls_conf_t" },
#endif

	CONF_PARSER_TERMINATOR
};

static conf_parser_t const tcp_config[] = {
	{ FR_CONF_OFFSET_FLAGS("secret", CONF_FLAG_SECRET, rlm_radius_t, secret) },

#ifdef WITH_TLS
	{ FR_CONF_SUBSECTION_ALLOC("tls", CONF_FLAG_OK_MISSING, rlm_radius_t, tls_conf, radius_tls_config),
	  .subcs_type = "fr_tls_conf_t" },
#endif

	CONF_PARSER_TERMINATOR
};

/*
 *	We only parse the pool options if we're connected.
 */
static conf_parser_t const connected_config[] = {
	{ FR_CONF_POINTER("status_check", 0, CONF_FLAG_SUBSECTION, NULL), .subcs = (void const *) status_check_config },

	{ FR_CONF_OFFSET_SUBSECTION("pool", 0, rlm_radius_t, trunk_conf, trunk_config ) },

	{ FR_CONF_POINTER("udp", 0, CONF_FLAG_SUBSECTION | CONF_FLAG_OPTIONAL, NULL), .subcs = (void const *) udp_config },

	{ FR_CONF_POINTER("tcp", 0, CONF_FLAG_SUBSECTION | CONF_FLAG_OPTIONAL, NULL), .subcs = (void const *) tcp_config },

	CONF_PARSER_TERMINATOR
};

#ifdef WITH_TLS
/*
 *	The dynamic proxy takes the secret from the xlat arguments, and the "udp" section is otherwise parsed
 *	by fr_bio_fd_client_config.  Every connection to every destination uses the same DTLS configuration.
 */
static conf_parser_t const udp_dynamic_config[] = {
	{ FR_CONF_SUBSECTION_ALLOC("tls", CONF_FLAG_OK_MISSING, rlm_radius_t, tls_conf, radius_tls_config),
	  .subcs_type = "fr_tls_conf_t" },

	CONF_PARSER_TERMINATOR
};

/*
 *	The same applies to the "tcp" section, which holds the RADIUS/TLS configuration.
 */
static conf_parser_t const tcp_dynamic_config[] = {
	{ FR_CONF_SUBSECTION_ALLOC("tls", CONF_FLAG_OK_MISSING, rlm_radius_t, tls_conf, radius_tls_config),
	  .subcs_type = "fr_tls_conf_t" },

	CONF_PARSER_TERMINATOR
};
#endif

/*
 *	We only parse these options if we need a connection.
 */
static conf_parser_t const xlat_proxy_config[] = {
	{ FR_CONF_POINTER("status_check", 0, CONF_FLAG_SUBSECTION, NULL), .subcs = (void const *) status_check_config },

	{ FR_CONF_OFFSET_SUBSECTION("pool", 0, rlm_radius_t, trunk_conf, trunk_config ) },

#ifdef WITH_TLS
	{ FR_CONF_POINTER("udp", 0, CONF_FLAG_SUBSECTION | CONF_FLAG_OPTIONAL, NULL), .subcs = (void const *) udp_dynamic_config },

	{ FR_CONF_POINTER("tcp", 0, CONF_FLAG_SUBSECTION | CONF_FLAG_OPTIONAL, NULL), .subcs = (void const *) tcp_dynamic_config },
#endif

	CONF_PARSER_TERMINATOR
};

/*
 *	A mapping of configuration file names to internal variables.
 */
static conf_parser_t const module_config[] = {
	{ FR_CONF_OFFSET_FLAGS("mode", CONF_FLAG_REQUIRED, rlm_radius_t, mode), .func = mode_parse, .dflt = "proxy" },

	{ FR_CONF_OFFSET_REF(rlm_radius_t, fd_config, fr_bio_fd_client_config) },

	{ FR_CONF_OFFSET_FLAGS("type", CONF_FLAG_NOT_EMPTY | CONF_FLAG_MULTI | CONF_FLAG_REQUIRED, rlm_radius_t, types),
	  .func = type_parse },

	{ FR_CONF_OFFSET("max_packet_size", rlm_radius_t, max_packet_size), .dflt = "4096" },
	{ FR_CONF_OFFSET("max_send_coalesce", rlm_radius_t, max_send_coalesce), .dflt = "1024" },

	{ FR_CONF_OFFSET("max_attributes", rlm_radius_t, max_attributes), .dflt = STRINGIFY(RADIUS_MAX_ATTRIBUTES) },

	{ FR_CONF_OFFSET("require_message_authenticator", rlm_radius_t, require_message_authenticator),
	  .func = cf_table_parse_uint8,
	  .uctx = &(cf_table_parse_ctx_t){ .table = fr_radius_require_ma_table, .len = &fr_radius_require_ma_table_len },
	  .dflt = "no" },

	{ FR_CONF_OFFSET("track_load_balance", rlm_radius_t, track_load_balance), },

	{ FR_CONF_OFFSET("response_window", rlm_radius_t, response_window) },	/* deprecated, see mod_instantiate() */

	{ FR_CONF_OFFSET("zombie_period", rlm_radius_t, zombie_period), .dflt = STRINGIFY(45) },

	{ FR_CONF_OFFSET("response_timeouts", rlm_radius_t, response_timeouts), .dflt = STRINGIFY(3) },

	{ FR_CONF_OFFSET("revive_interval", rlm_radius_t, revive_interval), .dflt = STRINGIFY(600) },

	{ FR_CONF_OFFSET("home_server_lifetime", rlm_radius_t, home_server_lifetime), .dflt = STRINGIFY(600) },

	CONF_PARSER_TERMINATOR
};

static conf_parser_t const type_interval_config[FR_RADIUS_CODE_MAX] = {
	[FR_RADIUS_CODE_ACCESS_REQUEST] = { FR_CONF_POINTER("Access-Request", 0, CONF_FLAG_SUBSECTION, NULL), .subcs = (void const *) auth_config },

	[FR_RADIUS_CODE_ACCOUNTING_REQUEST] = { FR_CONF_POINTER("Accounting-Request", 0, CONF_FLAG_SUBSECTION, NULL), .subcs = (void const *) acct_config },
	[FR_RADIUS_CODE_STATUS_SERVER] = { FR_CONF_POINTER("Status-Server", 0, CONF_FLAG_SUBSECTION, NULL), .subcs = (void const *) status_config },
	[FR_RADIUS_CODE_COA_REQUEST] = { FR_CONF_POINTER("CoA-Request", 0, CONF_FLAG_SUBSECTION, NULL), .subcs = (void const *) coa_config },
	[FR_RADIUS_CODE_DISCONNECT_REQUEST] = { FR_CONF_POINTER("Disconnect-Request", 0, CONF_FLAG_SUBSECTION, NULL), .subcs = (void const *) disconnect_config },
};

static fr_dict_t const *dict_radius;

extern fr_dict_autoload_t rlm_radius_dict[];
fr_dict_autoload_t rlm_radius_dict[] = {
	{ .out = &dict_radius, .proto = "radius" },
	DICT_AUTOLOAD_TERMINATOR
};

static fr_dict_attr_t const *attr_chap_challenge;
static fr_dict_attr_t const *attr_chap_password;
static fr_dict_attr_t const *attr_packet_type;
static fr_dict_attr_t const *attr_proxy_state;
static fr_dict_attr_t const *attr_state;

static fr_dict_attr_t const *attr_error_cause;
static fr_dict_attr_t const *attr_event_timestamp;
static fr_dict_attr_t const *attr_extended_attribute_1;
static fr_dict_attr_t const *attr_digest_attributes;
static fr_dict_attr_t const *attr_digest_response;
static fr_dict_attr_t const *attr_message_authenticator;
static fr_dict_attr_t const *attr_eap_message;
static fr_dict_attr_t const *attr_nas_identifier;
static fr_dict_attr_t const *attr_original_packet_code;
static fr_dict_attr_t const *attr_reply_message;
static fr_dict_attr_t const *attr_response_length;
static fr_dict_attr_t const *attr_user_name;
static fr_dict_attr_t const *attr_user_password;

extern fr_dict_attr_autoload_t rlm_radius_dict_attr[];
fr_dict_attr_autoload_t rlm_radius_dict_attr[] = {
	{ .out = &attr_chap_challenge, .name = "CHAP-Challenge", .type = FR_TYPE_OCTETS, .dict = &dict_radius},
	{ .out = &attr_chap_password, .name = "CHAP-Password", .type = FR_TYPE_OCTETS, .dict = &dict_radius},
	{ .out = &attr_packet_type, .name = "Packet-Type", .type = FR_TYPE_UINT32, .dict = &dict_radius },
	{ .out = &attr_proxy_state, .name = "Proxy-State", .type = FR_TYPE_OCTETS, .dict = &dict_radius},
	{ .out = &attr_state, .name = "State", .type = FR_TYPE_OCTETS, .dict = &dict_radius},

	{ .out = &attr_error_cause, .name = "Error-Cause", .type = FR_TYPE_UINT32, .dict = &dict_radius },
	{ .out = &attr_event_timestamp, .name = "Event-Timestamp", .type = FR_TYPE_DATE, .dict = &dict_radius},
	{ .out = &attr_extended_attribute_1, .name = "Extended-Attribute-1", .type = FR_TYPE_TLV, .dict = &dict_radius},
	{ .out = &attr_digest_attributes, .name = "Digest-Attributes", .type = FR_TYPE_TLV, .dict = &dict_radius},
	{ .out = &attr_digest_response, .name = "Digest-Response", .type = FR_TYPE_STRING, .dict = &dict_radius},
	{ .out = &attr_message_authenticator, .name = "Message-Authenticator", .type = FR_TYPE_OCTETS, .dict = &dict_radius},
	{ .out = &attr_eap_message, .name = "EAP-Message", .type = FR_TYPE_OCTETS, .dict = &dict_radius},
	{ .out = &attr_nas_identifier, .name = "NAS-Identifier", .type = FR_TYPE_STRING, .dict = &dict_radius},
	{ .out = &attr_original_packet_code, .name = "Extended-Attribute-1.Original-Packet-Code", .type = FR_TYPE_UINT32, .dict = &dict_radius},
	{ .out = &attr_reply_message, .name = "Reply-Message", .type = FR_TYPE_STRING, .dict = &dict_radius},
	{ .out = &attr_response_length, .name = "Extended-Attribute-1.Response-Length", .type = FR_TYPE_UINT32, .dict = &dict_radius },
	{ .out = &attr_user_name, .name = "User-Name", .type = FR_TYPE_STRING, .dict = &dict_radius},
	{ .out = &attr_user_password, .name = "User-Password", .type = FR_TYPE_STRING, .dict = &dict_radius},

	DICT_AUTOLOAD_TERMINATOR
};

#include "bio.c"

static fr_table_num_sorted_t mode_names[] = {
	{ L("client"),		RLM_RADIUS_MODE_CLIENT   	},
	{ L("dynamic-proxy"),	RLM_RADIUS_MODE_XLAT_PROXY  	},
	{ L("proxy"),		RLM_RADIUS_MODE_PROXY    	},
	{ L("replicate"),	RLM_RADIUS_MODE_REPLICATE   	},
	{ L("unconnected-replicate"),	RLM_RADIUS_MODE_UNCONNECTED_REPLICATE  	},
};
static size_t mode_names_len = NUM_ELEMENTS(mode_names);


/** Set the mode of operation
 *
 * @param[in] ctx	to allocate data in (instance of rlm_radius).
 * @param[out] out	Where to write the parsed data.
 * @param[in] parent	Base structure address.
 * @param[in] ci	#CONF_PAIR specifying the name of the type module.
 * @param[in] rule	unused.
 * @return
 *	- 0 on success.
 *	- -1 on failure.
 */
static int mode_parse(UNUSED TALLOC_CTX *ctx, void *out, void *parent,
		      CONF_ITEM *ci, UNUSED conf_parser_t const *rule)
{
	char const		*name = cf_pair_value(cf_item_to_pair(ci));
	rlm_radius_mode_t	mode;
	rlm_radius_t		*inst = talloc_get_type_abort(parent, rlm_radius_t);
	CONF_SECTION		*cs = cf_item_to_section(cf_parent(ci));

	mode = fr_table_value_by_str(mode_names, name, RLM_RADIUS_MODE_INVALID);

	if (mode == RLM_RADIUS_MODE_INVALID) {
		cf_log_err(ci, "Invalid mode name \"%s\"", name);
		return -1;
	}

	*(rlm_radius_mode_t *) out = mode;

	/*
	 *	Normally we want connected sockets, in which case we push additional configuration for
	 *	connected sockets.
	 */
	switch (mode) {
	default:
		inst->fd_config.type = FR_BIO_FD_CONNECTED;

		if (cf_section_rules_push(cs, connected_config) < 0) return -1;
		break;

	case RLM_RADIUS_MODE_XLAT_PROXY:
		inst->fd_config.type = FR_BIO_FD_UNCONNECTED; /* reset later when the home server is allocated */

		if (cf_section_rules_push(cs, xlat_proxy_config) < 0) return -1;
		break;

	case RLM_RADIUS_MODE_UNCONNECTED_REPLICATE:
		inst->fd_config.type = FR_BIO_FD_UNCONNECTED;
		break;
	}

	return 0;
}


/** Set which types of packets we can parse
 *
 * @param[in] ctx	to allocate data in (instance of rlm_radius).
 * @param[out] out	Where to write the parsed data.
 * @param[in] parent	Base structure address.
 * @param[in] ci	#CONF_PAIR specifying the name of the type module.
 * @param[in] rule	unused.
 * @return
 *	- 0 on success.
 *	- -1 on failure.
 */
static int type_parse(UNUSED TALLOC_CTX *ctx, void *out, UNUSED void *parent,
		      CONF_ITEM *ci, UNUSED conf_parser_t const *rule)
{
	char const		*type_str = cf_pair_value(cf_item_to_pair(ci));
	CONF_SECTION		*cs = cf_item_to_section(cf_parent(ci));
	fr_dict_enum_value_t const	*type_enum;
	uint32_t		code;

	/*
	 *	Must be the RADIUS module
	 */
	fr_assert(cs && (strcmp(cf_section_name1(cs), "radius") == 0));

	/*
	 *	Allow the process module to be specified by
	 *	packet type.
	 */
	type_enum = fr_dict_enum_by_name(attr_packet_type, type_str, -1);
	if (!type_enum) {
	invalid_code:
		cf_log_err(ci, "Unknown or invalid RADIUS packet type '%s'", type_str);
		return -1;
	}

	code = type_enum->value->vb_uint32;

	/*
	 *	Status-Server packets cannot be proxied.
	 */
	if (code == FR_RADIUS_CODE_STATUS_SERVER) {
		cf_log_err(ci, "Invalid setting of 'type = Status-Server'.  Status-Server packets cannot be proxied.");
		return -1;
	}

	if (!code ||
	    (code >= FR_RADIUS_CODE_MAX)) goto invalid_code;

	if (!type_interval_config[code].name1) {
		cf_log_err(ci, "Invalid packet type '%s' - cannot proxy a response packet", type_str);
		return -1;
	}

	/*
	 *	If we're doing async proxying, push the timers for the
	 *	various packet types.
	 */
	cf_section_rule_push(cs, &type_interval_config[code]);

	*(uint32_t *) out = code;

	return 0;
}

/** Allow for Status-Server ping checks
 *
 * @param[in] ctx	to allocate data in (instance of proto_radius).
 * @param[out] out	Where to write our parsed data.
 * @param[in] parent	Base structure address.
 * @param[in] ci	#CONF_PAIR specifying the name of the type module.
 * @param[in] rule	unused.
 * @return
 *	- 0 on success.
 *	- -1 on failure.
 */
static int status_check_type_parse(UNUSED TALLOC_CTX *ctx, void *out, UNUSED void *parent,
				   CONF_ITEM *ci, UNUSED conf_parser_t const *rule)
{
	char const		*type_str = cf_pair_value(cf_item_to_pair(ci));
	CONF_SECTION		*cs = cf_item_to_section(cf_parent(ci));
	fr_dict_enum_value_t const	*type_enum;
	uint32_t		code;

	/*
	 *	Allow the process module to be specified by
	 *	packet type.
	 */
	type_enum = fr_dict_enum_by_name(attr_packet_type, type_str, -1);
	if (!type_enum) {
	invalid_code:
		cf_log_err(ci, "Unknown or invalid RADIUS packet type '%s'", type_str);
		return -1;
	}

	code = type_enum->value->vb_uint32;

	/*
	 *	Cheat, and reuse the "type" array for allowed packet
	 *	types.
	 */
	if (!code ||
	    (code >= FR_RADIUS_CODE_MAX) ||
	    (!type_interval_config[code].name1)) goto invalid_code;

	/*
	 *	Add irt / mrt / mrd / mrc parsing, in the parent
	 *	configuration section.
	 */
	cf_section_rule_push(cf_item_to_section(cf_parent(cs)), &type_interval_config[FR_RADIUS_CODE_STATUS_SERVER]);

	memcpy(out, &code, sizeof(code));

	cf_section_rule_push(cs, status_check_update_config);

	return 0;
}

static int status_check_verify(map_t *map, void *ctx)
{
	rlm_radius_t const *inst = talloc_get_type_abort_const(ctx, rlm_radius_t);
	fr_dict_attr_t const *da;

	fr_assert(tmpl_is_attr(map->lhs));

	if (unlang_fixup_update(map, NULL) < 0) return -1;

	if (!map->rhs) return 0;

	if (tmpl_is_xlat(map->rhs)) {
		if (xlat_impure_func(tmpl_xlat(map->rhs))) {
		invalid_xlat:
			cf_log_err(map->ci, "Cannot assign dynamic values here");
			return -1;
		}
	} else if (!tmpl_is_data(map->rhs)) {
		goto invalid_xlat;
	}

	da = tmpl_attr_tail_da(map->lhs);

	/*
	 *	Ignore internal attributes.
	 */
	if (da->flags.internal) {
		cf_log_err(map->ci, "Cannot use internal attributes");
		return -1;
	}

	/*
	 *	Ignore signalling attributes.  They shouldn't exist.
	 */
	if ((da == attr_proxy_state) ||
	    (da == attr_message_authenticator)) {
	cannot_use:
		cf_log_err(map->ci, "Cannot use %s here.", da->name);
		return -1;
	}

	/*
	 *	Allow passwords only in Access-Request packets.
	 */
	if ((inst->status_check != FR_RADIUS_CODE_ACCESS_REQUEST) &&
	    ((da == attr_user_password) || (da == attr_chap_password) || (da == attr_eap_message))) {
		goto cannot_use;
	}

	/*
	 *	RFC 5997 Section 5 says these MUST NOT be in Status-Server.
	 *	The passwords are covered above.
	 */
	if ((inst->status_check == FR_RADIUS_CODE_STATUS_SERVER) &&
	    ((da == attr_user_name) || (da == attr_reply_message) ||
	     (da == attr_digest_response) || (da == attr_digest_attributes) ||
	     (da->parent == attr_digest_attributes))) {
		goto cannot_use;
	}

	return 0;
}

/** Allow the admin to set packet contents for Status-Server ping checks
 *
 * @param[in] ctx	to allocate data in (instance of proto_radius).
 * @param[out] out	Where to write our parsed data
 * @param[in] parent	Base structure address.
 * @param[in] ci	#CONF_SECTION specifying the things to update
 * @param[in] rule	unused.
 * @return
 *	- 0 on success.
 *	- -1 on failure.
 */
static int status_check_update_parse(TALLOC_CTX *ctx, void *out, void *parent,
				     CONF_ITEM *ci, UNUSED conf_parser_t const *rule)
{
	int			rcode;
	CONF_SECTION		*cs;
	char const		*name2;
	map_list_t		*head = (map_list_t *)out;

	fr_assert(cf_item_is_section(ci));
	map_list_init(head);

	cs = cf_item_to_section(ci);
	name2 = cf_section_name2(cs);
	if (name2 && (strcmp(name2, "request") != 0)) {
		cf_log_err(cs, "Only 'request' can be specified as the destination list");
		return -1;
	}

	/*
	 *	Compile the "update" section.
	 */
	{
		tmpl_rules_t	parse_rules = {
			.attr = {
				.dict_def = dict_radius,
				.namespace = fr_dict_root(dict_radius),
				.list_def = request_attr_request,
				.list_presence = TMPL_ATTR_LIST_FORBID,
			},
			.literals_safe_for = FR_VALUE_BOX_SAFE_FOR_ANY,
		};

		rcode = map_afrom_cs(ctx, head, cs, &parse_rules, &parse_rules, status_check_verify, parent, 128);
		if (rcode < 0) return -1; /* message already printed */

		/*
		 *	status_check_alloc() supplies a NAS-Identifier when the
		 *	map is empty, so an empty map needs no error here.
		 */
	}

	/*
	 *	Rely on "bootstrap" to do sanity checks between 'type
	 *	= Access-Request', and 'update' containing passwords.
	 */
	return 0;
}


/** Do any RADIUS-layer fixups for proxying.
 *
 */
static int radius_fixups(rlm_radius_t const *inst, request_t *request)
{
	fr_pair_t *vp;

	/*
	 *	If we received a Status-Server packet from the network, then don't proxy it.
	 *
	 *	But we do sneakily allow virtual servers to originate and then send Status-Server packets.
	 */
	if ((request->packet->code == FR_RADIUS_CODE_STATUS_SERVER) &&
	    ((request->packet->socket.af == AF_INET) || (request->packet->socket.af == AF_INET6))) {
		RWDEBUG("Status-Server is reserved for internal use, and cannot be proxied.");
		return 0;
	}

	if (!FR_RADIUS_PACKET_CODE_VALID(request->packet->code)) {
		REDEBUG("Cannot proxy packet code %u, it is not a RADIUS packet code", request->packet->code);
		return -1;
	}

	if (!inst->allowed[request->packet->code]) {
		REDEBUG("Cannot proxy packet code %s - is disallowed by the configuration",
		       fr_radius_packet_name[request->packet->code]);
		return 0;
	}

	/*
	 *	Check for proxy loops.
	 *
	 *	There should _never_ be two instances of the same Proxy-State in the packet.
	 */
	if ((inst->mode == RLM_RADIUS_MODE_PROXY) && RDEBUG_ENABLED) {
		unsigned int count = 0;
		fr_dcursor_t cursor;

		for (vp = fr_pair_dcursor_by_da_init(&cursor, &request->request_pairs, attr_proxy_state);
		     vp;
		     vp = fr_dcursor_next(&cursor)) {
			if (vp->vp_length != sizeof(inst->common_ctx.proxy_state)) continue;

			if (memcmp(vp->vp_octets, &inst->common_ctx.proxy_state,
				   sizeof(inst->common_ctx.proxy_state)) == 0) {

				/*
				 *	Cancel proxying when there are two instances of the same Proxy-State
				 *	in the packet.  This limitation could be configurable, but it likely
				 *	doesn't make sense to make it configurable.
				 */
				if (count == 1) {
					RWARN("Canceling proxy due to loop of multiple %pV", vp);
					return -1;
				}

				RWARN("Proxied packet contains our own %pV", vp);
				RWARN("Check if there is a proxy loop.  Perhaps the server has been configured to proxy to itself.");
				count++;
			}
		}
	}

	if (request->packet->code != FR_RADIUS_CODE_ACCESS_REQUEST) return 0;

	if (fr_pair_find_by_da(&request->request_pairs, NULL, attr_chap_password) &&
	    !fr_pair_find_by_da(&request->request_pairs, NULL, attr_chap_challenge)) {
	    	MEM(pair_append_request(&vp, attr_chap_challenge) >= 0);
		fr_pair_value_memdup(vp, request->packet->vector, sizeof(request->packet->vector), true);
	}

	return 0;
}


/** Send packets outbound.
 *
 */
static unlang_action_t CC_HINT(nonnull) mod_process(unlang_result_t *p_result, module_ctx_t const *mctx, request_t *request)
{
	rlm_radius_t const	*inst = talloc_get_type_abort_const(mctx->mi->data, rlm_radius_t);
	bio_thread_t		*thread = talloc_get_type_abort(mctx->thread, bio_thread_t);
	fr_client_t		*client;
	int			rcode;
	unlang_action_t		action;
	bio_request_t		*u = NULL;
	fr_retry_config_t const	*retry_config = NULL;

	if (!request->packet->code) {
		REDEBUG("You MUST specify a packet code");
		RETURN_UNLANG_FAIL;
	}

	if ((request->packet->code >= FR_RADIUS_CODE_MAX) ||
	    !fr_time_delta_ispos(inst->retry[request->packet->code].irt)) { /* can't be zero */
		REDEBUG("Invalid packet code %u", request->packet->code);
		RETURN_UNLANG_FAIL;
	}

	/*
	 *	Unconnected sockets use %radius.sendto.ipaddr(ip, port, secret)
	 */
	if ((inst->mode == RLM_RADIUS_MODE_UNCONNECTED_REPLICATE) ||
	    (inst->mode == RLM_RADIUS_MODE_XLAT_PROXY)) {
		REDEBUG("When using 'mode = %s', this module cannot be used in-place.  "
			"Instead, it must be called via a function call",
			fr_table_str_by_value(mode_names, inst->mode, "<INVALID>"));
		RETURN_UNLANG_FAIL;
	}

	client = client_from_request(request);
	if (client && client->dynamic && !client->active) {
		REDEBUG("Cannot proxy packets which define dynamic clients");
		RETURN_UNLANG_FAIL;
	}

	/*
	 *	Push the request and it's data to the IO submodule.
	 *
	 *	This may return YIELD, for "please yield", or it may
	 *	return another code which indicates what happened to
	 *	the request...
	 */
	rcode = mod_enqueue(&u, &retry_config, inst, thread->ctx.trunk, request);
	if (rcode == 0) RETURN_UNLANG_NOOP;
	if (rcode < 0) RETURN_UNLANG_FAIL;

	/*
	 *	A replicated packet does not wait for a response, so it has no retry configuration, and no
	 *	timer.
	 */
	if (!retry_config) {
		action = unlang_module_yield(request, mod_resume, mod_signal, FR_SIGNAL_NONE, u);
	} else {
		action = unlang_module_yield_to_retry(request, mod_resume, mod_retry, mod_signal, FR_SIGNAL_NONE, u,
						      retry_config);
	}

	/*
	 *	The request is not yielding, so mod_signal() will never be called.  Remove the request from the
	 *	trunk, as the trunk would otherwise send a request which nothing waits for.
	 */
	if ((action == UNLANG_ACTION_FAIL) && u->treq) {
		trunk_request_signal_cancel(u->treq);
		u->treq = NULL;
	}

	return action;
}


static int mod_instantiate(module_inst_ctx_t const *mctx)
{
	size_t i, num_types;
	rlm_radius_t *inst = talloc_get_type_abort(mctx->mi->data, rlm_radius_t);
	fr_time_delta_t longest;
	CONF_SECTION *conf = mctx->mi->conf;

	inst->name = mctx->mi->name;
	inst->received_message_authenticator = talloc_zero(NULL, bool);		/* Allocated outside of inst to default protection */

#ifdef WITH_TLS
	/*
	 *	TLS and DTLS need a connected socket, and a trunk to manage the connections.  The dynamic proxy
	 *	allocates a trunk of connected sockets for each destination, so it can also use TLS and DTLS.
	 */
	if (inst->tls_conf) {
		char const	*fixed_secret;
		CONF_SECTION	*wrong_cs;

		if ((inst->mode != RLM_RADIUS_MODE_PROXY) && (inst->mode != RLM_RADIUS_MODE_CLIENT) &&
		    (inst->mode != RLM_RADIUS_MODE_XLAT_PROXY)) {
			cf_log_err(conf, "The 'tls' section can only be used with 'mode = proxy', 'mode = client', or 'mode = dynamic-proxy'");
			return -1;
		}

		/*
		 *	The 'tls' section is only parsed inside of the 'tcp' or 'udp' section.  Make sure that
		 *	the section matches the transport, as src/lib/tls/ uses the transport to select
		 *	between TLS and DTLS.
		 */
		wrong_cs = cf_section_find(conf, (inst->fd_config.socket_type == SOCK_DGRAM) ? "tcp" : "udp", NULL);
		if (wrong_cs && cf_section_find(wrong_cs, "tls", NULL)) {
			cf_log_err(conf, "The 'tls' section is in the '%s' section, which does not match 'transport = %s'",
				   cf_section_name1(wrong_cs),
				   (inst->fd_config.socket_type == SOCK_DGRAM) ? "udp" : "tcp");
			return -1;
		}

		inst->tls_conf->socket_type = inst->fd_config.socket_type;

		/*
		 *	RFC 6614 Section 2.1 says that the port is 2083, and Section 2.3 (4) says that the secret
		 *	is "radsec".  RFC 7360 Section 3.1 says that the DTLS port is UDP/2083, and Section 2.1
		 *	says that the secret is "radius/dtls".
		 */
		if (!inst->fd_config.dst_port) inst->fd_config.dst_port = 2083;

		fixed_secret = (inst->fd_config.socket_type == SOCK_DGRAM) ? "radius/dtls" : "radsec";

		if (!inst->secret) {
			MEM(inst->secret = talloc_strdup(inst, fixed_secret));

		} else if (strcmp(inst->secret, fixed_secret) != 0) {
			cf_log_warn(conf, "The RFC says that the secret should be '%s'.  A different secret may not work.",
				    fixed_secret);
		}
	} else
#endif
	/*
	 *	Only the connected modes parse the 'tcp' and 'udp' sections, see mode_parse().
	 */
	if (!inst->secret && (inst->fd_config.type == FR_BIO_FD_CONNECTED)) {
		if (cf_section_find(conf, "tcp", NULL)) {
			cf_log_err(conf, "Missing 'secret' in the 'tcp' section");
			return -1;
		}

		if (cf_section_find(conf, "udp", NULL)) {
			cf_log_err(conf, "Missing 'secret' in the 'udp' section");
			return -1;
		}
	}

	/*
	 *	Replication is write-only, and append by default.
	 */
	if (inst->mode == RLM_RADIUS_MODE_REPLICATE) {
		if (inst->fd_config.filename && (inst->fd_config.flags != O_WRONLY)) {
			cf_log_info(conf, "Setting 'flags = write-only' for writing to a file");
		}
		inst->fd_config.flags = O_WRONLY | O_APPEND;

	} else if (inst->fd_config.filename) {
		cf_log_err(conf, "When using an output 'filename', you MUST set 'mode = replicate'");
		return -1;

	} else {
		/*
		 *	All other IO is read+write.
		 */
		inst->fd_config.flags = O_RDWR;
	}

	/*
	 *	Forbid the use of src_port* for TCP and TLS.  The kernel picks the source port.
	 */
	if ((inst->fd_config.socket_type == SOCK_STREAM) &&
	    (inst->fd_config.src_port || inst->fd_config.src_port_start || inst->fd_config.src_port_end)) {
		cf_log_err(conf, "Cannot set 'src_port', 'src_port_start', or 'src_port_end' for TCP or TLS sockets");
		return -1;
	}

	if (fr_bio_fd_check_config(&inst->fd_config) < 0) {
		cf_log_perr(conf, "Invalid configuration");
		return -1;
	}

	/*
	 *	Clamp max_packet_size first before checking recv_buff and send_buff
	 */
	FR_INTEGER_BOUND_CHECK("max_packet_size", inst->max_packet_size, >=, 4096);
	FR_INTEGER_BOUND_CHECK("max_packet_size", inst->max_packet_size, <=, 65535);

#ifdef WITH_TLS
	if (inst->tls_conf) {
		FR_INTEGER_BOUND_CHECK("tls.buffer_size", inst->tls_conf->buffer_size, >=, FR_RADIUS_TLS_BUFFER_SIZE_MIN);
		FR_INTEGER_BOUND_CHECK("tls.buffer_size", inst->tls_conf->buffer_size, <=, FR_RADIUS_TLS_BUFFER_SIZE_MAX);
	}
#endif

	/*
	 *	Check invalid configurations.
	 */
	switch (inst->mode) {
	default:
		/*
		 *	Filenames are write-only, and cannot get response packets.
		 */
		if (inst->fd_config.filename) {
			cf_log_err(conf, "Cannot set 'filename' here - it is only supported for 'mode=replicate'");
			return -1;
		}

		/*
		 *	When we expect replies, we need to be able to open multiple source ports.  So the
		 *	admin can't force a particular source port.
		 */
		if (inst->fd_config.src_port) {
			cf_log_err(conf, "Cannot 'src_port' here - it can only be set for replicating packets");
			return -1;
		}

		/*
		 *	Encorce limits per trunk, due to the 8-bit ID space.
		 */
		FR_INTEGER_BOUND_CHECK("trunk.per_connection_max", inst->trunk_conf.max_req_per_conn, >=, 2);
		FR_INTEGER_BOUND_CHECK("trunk.per_connection_max", inst->trunk_conf.max_req_per_conn, <=, 255);
		FR_INTEGER_BOUND_CHECK("trunk.per_connection_target", inst->trunk_conf.target_req_per_conn, <=, inst->trunk_conf.max_req_per_conn / 2);

		/*
		 *	This only applies for XLAT_PROXY, but what the heck.
		 */
		FR_TIME_DELTA_BOUND_CHECK("home_server_lifetime", inst->home_server_lifetime, >=, fr_time_delta_from_sec(10));
		FR_TIME_DELTA_BOUND_CHECK("home_server_lifetime", inst->home_server_lifetime, <=, fr_time_delta_from_sec(3600));

		/*
		 *	No src_port range, we don't need to check any other settings.
		 */
		if (!inst->fd_config.src_port_start && !inst->fd_config.src_port_end) break;

		if (inst->fd_config.path) {
			cf_log_err(conf, "Cannot set 'src_port_start' or 'src_port_end' for outgoing Unix sockets");
			return -1;
		}

		/*
		 *	Cross-check src_port, src_port_start, and src_port_end.
		 */
		if (inst->fd_config.src_port_start) {
			if (!inst->fd_config.src_port_end) {
				cf_log_err(conf, "Range has 'src_port_start', but is missing 'src_port_end'");
				return -1;
			}

			if (inst->fd_config.src_port_start >= inst->fd_config.src_port_end) {
				cf_log_err(conf, "Range has invalid values for 'src_port_start' ... 'src_port_end'");
				return -1;
			}

		} else if (inst->fd_config.src_port_end) {
			cf_log_err(conf, "Range has 'src_port_end', but is missing 'src_port_start'");
			return -1;
		}

		/*
		 *	The source port range is split by worker - so there needs to be sufficient for at least
		 *	one per worker.
		 */
		if ((inst->fd_config.src_port_end - inst->fd_config.src_port_start + 1) < (int) main_config->max_workers) {
			cf_log_perr(conf, "src_port_start / end range is not enough for %u worker threads",
				    main_config->max_workers);
			return -1;
		}

		/*
		 *	If there is a limited source port range, then set the reuse port flag.  This lets us
		 *	bind multiple sockets to the same port before we connect() them.
		 */
		inst->fd_config.reuse_port = 1;
		break;

	case RLM_RADIUS_MODE_UNCONNECTED_REPLICATE:
		/*
		 *	Replication to dynamic filenames or dynamic unix sockets isn't supported.
		 */
		if (inst->fd_config.filename || inst->fd_config.path) {
			cf_log_err(conf, "Cannot set 'filename' or 'path' when using 'mode=unconnected-replicate'");
			return -1;
		}

		/*
		 *	Unconnected replicate has to use UDP.
		 */
		if (inst->fd_config.socket_type != SOCK_DGRAM) {
			cf_log_err(conf, "Cannot use TCP sockets with 'mode=unconnected-replicate'");
			return -1;
		}

		FALL_THROUGH;

	case RLM_RADIUS_MODE_REPLICATE:
		/*
		 *	We can force the source port, but then we have to set SO_REUSEPORT.
		 */
		inst->fd_config.reuse_port = (inst->fd_config.src_port != 0);

		/*
		 *	Files and unix sockets are OK.  The src_port can be set (or not), and that's fine.
		 */
		if (inst->fd_config.src_port_start || inst->fd_config.src_port_end) {
			cf_log_err(conf, "Cannot set 'src_port_start' or 'src_port_end' when replicating packets");
			return -1;
		}
		break;
	}

	/*
	 *	We allow what may otherwise be conflicting configurations, because the BIO code will pick one
	 *	path, and the conflicts won't affect anything else.  Only the src_port range is special.
	 */

	/*
	 *	The timeout of a packet which waits for a response is now the "max_rtx_duration" of the packet
	 *	type.  We can't make this DEPRECATED, because doing so would break existing systems. :(
	 */
	if (fr_time_delta_ispos(inst->response_window)) {
		cf_log_warn(conf, "Ignoring 'response_window'.  Use 'max_rtx_duration' in the subsection for each "
			    "packet type instead");

#define RESPONSE_WINDOW_FIX(_x) do { \
			if (fr_time_delta_ispos(inst->response_window) && fr_time_delta_eq(inst->retry[_x].mrd, fr_time_delta_wrap(0))) { \
				inst->retry[_x].mrd = inst->response_window; \
			} \
		} while (0)
	}

	FR_TIME_DELTA_BOUND_CHECK("zombie_period", inst->zombie_period, >=, fr_time_delta_from_sec(1));
	FR_TIME_DELTA_BOUND_CHECK("zombie_period", inst->zombie_period, <=, fr_time_delta_from_sec(135));

	FR_INTEGER_BOUND_CHECK("response_timeouts", inst->response_timeouts, >=, 1);
	FR_INTEGER_BOUND_CHECK("response_timeouts", inst->response_timeouts, <=, 10);

	if (!inst->status_check) {
		FR_TIME_DELTA_BOUND_CHECK("revive_interval", inst->revive_interval, >=, fr_time_delta_from_sec(10));
		FR_TIME_DELTA_BOUND_CHECK("revive_interval", inst->revive_interval, <=, fr_time_delta_from_sec(3600));
	}

	num_types = talloc_array_length(inst->types);
	fr_assert(num_types > 0);

	inst->common_ctx = (fr_radius_ctx_t) {
		.secret = inst->secret,
		.secret_length = inst->secret ? talloc_strlen(inst->secret) : 0,
		.proxy_state = ((uint64_t) fr_rand()) << 32 | fr_rand(),
	};

	/*
	 *	Allow for O(1) lookup later...
	 */
	for (i = 0; i < num_types; i++) {
		uint32_t code;

		code = inst->types[i];
		fr_assert(code > 0);
		fr_assert(code < FR_RADIUS_CODE_MAX);

		if (inst->allowed[code]) {
			cf_log_err(conf, "Duplicate 'type = %s'", fr_radius_packet_name[code]);
			return -1;
		}

		inst->allowed[code] = true;
	}

	fr_assert(inst->status_check < FR_RADIUS_CODE_MAX);

	/*
	 *	If we're replicating, we don't care if the other end is alive.
	 */
	if (inst->status_check) {
		if (inst->mode == RLM_RADIUS_MODE_REPLICATE) {
			cf_log_warn(conf, "Ignoring 'status_check = %s' due to 'mode = replicate'",
				    fr_radius_packet_name[inst->status_check]);
			inst->status_check = false;

		} else if ((inst->mode == RLM_RADIUS_MODE_UNCONNECTED_REPLICATE) ||
			   (inst->mode == RLM_RADIUS_MODE_XLAT_PROXY)) {
				   cf_log_warn(conf, "Ignoring 'status_check = %s' due to 'mode' setting",
				    fr_radius_packet_name[inst->status_check]);
			inst->status_check = false;
		}

		if (inst->status_check && inst->fd_config.filename) {
			cf_log_info(conf, "Disabling status checks for output file %s", inst->fd_config.filename);
			inst->status_check = false;
		}

		/*
		 *	If we still have status checks, then do some sanity checks.  Status-Server is always allowed
		 *	if it's the packet type we use.  Otherwise, the status check packet type has to match one of
		 *	the allowed packet types.
		 */
		if (inst->status_check) {
			if (inst->status_check == FR_RADIUS_CODE_STATUS_SERVER) {
				inst->allowed[inst->status_check] = true;

			} else if (!inst->allowed[inst->status_check]) {
				cf_log_err(conf, "Using 'status_check = %s' requires also 'type = %s'",
					   fr_radius_packet_name[inst->status_check], fr_radius_packet_name[inst->status_check]);
				return -1;
			}
		}
	}

	/*
	 *	Files and unix sockets can just have us call write().
	 */
	if (inst->fd_config.filename || inst->fd_config.path) {
		inst->max_send_coalesce = 1;
	}

	inst->trunk_conf.req_pool_headers = 4;	/* One for the request, one for the buffer, one for the tracking binding, one for Proxy-State VP */
	inst->trunk_conf.req_pool_size = 1024 + sizeof(fr_pair_t) + 20;

	if (inst->trunk_conf.conn_triggers) {
		module_trigger_args_t	args;
		char			*server = NULL;

		args = (module_trigger_args_t) {
			.module = mctx->mi->module->name,
			.name = inst->name
		};

		/*
		 *	Only client and proxy mode have fixed destinations
		 */
		if ((inst->mode == RLM_RADIUS_MODE_CLIENT) || (inst->mode == RLM_RADIUS_MODE_PROXY)) {
			fr_value_box_aprint(inst, &server, fr_box_ipaddr(inst->fd_config.dst_ipaddr), NULL);
			args.server = server;
			args.port = inst->fd_config.dst_port;
		}

		MEM(inst->trigger_args = fr_pair_list_alloc(inst));
		if (module_trigger_args_build(inst->trigger_args, inst->trigger_args,
					      cf_section_find(conf, "pool", NULL), &args) < 0) return -1;
	}

	/*
	 *	Validate timers for status checks.
	 */
	if (inst->status_check) {
		connection_conf_t *conn_conf;
		fr_time_delta_t   min_timeout;
		int64_t           delta;

		FR_INTEGER_BOUND_CHECK("num_answers_to_alive", inst->num_answers_to_alive, >=, 1);
		FR_INTEGER_BOUND_CHECK("num_answers_to_alive", inst->num_answers_to_alive, <=, 10);

		/*
		 *	@todo  -  check  the  contents  of  the "update"  section,  to  be  sure  that  (e.g.)
		 *	Access-Request contains User-Name, etc.
		 */
		RESPONSE_WINDOW_FIX(FR_RADIUS_CODE_STATUS_SERVER);

		FR_TIME_DELTA_BOUND_CHECK("Status-Server.initial_rtx_time", inst->retry[FR_RADIUS_CODE_STATUS_SERVER].irt, >=, fr_time_delta_from_sec(1));
		FR_TIME_DELTA_BOUND_CHECK("Status-Server.max_rtx_time", inst->retry[FR_RADIUS_CODE_STATUS_SERVER].mrt, >=, fr_time_delta_from_sec(5));
		FR_INTEGER_BOUND_CHECK("Status-Server.max_rtx_count", inst->retry[FR_RADIUS_CODE_STATUS_SERVER].mrc, >=, 1);
		FR_TIME_DELTA_BOUND_CHECK("Status-Server.max_rtx_duration", inst->retry[FR_RADIUS_CODE_STATUS_SERVER].mrd, >=, fr_time_delta_from_sec(5));

		FR_TIME_DELTA_BOUND_CHECK("Status-Server.initial_rtx_time", inst->retry[FR_RADIUS_CODE_STATUS_SERVER].irt, <=, fr_time_delta_from_sec(5));
		FR_TIME_DELTA_BOUND_CHECK("Status-Server.max_rtx_time", inst->retry[FR_RADIUS_CODE_STATUS_SERVER].mrt, <=, fr_time_delta_from_sec(30));
		FR_INTEGER_BOUND_CHECK("Status-Server.max_rtx_count", inst->retry[FR_RADIUS_CODE_STATUS_SERVER].mrc, <=, 10);
		FR_TIME_DELTA_BOUND_CHECK("Status-Server.max_rtx_duration", inst->retry[FR_RADIUS_CODE_STATUS_SERVER].mrd, <=, fr_time_delta_from_sec(30));

		/*
		 *	Ensure that we don't give up before we received the number of expected replies.
		 */
		FR_INTEGER_BOUND_CHECK("Status-Server.max_rtx_count", inst->retry[FR_RADIUS_CODE_STATUS_SERVER].mrc, >=, inst->num_answers_to_alive);

		/*
		 *	The status checks run while the connection is opening.  The connection has to stay in
		 *	the "connecting" state long enough to send all of the status checks, otherwise the
		 *	connection timeout will fire before the status checks finish.
		 */
		conn_conf = UNCONST(connection_conf_t *, inst->trunk_conf.conn_conf);
		delta = fr_time_delta_unwrap(inst->retry[FR_RADIUS_CODE_STATUS_SERVER].mrd);
		delta += delta >> 2;

		min_timeout = fr_time_delta_wrap(delta);

		if (fr_time_delta_lt(conn_conf->connection_timeout, min_timeout)) {
			cf_log_warn(conf, "Increasing pool.connection.connect_timeout from %pVs to %pVs, to allow for status_check.max_rtx_duration",
				    fr_box_time_delta(conn_conf->connection_timeout), fr_box_time_delta(min_timeout));
			conn_conf->connection_timeout = min_timeout;
		}
	}

	/*
	 *	Replicated packets do not wait for a response, and do not use the retry timers.
	 */
	if ((inst->mode == RLM_RADIUS_MODE_REPLICATE) || (inst->mode == RLM_RADIUS_MODE_UNCONNECTED_REPLICATE)) {
		return 0;
	}

	/*
	 *	Set limits on retransmission timers
	 */
	if (inst->allowed[FR_RADIUS_CODE_ACCESS_REQUEST]) {
		RESPONSE_WINDOW_FIX(FR_RADIUS_CODE_ACCESS_REQUEST);

		FR_TIME_DELTA_BOUND_CHECK("Access-Request.initial_rtx_time", inst->retry[FR_RADIUS_CODE_ACCESS_REQUEST].irt, >=, fr_time_delta_from_sec(1));
		FR_TIME_DELTA_BOUND_CHECK("Access-Request.max_rtx_time", inst->retry[FR_RADIUS_CODE_ACCESS_REQUEST].mrt, >=, fr_time_delta_from_sec(5));
		FR_INTEGER_BOUND_CHECK("Access-Request.max_rtx_count", inst->retry[FR_RADIUS_CODE_ACCESS_REQUEST].mrc, >=, 1);
		FR_TIME_DELTA_BOUND_CHECK("Access-Request.max_rtx_duration", inst->retry[FR_RADIUS_CODE_ACCESS_REQUEST].mrd, >=, fr_time_delta_from_sec(5));

		FR_TIME_DELTA_BOUND_CHECK("Access-Request.initial_rtx_time", inst->retry[FR_RADIUS_CODE_ACCESS_REQUEST].irt, <=, fr_time_delta_from_sec(15));
		FR_TIME_DELTA_BOUND_CHECK("Access-Request.max_rtx_time", inst->retry[FR_RADIUS_CODE_ACCESS_REQUEST].mrt, <=, fr_time_delta_from_sec(30));
		FR_INTEGER_BOUND_CHECK("Access-Request.max_rtx_count", inst->retry[FR_RADIUS_CODE_ACCESS_REQUEST].mrc, <=, 10);
		FR_TIME_DELTA_BOUND_CHECK("Access-Request.max_rtx_duration", inst->retry[FR_RADIUS_CODE_ACCESS_REQUEST].mrd, <=, fr_time_delta_from_sec(90));
	}

	/*
	 *	Note that RFC 5080 allows for Accounting-Request to have mrt=mrc=mrd = 0, which means
	 *	"retransmit forever".  We allow that when we originate packets over UDP or DTLS, with the
	 *	restriction that the server core will automatically free the request at request.timeout.
	 */
	if (inst->allowed[FR_RADIUS_CODE_ACCOUNTING_REQUEST]) {
		RESPONSE_WINDOW_FIX(FR_RADIUS_CODE_ACCOUNTING_REQUEST);

		FR_TIME_DELTA_BOUND_CHECK("Accounting-Request.initial_rtx_time", inst->retry[FR_RADIUS_CODE_ACCOUNTING_REQUEST].irt, >=, fr_time_delta_from_sec(1));

		FR_TIME_DELTA_BOUND_CHECK("Accounting-Request.initial_rtx_time", inst->retry[FR_RADIUS_CODE_ACCOUNTING_REQUEST].irt, <=, fr_time_delta_from_sec(5));
		FR_TIME_DELTA_BOUND_CHECK("Accounting-Request.max_rtx_time", inst->retry[FR_RADIUS_CODE_ACCOUNTING_REQUEST].mrt, <=, fr_time_delta_from_sec(30));
		FR_INTEGER_BOUND_CHECK("Accounting-Request.max_rtx_count", inst->retry[FR_RADIUS_CODE_ACCOUNTING_REQUEST].mrc, <=, 10);
		FR_TIME_DELTA_BOUND_CHECK("Accounting-Request.max_rtx_duration", inst->retry[FR_RADIUS_CODE_ACCOUNTING_REQUEST].mrd, <=, fr_time_delta_from_sec(30));
	}

	/*
	 *	CoA
	 */
	if (inst->allowed[FR_RADIUS_CODE_COA_REQUEST]) {
		RESPONSE_WINDOW_FIX(FR_RADIUS_CODE_COA_REQUEST);

		FR_TIME_DELTA_BOUND_CHECK("CoA-Request.initial_rtx_time", inst->retry[FR_RADIUS_CODE_COA_REQUEST].irt, >=, fr_time_delta_from_sec(1));
		FR_TIME_DELTA_BOUND_CHECK("CoA-Request.max_rtx_time", inst->retry[FR_RADIUS_CODE_COA_REQUEST].mrt, >=, fr_time_delta_from_sec(5));
		FR_INTEGER_BOUND_CHECK("CoA-Request.max_rtx_count", inst->retry[FR_RADIUS_CODE_COA_REQUEST].mrc, >=, 1);
		FR_TIME_DELTA_BOUND_CHECK("CoA-Request.max_rtx_duration", inst->retry[FR_RADIUS_CODE_COA_REQUEST].mrd, >=, fr_time_delta_from_sec(5));

		FR_TIME_DELTA_BOUND_CHECK("CoA-Request.initial_rtx_time", inst->retry[FR_RADIUS_CODE_COA_REQUEST].irt, <=, fr_time_delta_from_sec(5));
		FR_TIME_DELTA_BOUND_CHECK("CoA-Request.max_rtx_time", inst->retry[FR_RADIUS_CODE_COA_REQUEST].mrt, <=, fr_time_delta_from_sec(60));
		FR_INTEGER_BOUND_CHECK("CoA-Request.max_rtx_count", inst->retry[FR_RADIUS_CODE_COA_REQUEST].mrc, <=, 10);
		FR_TIME_DELTA_BOUND_CHECK("CoA-Request.max_rtx_duration", inst->retry[FR_RADIUS_CODE_COA_REQUEST].mrd, <=, fr_time_delta_from_sec(30));
	}

	/*
	 *	Disconnect
	 */
	if (inst->allowed[FR_RADIUS_CODE_DISCONNECT_REQUEST]) {
		RESPONSE_WINDOW_FIX(FR_RADIUS_CODE_DISCONNECT_REQUEST);

		FR_TIME_DELTA_BOUND_CHECK("Disconnect-Request.initial_rtx_time", inst->retry[FR_RADIUS_CODE_DISCONNECT_REQUEST].irt, >=, fr_time_delta_from_sec(1));
		FR_TIME_DELTA_BOUND_CHECK("Disconnect-Request.max_rtx_time", inst->retry[FR_RADIUS_CODE_DISCONNECT_REQUEST].mrt, >=, fr_time_delta_from_sec(5));
		FR_INTEGER_BOUND_CHECK("Disconnect-Request.max_rtx_count", inst->retry[FR_RADIUS_CODE_DISCONNECT_REQUEST].mrc, >=, 1);
		FR_TIME_DELTA_BOUND_CHECK("Disconnect-Request.max_rtx_duration", inst->retry[FR_RADIUS_CODE_DISCONNECT_REQUEST].mrd, >=, fr_time_delta_from_sec(5));

		FR_TIME_DELTA_BOUND_CHECK("Disconnect-Request.initial_rtx_time", inst->retry[FR_RADIUS_CODE_DISCONNECT_REQUEST].irt, <=, fr_time_delta_from_sec(5));
		FR_TIME_DELTA_BOUND_CHECK("Disconnect-Request.max_rtx_time", inst->retry[FR_RADIUS_CODE_DISCONNECT_REQUEST].mrt, <=, fr_time_delta_from_sec(30));
		FR_INTEGER_BOUND_CHECK("Disconnect-Request.max_rtx_count", inst->retry[FR_RADIUS_CODE_DISCONNECT_REQUEST].mrc, <=, 10);
		FR_TIME_DELTA_BOUND_CHECK("Disconnect-Request.max_rtx_duration", inst->retry[FR_RADIUS_CODE_DISCONNECT_REQUEST].mrd, <=, fr_time_delta_from_sec(30));
	}

	/*
	 *	Enforce a zombie_period of 1.5x mrd.  Otherwise, a long run of unanswered requests followed by
	 *	a single lost request will mark the connection as zombie.
	 */
	longest = fr_time_delta_wrap(0);

	for (i = 0; i < FR_RADIUS_CODE_MAX; i++) {
		if (!inst->allowed[i] || (i == FR_RADIUS_CODE_STATUS_SERVER)) continue;

		if (fr_time_delta_gt(inst->retry[i].mrd, longest)) longest = inst->retry[i].mrd;
	}
	longest = fr_time_delta_add(longest, fr_time_delta_wrap(fr_time_delta_unwrap(longest) >> 1));
	FR_TIME_DELTA_BOUND_CHECK("zombie_period", inst->zombie_period, >=, longest);

	/*
	 *	When we proxy, we don't retransmit. We do send dups if the NAS retransmits.	 
	 *	When we use a stream socket, we don't retransmit either.
	 *	In both cases we fail at `max_rtx_duration`.
	 *
	 *	This behavior is enforced at run-time by simply setting mrc=1 when the module starts up.
	 */
	if ((inst->mode == RLM_RADIUS_MODE_PROXY) || (inst->mode == RLM_RADIUS_MODE_XLAT_PROXY) ||
	    (inst->fd_config.socket_type == SOCK_STREAM)) {
		for (i = 0; i < FR_RADIUS_CODE_MAX; i++) {
			if (i == FR_RADIUS_CODE_STATUS_SERVER) continue;

			inst->retry[i].mrc = 1;
		}

		/*
		 *	Every proxied Accounting-Request has a timer.
		 */
		if (inst->allowed[FR_RADIUS_CODE_ACCOUNTING_REQUEST] &&
		    !fr_time_delta_ispos(inst->retry[FR_RADIUS_CODE_ACCOUNTING_REQUEST].mrd)) {
			cf_log_warn(conf, "Rewriting \"Accounting-Request.max_rtx_duration = 0\" to \"30\"");
			inst->retry[FR_RADIUS_CODE_ACCOUNTING_REQUEST].mrd = fr_time_delta_from_sec(30);
		}

	/*
	 *	A zero "max_rtx_duration" means that we retransmit forever.  fr_retry_init() ends the
	 *	retransmissions after one day.
	 */
	} else if (inst->allowed[FR_RADIUS_CODE_ACCOUNTING_REQUEST] &&
		   !fr_time_delta_ispos(inst->retry[FR_RADIUS_CODE_ACCOUNTING_REQUEST].mrd)) {
		inst->retry[FR_RADIUS_CODE_ACCOUNTING_REQUEST].mrc = 0;
	}

	return 0;
}

static int mod_bootstrap(module_inst_ctx_t const *mctx)
{
	xlat_t 		*xlat;
	rlm_radius_t const *inst = talloc_get_type_abort(mctx->mi->data, rlm_radius_t);

	switch (inst->mode) {
	case RLM_RADIUS_MODE_UNCONNECTED_REPLICATE:
		xlat = module_rlm_xlat_register(mctx->mi->boot, mctx, "sendto.ipaddr", xlat_radius_replicate, FR_TYPE_VOID);
		if (!xlat) return -1;
		xlat_func_args_set(xlat, xlat_radius_send_args);
		break;

	case RLM_RADIUS_MODE_XLAT_PROXY:
		xlat = module_rlm_xlat_register(mctx->mi->boot, mctx, "sendto.ipaddr", xlat_radius_client, FR_TYPE_UINT32);
		if (!xlat) return -1;
		xlat_func_args_set(xlat, xlat_radius_send_args);
		break;

	default:
		break;
	}

	return 0;
}


static int mod_detach(module_detach_ctx_t const *mctx)
{
	rlm_radius_t *inst = talloc_get_type_abort(mctx->mi->data, rlm_radius_t);

	talloc_free(inst->received_message_authenticator);
	return 0;
}

static int mod_load(void)
{
	if (fr_radius_global_init() < 0) {
		PERROR("Failed initialising protocol library");
		return -1;
	}
	return 0;
}

static void mod_unload(void)
{
	fr_radius_global_free();
}

/*
 *	The module name should be the only globally exported symbol.
 *	That is, everything else should be 'static'.
 *
 *	If the module needs to temporarily modify it's instantiation
 *	data, the type should be changed to MODULE_TYPE_THREAD_UNSAFE.
 *	The server will then take care of ensuring that the module
 *	is single-threaded.
 */
extern module_rlm_t rlm_radius;
module_rlm_t rlm_radius = {
	.common = {
		.magic		= MODULE_MAGIC_INIT,
		.name		= "radius",
		.inst_size	= sizeof(rlm_radius_t),
		.config		= module_config,
		.dict		= &dict_radius,

		.onload		= mod_load,
		.unload		= mod_unload,

		.bootstrap	= mod_bootstrap,
		.instantiate	= mod_instantiate,
		.detach		= mod_detach,

		.thread_inst_size	= sizeof(bio_thread_t),
		.thread_inst_type	= "bio_thread_t",
		.thread_instantiate 	= mod_thread_instantiate,
		.thread_detach		= mod_thread_detach,
	},
	.method_group = {
		.bindings = (module_method_binding_t[]){
			{ .section = SECTION_NAME(CF_IDENT_ANY, CF_IDENT_ANY), .method = mod_process },
			MODULE_BINDING_TERMINATOR
		},
	}
};
