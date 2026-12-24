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
 * @file protocols/radius/base.c
 * @brief Functions to send/receive radius packets.
 *
 * @copyright 2000-2003,2006 The FreeRADIUS server project
 */
RCSID("$Id$")

#include <fcntl.h>
#include <ctype.h>

#include "attrs.h"
#include "radius.h"

#include <freeradius-devel/io/pair.h>
#include <freeradius-devel/util/md5.h>
#include <freeradius-devel/util/net.h>
#include <freeradius-devel/util/proto.h>
#include <freeradius-devel/util/udp.h>
#include <freeradius-devel/protocol/radius/freeradius.internal.h>

static uint32_t instance_count = 0;
static bool	instantiated = false;

fr_dict_t const *dict_freeradius;
fr_dict_t const *dict_radius;

extern fr_dict_autoload_t libfreeradius_radius_dict[];
fr_dict_autoload_t libfreeradius_radius_dict[] = {
	{ .out = &dict_freeradius, .proto = "freeradius" },
	{ .out = &dict_radius, .proto = "radius" },

	DICT_AUTOLOAD_TERMINATOR
};

fr_dict_attr_t const *attr_packet_type;
fr_dict_attr_t const *attr_packet_authentication_vector;
fr_dict_attr_t const *attr_packet_token;
fr_dict_attr_t const *attr_packet_reserved;
fr_dict_attr_t const *attr_chap_challenge;
fr_dict_attr_t const *attr_chargeable_user_identity;
fr_dict_attr_t const *attr_eap_message;
fr_dict_attr_t const *attr_message_authenticator;
fr_dict_attr_t const *attr_state;
fr_dict_attr_t const *attr_vendor_specific;
fr_dict_attr_t const *attr_nas_filter_rule;

extern fr_dict_attr_autoload_t libfreeradius_radius_dict_attr[];
fr_dict_attr_autoload_t libfreeradius_radius_dict_attr[] = {
	{ .out = &attr_packet_type, .name = "Packet-Type", .type = FR_TYPE_UINT32, .dict = &dict_radius },
	{ .out = &attr_packet_authentication_vector, .name = "Packet-Authentication-Vector", .type = FR_TYPE_OCTETS, .dict = &dict_radius },
	{ .out = &attr_packet_token, .name = "Packet-Token", .type = FR_TYPE_UINT32, .dict = &dict_radius },
	{ .out = &attr_packet_reserved, .name = "Packet-Reserved", .type = FR_TYPE_OCTETS, .dict = &dict_radius },
	{ .out = &attr_chap_challenge, .name = "CHAP-Challenge", .type = FR_TYPE_OCTETS, .dict = &dict_radius },
	{ .out = &attr_chargeable_user_identity, .name = "Chargeable-User-Identity", .type = FR_TYPE_OCTETS, .dict = &dict_radius },

	{ .out = &attr_eap_message, .name = "EAP-Message", .type = FR_TYPE_OCTETS, .dict = &dict_radius },
	{ .out = &attr_message_authenticator, .name = "Message-Authenticator", .type = FR_TYPE_OCTETS, .dict = &dict_radius },
	{ .out = &attr_state, .name = "State", .type = FR_TYPE_OCTETS, .dict = &dict_radius },
	{ .out = &attr_vendor_specific, .name = "Vendor-Specific", .type = FR_TYPE_VSA, .dict = &dict_radius },
	{ .out = &attr_nas_filter_rule, .name = "NAS-Filter-Rule", .type = FR_TYPE_STRING, .dict = &dict_radius },

	DICT_AUTOLOAD_TERMINATOR
};

/*
 *	Some messages get printed out only in debugging mode.
 */
#define FR_DEBUG_STRERROR_PRINTF		if (fr_debug_lvl) fr_strerror_printf
#define FR_DEBUG_STRERROR_PRINTF_PUSH		if (fr_debug_lvl) fr_strerror_printf_push

fr_table_num_sorted_t const fr_radius_require_ma_table[] = {
	{ L("auto"),		FR_RADIUS_REQUIRE_MA_AUTO		},
	{ L("false"),		FR_RADIUS_REQUIRE_MA_NO			},
	{ L("no"),		FR_RADIUS_REQUIRE_MA_NO			},
	{ L("true"),		FR_RADIUS_REQUIRE_MA_YES		},
	{ L("yes"),		FR_RADIUS_REQUIRE_MA_YES		},
};
size_t fr_radius_require_ma_table_len = NUM_ELEMENTS(fr_radius_require_ma_table);

fr_table_num_sorted_t const fr_radius_limit_proxy_state_table[] = {
	{ L("auto"),		FR_RADIUS_LIMIT_PROXY_STATE_AUTO	},
	{ L("false"),		FR_RADIUS_LIMIT_PROXY_STATE_NO		},
	{ L("no"),		FR_RADIUS_LIMIT_PROXY_STATE_NO		},
	{ L("true"),		FR_RADIUS_LIMIT_PROXY_STATE_YES		},
	{ L("yes"),		FR_RADIUS_LIMIT_PROXY_STATE_YES		},
};
size_t fr_radius_limit_proxy_state_table_len = NUM_ELEMENTS(fr_radius_limit_proxy_state_table);

fr_table_num_sorted_t const fr_radius_request_name_table[] = {
	{ L("acct"),		FR_RADIUS_CODE_ACCOUNTING_REQUEST	},
	{ L("auth"),		FR_RADIUS_CODE_ACCESS_REQUEST		},
	{ L("auto"),		FR_RADIUS_CODE_UNDEFINED		},
	{ L("challenge"),	FR_RADIUS_CODE_ACCESS_CHALLENGE		},
	{ L("coa"),		FR_RADIUS_CODE_COA_REQUEST		},
	{ L("disconnect"),	FR_RADIUS_CODE_DISCONNECT_REQUEST	},
	{ L("status"),		FR_RADIUS_CODE_STATUS_SERVER		}
};
size_t fr_radius_request_name_table_len = NUM_ELEMENTS(fr_radius_request_name_table);

char const *fr_radius_packet_name[FR_RADIUS_CODE_MAX] = {
	"",					//!< 0
	"Access-Request",
	"Access-Accept",
	"Access-Reject",
	"Accounting-Request",
	"Accounting-Response",
	"Accounting-Status",
	"Password-Request",
	"Password-Accept",
	"Password-Reject",
	"Accounting-Message",			//!< 10
	"Access-Challenge",
	"Status-Server",
	"Status-Client",
	"14",
	"15",
	"16",
	"17",
	"18",
	"19",
	"20",					//!< 20
	"Resource-Free-Request",
	"Resource-Free-Response",
	"Resource-Query-Request",
	"Resource-Query-Response",
	"Alternate-Resource-Reclaim-Request",
	"NAS-Reboot-Request",
	"NAS-Reboot-Response",
	"28",
	"Next-Passcode",
	"New-Pin",				//!< 30
	"Terminate-Session",
	"Password-Expired",
	"Event-Request",
	"Event-Response",
	"35",
	"36",
	"37",
	"38",
	"39",
	"Disconnect-Request",			//!< 40
	"Disconnect-ACK",
	"Disconnect-NAK",
	"CoA-Request",
	"CoA-ACK",
	"CoA-NAK",
	"46",
	"47",
	"48",
	"49",
	"IP-Address-Allocate",			//!< 50
	"IP-Address-Release",
	"Protocol-Error",
};


/** If we get a reply, the request must come from one of a small
 * number of packet types.
 *
 * Values:
 *
 * 0 - not allowed.
 * FR_RADIUS_ALLOWED_REQUEST - the packet is a request
 * 1..MAX - it's a reply, and the value is the associated request.
 */
const fr_radius_packet_code_t allowed_packets[FR_RADIUS_CODE_MAX] = {
	[FR_RADIUS_CODE_ACCESS_REQUEST]		= FR_RADIUS_ALLOWED_REQUEST,
	[FR_RADIUS_CODE_ACCESS_ACCEPT]		= FR_RADIUS_CODE_ACCESS_REQUEST,
	[FR_RADIUS_CODE_ACCESS_CHALLENGE]	= FR_RADIUS_CODE_ACCESS_REQUEST,
	[FR_RADIUS_CODE_ACCESS_REJECT]		= FR_RADIUS_CODE_ACCESS_REQUEST,

	[FR_RADIUS_CODE_ACCOUNTING_REQUEST]	= FR_RADIUS_ALLOWED_REQUEST,
	[FR_RADIUS_CODE_ACCOUNTING_RESPONSE]	= FR_RADIUS_CODE_ACCOUNTING_REQUEST,

	[FR_RADIUS_CODE_STATUS_SERVER]		= FR_RADIUS_ALLOWED_REQUEST,

	[FR_RADIUS_CODE_COA_REQUEST]		= FR_RADIUS_ALLOWED_REQUEST,
	[FR_RADIUS_CODE_COA_ACK]		= FR_RADIUS_CODE_COA_REQUEST,
	[FR_RADIUS_CODE_COA_NAK]		= FR_RADIUS_CODE_COA_REQUEST,

	[FR_RADIUS_CODE_DISCONNECT_REQUEST]	= FR_RADIUS_ALLOWED_REQUEST,
	[FR_RADIUS_CODE_DISCONNECT_ACK]		= FR_RADIUS_CODE_DISCONNECT_REQUEST,
	[FR_RADIUS_CODE_DISCONNECT_NAK]		= FR_RADIUS_CODE_DISCONNECT_REQUEST,

	[FR_RADIUS_CODE_PROTOCOL_ERROR]		= FR_RADIUS_CODE_PROTOCOL_ERROR,	/* Any */
};

FR_DICT_ATTR_FLAG_FUNC(fr_radius_attr_flags_t, abinary)
FR_DICT_ATTR_FLAG_FUNC(fr_radius_attr_flags_t, concat)

static int dict_flag_encrypt(fr_dict_attr_t **da_p, char const *value, UNUSED fr_dict_flag_parser_rule_t const *rules)
{
	static fr_table_num_sorted_t const encrypted[] = {
		{ L("Ascend-Secret"),	RADIUS_FLAG_ENCRYPT_ASCEND_SECRET },
		{ L("Tunnel-Password"),	RADIUS_FLAG_ENCRYPT_TUNNEL_PASSWORD },
		{ L("User-Password"),	RADIUS_FLAG_ENCRYPT_USER_PASSWORD}
	};
	static size_t encrypted_len = NUM_ELEMENTS(encrypted);

	fr_radius_attr_flags_encrypt_t encrypt;
	fr_radius_attr_flags_t *flags = fr_dict_attr_ext(*da_p, FR_DICT_ATTR_EXT_PROTOCOL_SPECIFIC);

	encrypt = fr_table_value_by_str(encrypted, value, RADIUS_FLAG_ENCRYPT_INVALID);
	if (encrypt == RADIUS_FLAG_ENCRYPT_INVALID) {
		fr_strerror_printf("Unknown encryption type '%s'", value);
		return -1;
	}

	flags->encrypt = encrypt;

	return 0;
}

FR_DICT_ATTR_FLAG_FUNC(fr_radius_attr_flags_t, extended)
FR_DICT_ATTR_FLAG_FUNC(fr_radius_attr_flags_t, has_tag)
FR_DICT_ATTR_FLAG_FUNC(fr_radius_attr_flags_t, long_extended)

static fr_dict_flag_parser_t const radius_flags[] = {
	{ L("abinary"),			{ .func = dict_flag_abinary } },
	{ L("concat"),			{ .func = dict_flag_concat } },
	{ L("encrypt"),			{ .func = dict_flag_encrypt, .needs_value = true } },
	{ L("extended"),		{ .func = dict_flag_extended } },
	{ L("has_tag"),			{ .func = dict_flag_has_tag } },
	{ L("long_extended"),		{ .func = dict_flag_long_extended } }
};

int fr_radius_allow_reply(fr_radius_packet_code_t code, bool allowed[static FR_RADIUS_CODE_MAX])
{
	int i;

	if ((code == FR_RADIUS_CODE_UNDEFINED) || (code >= FR_RADIUS_CODE_MAX)) return -1;

	for (i = 1; i < FR_RADIUS_CODE_MAX; i++) {
		allowed[i] |= (allowed_packets[i] == code);
	}

	return 0;
}

/**  Do Ascend-Send / Recv-Secret calculation.
 *
 * The secret is hidden by xoring with a MD5 digest created from
 * the RADIUS shared secret and the authentication vector.
 * We put them into MD5 in the reverse order from that used when
 * encrypting passwords to RADIUS.
 */
ssize_t fr_radius_ascend_secret(fr_dbuff_t *dbuff, uint8_t const *in, size_t inlen,
				char const *secret, size_t secret_len, uint8_t const *vector)
{
	fr_md5_ctx_t		*md5_ctx;
	size_t			i;
	uint8_t			digest[MD5_DIGEST_LENGTH];
	fr_dbuff_t		work_dbuff = FR_DBUFF(dbuff);

	FR_DBUFF_EXTEND_LOWAT_OR_RETURN(&work_dbuff, sizeof(digest));

	md5_ctx = fr_md5_ctx_alloc_from_list();
	fr_md5_update(md5_ctx, vector, RADIUS_AUTH_VECTOR_LENGTH);
	fr_md5_update(md5_ctx, (uint8_t const *) secret, secret_len);
	fr_md5_final(digest, md5_ctx);
	fr_md5_ctx_free_from_list(&md5_ctx);

	if (inlen > sizeof(digest)) inlen = sizeof(digest);
	for (i = 0; i < inlen; i++) digest[i] ^= in[i];

	fr_dbuff_in_memcpy(&work_dbuff, digest, sizeof(digest));

	return fr_dbuff_set(dbuff, &work_dbuff);
}

/** Basic validation of RADIUS packet header
 *
 * @note fr_strerror errors are only available if fr_debug_lvl > 0. This is to reduce CPU time
 *	consumed when discarding malformed packet.
 *
 * @param[in] sockfd we're reading from.
 * @param[out] src_ipaddr of the packet.
 * @param[out] src_port of the packet.
 * @param[out] code Pointer to where to write the packet code.
 * @return
 *	- -1 on failure.
 *	- 1 on decode error.
 *	- >= RADIUS_HEADER_LENGTH on success. This is the packet length as specified in the header.
 */
ssize_t fr_radius_recv_header(int sockfd, fr_ipaddr_t *src_ipaddr, uint16_t *src_port, unsigned int *code)
{
	ssize_t			data_len, packet_len;
	uint8_t			header[4];

	data_len = udp_recv_peek(sockfd, header, sizeof(header), UDP_FLAGS_PEEK, src_ipaddr, src_port);
	if (data_len < 0) {
		if ((errno == EAGAIN) || (errno == EINTR)) return 0;
		return -1;
	}

	/*
	 *	Too little data is available, discard the packet.
	 */
	if (data_len < 4) {
		char buffer[INET6_ADDRSTRLEN];

		FR_DEBUG_STRERROR_PRINTF("Expected at least 4 bytes of header data, got %zd bytes", data_len);
invalid:
		FR_DEBUG_STRERROR_PRINTF_PUSH("Invalid data from %s",
					      inet_ntop(src_ipaddr->af, &src_ipaddr->addr, buffer, sizeof(buffer)));
		(void) udp_recv_discard(sockfd);

		return 0;
	}

	/*
	 *	See how long the packet says it is.
	 */
	packet_len = (header[2] * 256) + header[3];

	/*
	 *	The length in the packet says it's less than
	 *	a RADIUS header length: discard it.
	 */
	if (packet_len < RADIUS_HEADER_LENGTH) {
		FR_DEBUG_STRERROR_PRINTF("Expected at least " STRINGIFY(RADIUS_HEADER_LENGTH)  " bytes of packet "
					 "data, got %zd bytes", packet_len);
		goto invalid;
	}

	/*
	 *	Enforce RFC requirements, for sanity.
	 *	Anything after 4k will be discarded.
	 */
	if (packet_len > MAX_PACKET_LEN) {
		FR_DEBUG_STRERROR_PRINTF("Length field value too large, expected maximum of "
					 STRINGIFY(MAX_PACKET_LEN) " bytes, got %zd bytes", packet_len);
		goto invalid;
	}

	*code = header[0];

	/*
	 *	The packet says it's this long, but the actual UDP
	 *	size could still be smaller.
	 */
	return packet_len;
}

/** Sign a previously encoded packet
 *
 * Calculates the request/response authenticator for packets which need it, and fills
 * in the message-authenticator value if the attribute is present in the encoded packet.
 *
 * @param[in,out] packet	(request or response).
 * @param[in] vector		original packet vector to use
 * @param[in] secret		to sign the packet with.
 * @param[in] secret_len	The length of the secret.
 * @return
 *	- <0 on error
 *	- 0 on success
 */
int fr_radius_sign(uint8_t *packet, uint8_t const *vector,
		   uint8_t const *secret, size_t secret_len)
{
	uint8_t		*msg, *end;
	size_t		packet_len = fr_nbo_to_uint16(packet + 2);

	/*
	 *	No real limit on secret length, this is just
	 *	to catch uninitialised fields.
	 */
	if (!fr_cond_assert(secret_len <= UINT16_MAX)) {
		fr_strerror_printf("Secret is too long.  Expected <= %u, got %zu",
				   (unsigned int) UINT16_MAX, secret_len);
		return -1;
	}

	if (packet_len < RADIUS_HEADER_LENGTH) {
		fr_strerror_const("Packet must be encoded before calling fr_radius_sign()");
		return -1;
	}

	/*
	 *	Find Message-Authenticator.  Its value has to be
	 *	calculated before we calculate the Request
	 *	Authenticator or the Response Authenticator.
	 */
	msg = packet + RADIUS_HEADER_LENGTH;
	end = packet + packet_len;

	while (msg < end) {
		if ((end - msg) < 2) goto invalid_attribute;

		if (msg[0] != FR_MESSAGE_AUTHENTICATOR) {
			if (msg[1] < 2) goto invalid_attribute;

			if ((msg + msg[1]) > end) {
			invalid_attribute:
				fr_strerror_printf("Invalid attribute at offset %zd", msg - packet);
				return -1;
			}
			msg += msg[1];
			continue;
		}

		if (msg[1] < 18) {
			fr_strerror_const("Message-Authenticator is too small");
			return -1;
		}

		switch (packet[0]) {
		case FR_RADIUS_CODE_ACCOUNTING_REQUEST:
		case FR_RADIUS_CODE_DISCONNECT_REQUEST:
		case FR_RADIUS_CODE_COA_REQUEST:
			memset(packet + 4, 0, RADIUS_AUTH_VECTOR_LENGTH);
			break;

		case FR_RADIUS_CODE_ACCESS_ACCEPT:
		case FR_RADIUS_CODE_ACCESS_REJECT:
		case FR_RADIUS_CODE_ACCESS_CHALLENGE:
		case FR_RADIUS_CODE_ACCOUNTING_RESPONSE:
		case FR_RADIUS_CODE_DISCONNECT_ACK:
		case FR_RADIUS_CODE_DISCONNECT_NAK:
		case FR_RADIUS_CODE_COA_ACK:
		case FR_RADIUS_CODE_COA_NAK:
		case FR_RADIUS_CODE_PROTOCOL_ERROR:
			if (!vector) goto need_original;
			memcpy(packet + 4, vector, RADIUS_AUTH_VECTOR_LENGTH);
			break;

		case FR_RADIUS_CODE_ACCESS_REQUEST:
		case FR_RADIUS_CODE_STATUS_SERVER:
			/* packet + 4 MUST be the Request Authenticator filled with random data */
			break;

		default:
			goto bad_packet;
		}

		/*
		 *	Force Message-Authenticator to be zero,
		 *	calculate the HMAC, and put it into the
		 *	Message-Authenticator attribute.
		 */
		memset(msg + 2, 0, RADIUS_AUTH_VECTOR_LENGTH);
		fr_hmac_md5(msg + 2, packet, packet_len, secret, secret_len);
		break;
	}

	/*
	 *	Initialize the request authenticator.
	 */
	switch (packet[0]) {
	case FR_RADIUS_CODE_ACCOUNTING_REQUEST:
	case FR_RADIUS_CODE_DISCONNECT_REQUEST:
	case FR_RADIUS_CODE_COA_REQUEST:
		memset(packet + 4, 0, RADIUS_AUTH_VECTOR_LENGTH);
		break;

	case FR_RADIUS_CODE_ACCESS_ACCEPT:
	case FR_RADIUS_CODE_ACCESS_REJECT:
	case FR_RADIUS_CODE_ACCESS_CHALLENGE:
	case FR_RADIUS_CODE_ACCOUNTING_RESPONSE:
	case FR_RADIUS_CODE_DISCONNECT_ACK:
	case FR_RADIUS_CODE_DISCONNECT_NAK:
	case FR_RADIUS_CODE_COA_ACK:
	case FR_RADIUS_CODE_COA_NAK:
	case FR_RADIUS_CODE_PROTOCOL_ERROR:
		if (!vector) {
		need_original:
			fr_strerror_const("Cannot sign response packet without a request packet");
			return -1;
		}
		memcpy(packet + 4, vector, RADIUS_AUTH_VECTOR_LENGTH);
		break;

		/*
		 *	The Request Authenticator is random numbers.
		 *	We don't need to sign anything else, so
		 *	return.
		 */
	case FR_RADIUS_CODE_ACCESS_REQUEST:
	case FR_RADIUS_CODE_STATUS_SERVER:
		return 0;

	default:
	bad_packet:
		fr_strerror_printf("Cannot sign unknown packet code %u", packet[0]);
		return -1;
	}

	/*
	 *	Request / Response Authenticator = MD5(packet + secret)
	 */
	{
		fr_md5_ctx_t	*md5_ctx;

		md5_ctx = fr_md5_ctx_alloc_from_list();
		fr_md5_update(md5_ctx, packet, packet_len);
		fr_md5_update(md5_ctx, secret, secret_len);
		fr_md5_final(packet + 4, md5_ctx);
		fr_md5_ctx_free_from_list(&md5_ctx);
	}

	return 0;
}

char const *fr_radius_decode_fail_reason[FR_RADIUS_FAIL_MAX + 1] = {
	[FR_RADIUS_FAIL_NONE] = "none",
	[FR_RADIUS_FAIL_MIN_LENGTH_PACKET] = "packet is smaller than the minimum packet length",
	[FR_RADIUS_FAIL_MAX_LENGTH_PACKET] = "packet is larger than the maximum packet length",
	[FR_RADIUS_FAIL_MIN_LENGTH_FIELD] = "header 'length' field has a value smaller than the minimum packet length",
	[FR_RADIUS_FAIL_MIN_LENGTH_MISMATCH] = "header 'length' field has a value larger than the received data",
	[FR_RADIUS_FAIL_UNKNOWN_PACKET_CODE] = "unknown packet code",
	[FR_RADIUS_FAIL_UNEXPECTED_REQUEST_CODE] = "unexpected request code",
	[FR_RADIUS_FAIL_UNEXPECTED_RESPONSE_CODE] = "unexpected response code",
	[FR_RADIUS_FAIL_TOO_MANY_ATTRIBUTES] = "packet contains too many attributes",

	[FR_RADIUS_FAIL_INVALID_ATTRIBUTE] = "attribute number 0 is invalid",

	[FR_RADIUS_FAIL_HEADER_OVERFLOW] = "attribute header overflows the packet",
	[FR_RADIUS_FAIL_ATTRIBUTE_TOO_SHORT] = "attribute 'length' field contains invalid value",
	[FR_RADIUS_FAIL_ATTRIBUTE_OVERFLOW] = "attribute 'length' field overflows the packet",
	[FR_RADIUS_FAIL_ATTRIBUTE_DECODE] = "unable to decode attributes",

	[FR_RADIUS_FAIL_MA_INVALID_LENGTH] = "Message-Authenticator has invalid length",
	[FR_RADIUS_FAIL_MA_MISSING] = "Message-Authenticator is required for this packet, but it is missing",
	[FR_RADIUS_FAIL_MA_INVALID] = "Message-Authenticator fails verification. shared secret is incorrect",
	[FR_RADIUS_FAIL_MA_TOO_MANY] = "More than one Message-Authenticator in a packet is invalid",
	[FR_RADIUS_FAIL_PROXY_STATE_MISSING_MA] = "The packet contains Proxy-State, but no Message-Authenticator",

	[FR_RADIUS_FAIL_VERIFY] = "packet fails verification, shared secret is incorrect",
	[FR_RADIUS_FAIL_NO_MATCHING_REQUEST] = "did not find request which matched response",
	[FR_RADIUS_FAIL_IO_ERROR] = "IO error",
	[FR_RADIUS_FAIL_MAX] = "???",
};

/** See if the data pointed to by PTR is a valid RADIUS packet.
 *
 * @param[in] packet		to check.
 * @param[in,out] packet_len_p	The size of the packet data, or 0 for "fatal error"
 * @param[in] max_attributes	to allow in the packet.  0 means no limit.
 * @param[in] require_message_authenticator	whether we require Message-Authenticator.  Applies only
 *				to Access-Request, Access-Accept, Access-Reject, Access-Challenge, and
 *				Protocol-Error.  Because this function does not know the code of the request,
 *				it also applies the flag to an Access-Accept, Access-Reject, or
 *				Access-Challenge which answers a Status-Server, and to a Protocol-Error which
 *				answers any request.  fr_radius_decode() applies the exact rule.
 * @param[in] radius_1_1	true if for `radius/1.1` transport.
 * @param[in] reason		if not NULL, will have the failure reason written to where it points.
 * @return
 *	- True on success.
 *	- False on failure.
 */
bool fr_radius_ok(uint8_t const *packet, size_t *packet_len_p,
		  uint32_t max_attributes, bool require_message_authenticator, bool radius_1_1,
		  fr_radius_decode_fail_t *reason)
{
	uint8_t	const		*attr, *end;
	size_t			totallen;
	bool			seen_ma = false;
	uint32_t		num_attributes;
	fr_radius_decode_fail_t failure = FR_RADIUS_FAIL_NONE;
	size_t			packet_len = *packet_len_p;

	*packet_len_p = 0;	/* also signals a fatal error */

	if (radius_1_1) require_message_authenticator = false;

	/*
	 *	Check for packets smaller than the packet header.
	 *
	 *	RFC 2865, Section 3., subsection 'length' says:
	 *
	 *	"The minimum length is 20 ..."
	 */
	if (packet_len < RADIUS_HEADER_LENGTH) {
		failure = FR_RADIUS_FAIL_MIN_LENGTH_PACKET;
		goto finish;
	}

	/*
	 *	Check for packets with mismatched size.
	 *	i.e. We've received 128 bytes, and the packet header
	 *	says it's 256 bytes long.
	 */
	totallen = fr_nbo_to_uint16(packet + 2);

	/*
	 *	Repeat the length checks.  This time, instead of
	 *	looking at the data we received, look at the value
	 *	of the 'length' field inside of the packet.
	 *
	 *	Check for packets smaller than the packet header.
	 *
	 *	RFC 2865, Section 3., subsection 'length' says:
	 *
	 *	"The minimum length is 20 ..."
	 */
	if (totallen < RADIUS_HEADER_LENGTH) {
		failure = FR_RADIUS_FAIL_MIN_LENGTH_FIELD;
		goto finish;
	}

	/*
	 *	And again, for the value of the 'length' field.
	 *
	 *	RFC 2865, Section 3., subsection 'length' says:
	 *
	 *	" ... and maximum length is 4096."
	 *
	 *	HOWEVER.  This requirement is for the network layer.
	 *	If the code gets here, we assume that a well-formed
	 *	packet is an OK packet.
	 *
	 *	We allow both the UDP data length, and the RADIUS
	 *	"length" field to contain up to 64K of data.
	 */

	/*
	 *	RFC 2865, Section 3., subsection 'length' says:
	 *
	 *	"If the packet is shorter than the Length field
	 *	indicates, it MUST be silently discarded."
	 *
	 *	i.e. No response to the NAS.
	 */
	if (totallen > packet_len) {
		failure = FR_RADIUS_FAIL_MIN_LENGTH_MISMATCH;
		*packet_len_p = totallen;
		goto finish;
	}

	/*
	 *	RFC 2865, Section 3., subsection 'length' says:
	 *
	 *	"Octets outside the range of the Length field MUST be
	 *	treated as padding and ignored on reception."
	 */
	*packet_len_p = packet_len = totallen;

	/*
	 *	Code of 0 is not understood.
	 *	Code of 16 or greater is not understood.
	 */
	if ((packet[0] == 0) ||
	    (packet[0] >= FR_RADIUS_CODE_MAX)) {
		failure = FR_RADIUS_FAIL_UNKNOWN_PACKET_CODE;
		goto finish;
	}

	switch (packet[0]) {
		/*
		 *	Message-Authenticator is required in Status-Server
		 *	packets, otherwise they can be trivially forged.
		 */
	case FR_RADIUS_CODE_STATUS_SERVER:
		require_message_authenticator = !radius_1_1;
		break;

		/*
		 *	Message-Authenticator may or may not be
		 *	required for Access-* packets.
		 */
	case FR_RADIUS_CODE_ACCESS_REQUEST:
	case FR_RADIUS_CODE_ACCESS_ACCEPT:
	case FR_RADIUS_CODE_ACCESS_CHALLENGE:
	case FR_RADIUS_CODE_ACCESS_REJECT:
	case FR_RADIUS_CODE_PROTOCOL_ERROR:
		break;

		/*
		 *	The BlastRADIUS mitigations are only applied to Access-* packets and Protocol-Error.
		 */
	case FR_RADIUS_CODE_ACCOUNTING_REQUEST:
	case FR_RADIUS_CODE_ACCOUNTING_RESPONSE:

	case FR_RADIUS_CODE_COA_REQUEST:
	case FR_RADIUS_CODE_COA_ACK:
	case FR_RADIUS_CODE_COA_NAK:

	case FR_RADIUS_CODE_DISCONNECT_REQUEST:
	case FR_RADIUS_CODE_DISCONNECT_ACK:
	case FR_RADIUS_CODE_DISCONNECT_NAK:
		require_message_authenticator = false;
		break;

		/*
		 *	All other packet codes are not handled by the encoder, so we reject them.
		 */
	default:
		failure = FR_RADIUS_FAIL_UNKNOWN_PACKET_CODE;
		goto finish;
	}

	/*
	 *	Walk through the packet's attributes, ensuring that
	 *	they add up EXACTLY to the size of the packet.
	 *
	 *	If they don't, then the attributes either under-fill
	 *	or over-fill the packet.  Any parsing of the packet
	 *	is impossible, and will result in unknown side effects.
	 *
	 *	This would ONLY happen with buggy RADIUS implementations,
	 *	or with an intentional attack.  Either way, we do NOT want
	 *	to be vulnerable to this problem.
	 */
	attr = packet + RADIUS_HEADER_LENGTH;
	end = packet + packet_len;
	num_attributes = 0;

	while (attr < end) {
		/*
		 *	We need at least 2 bytes to check the
		 *	attribute header.
		 */
		if ((end - attr) < 2) {
			failure = FR_RADIUS_FAIL_HEADER_OVERFLOW;
			goto fatal;
		}

		/*
		 *	Attribute number zero is NOT defined.
		 */
		if (attr[0] == 0) {
			failure = FR_RADIUS_FAIL_INVALID_ATTRIBUTE;
			goto fatal;
		}

		/*
		 *	Attributes are at LEAST as long as the ID & length
		 *	fields.  Anything shorter is an invalid attribute.
		 */
		if (attr[1] < 2) {
			failure = FR_RADIUS_FAIL_ATTRIBUTE_TOO_SHORT;
			goto fatal;
		}

		/*
		 *	If there are fewer bytes in the packet than in the
		 *	attribute, it's a bad packet.
		 */
		if ((attr + attr[1]) > end) {
			failure = FR_RADIUS_FAIL_ATTRIBUTE_OVERFLOW;
			goto fatal;
		}

		/*
		 *	Sanity check the attributes for length.
		 */
		switch (attr[0]) {
		default:	/* don't do anything by default */
			break;

			/*
			 *	If there's an EAP-Message, we require
			 *	a Message-Authenticator.
			 */
		case FR_EAP_MESSAGE:
			require_message_authenticator = !radius_1_1;
			break;

		case FR_MESSAGE_AUTHENTICATOR:
			/*
			 *	Message-Authenticator is just a normal attribute in RADIUS/1.1
			 *
			 *	@todo - Add an `unlang` policy which checks for this case and complains.
			 */
			if (radius_1_1) break;

			if (attr[1] != 2 + RADIUS_AUTH_VECTOR_LENGTH) {
				failure = FR_RADIUS_FAIL_MA_INVALID_LENGTH;
				*packet_len_p = 0;
				goto finish;
			}

			/*
			 *	Can't have two of them.
			 */
			if (seen_ma) {
				failure = FR_RADIUS_FAIL_MA_TOO_MANY;
				*packet_len_p = 0;
				goto finish;
			}

			seen_ma = true;
			break;
		}

		attr += attr[1];
		num_attributes++;	/* seen one more attribute */

		/*
		 *	If we're configured to look for a maximum number of
		 *	attributes, and we've seen more than that maximum,
		 *	then throw the packet away, as a possible DoS.
		 */
		if (max_attributes && (num_attributes > max_attributes)) {
			failure = FR_RADIUS_FAIL_TOO_MANY_ATTRIBUTES;
			/* don't set *packet_len_p=0, we just discard _this_ packet */
			goto finish;
		}
	}

	/*
	 * 	http://www.freeradius.org/rfc/rfc2869.html#EAP-Message
	 *
	 *	A packet with an EAP-Message attribute MUST also have
	 *	a Message-Authenticator attribute.
	 *
	 *	A Message-Authenticator all by itself is OK, though.
	 *
	 *	Similarly, Status-Server packets MUST contain
	 *	Message-Authenticator attributes.
	 */
	if (require_message_authenticator && !seen_ma) {
		failure = FR_RADIUS_FAIL_MA_MISSING;
fatal:
		*packet_len_p = 0;
		goto finish;
	}

finish:

	if (reason) *reason = failure;

	return (failure == FR_RADIUS_FAIL_NONE);
}

/** Verify the signature of a request / response packet
 *
 *  This function does its work by calling fr_radius_sign(), and then comparing the signature in the packet
 *  with the one we calculated.  If they differ, there's a problem.
 *
 *  @note - We rely on the security of the shared secret for UDP and TCP transport.  For TLS transport, we
 *  rely on TLS to make the RADIUS packets both secure and private.
 *
 *  @note - The BlastRADIUS mitigations require that "require_message_authenticator" and "limit_proxy_state"
 *  are used only for Access-Request packets.  These mitigations MUST NOT be used for any any other packet
 *  codes.
 *
 *  The caller should have called fr_radius_packet_ok() to see if the packet is well-formed, at least for the
 *  base RFC attributes.
 *
 * @param[in] packet				the raw RADIUS packet (request or response)
 * @param[in] vector				the original packet vector
 * @param[in] secret				the shared secret
 * @param[in] secret_len			the length of the secret
 * @param[in] require_message_authenticator	whether we require Message-Authenticator.
 * @param[in] limit_proxy_state			whether we allow Proxy-State without Message-Authenticator.
 * @return
 *	< <0 on error (negative fr_radius_decode_fail_t)
 *	- 0 on success.
 */
int fr_radius_verify(uint8_t *packet, uint8_t const *vector,
		     uint8_t const *secret, size_t secret_len,
		     bool require_message_authenticator, bool limit_proxy_state)
{
	bool		found_message_authenticator = false;
	bool		found_proxy_state = false;
	int		rcode;
	int		code;
	uint8_t		*attr, *msg, *end;
	size_t		packet_len = fr_nbo_to_uint16(packet + 2);
	uint8_t		request_authenticator[RADIUS_AUTH_VECTOR_LENGTH];
	uint8_t		message_authenticator[RADIUS_AUTH_VECTOR_LENGTH];

	if (packet_len < RADIUS_HEADER_LENGTH) {
		fr_strerror_printf("invalid packet length %zu", packet_len);
		return -FR_RADIUS_FAIL_MIN_LENGTH_PACKET;
	}

	code = packet[0];
	if (!code || (code >= FR_RADIUS_CODE_MAX)) {
		fr_strerror_printf("Unknown reply code %d", code);
		return -FR_RADIUS_FAIL_UNKNOWN_PACKET_CODE;
	}

	/*
	 *	RFC 5997 says that all Status-Server packets MUST contain Message-Authenticator.
	 */
	require_message_authenticator |= (code == FR_RADIUS_CODE_STATUS_SERVER);

	memcpy(request_authenticator, packet + 4, sizeof(request_authenticator));

	/*
	 *	Find Message-Authenticator.  Its value has to be
	 *	calculated before we calculate the Request
	 *	Authenticator or the Response Authenticator.
	 */
	msg = NULL;
	attr = packet + RADIUS_HEADER_LENGTH;
	end = packet + packet_len;

	/*
	 *	See what we need to do in order to verify the packet.
	 *
	 *	Note that fr_radius_packet_ok() also does these checks, but it's worth re-doing them here so
	 *	that potential API mis-use is safe.  i.e. we do "defense in depth".
	 */
	while (attr < end) {
		if ((end - attr) < 2) goto invalid_attribute;

		if (attr[1] < 2) goto invalid_attribute;

		if ((attr + attr[1]) > end) {
		invalid_attribute:
			fr_strerror_printf("invalid attribute at offset %zd", attr - packet);
			return -FR_RADIUS_FAIL_INVALID_ATTRIBUTE;
		}

		/*
		 *	If there's no Message-Authenticator, then we need to check Proxy-State, but only if
		 *	the caller asked us to limit Proxy-State.
		 */
		if (attr[0] == FR_PROXY_STATE) {
			found_proxy_state = limit_proxy_state;
			goto next;
		}

		/*
		 *	Check the contents of Message-Authenticator
		 */
		if (attr[0] == FR_MESSAGE_AUTHENTICATOR) {
			if (found_message_authenticator) {
				fr_strerror_const("Multiple Message-Authenticators are invalid");
				return -FR_RADIUS_FAIL_MA_TOO_MANY;
			}


			if (attr[1] != 18) {
				fr_strerror_const("too small Message-Authenticator");
				return -FR_RADIUS_FAIL_MA_INVALID_LENGTH;
			}

			/*
			 *	If we have found Message-Authenticator, then we verify that.  We also can stop
			 *	processing the packet, as we don't care about the contents of Proxy-State.
			 */
			memcpy(message_authenticator, attr + 2, sizeof(message_authenticator));
			found_message_authenticator = true;
			msg = attr;
			goto next;
		}

		/*
		 *	RFC 3579 Section 3.1 requires Message-Authenticator if the packet contains
		 *	EAP-Message.
		 */
		if (attr[0] == FR_EAP_MESSAGE) require_message_authenticator = true;

	next:
		attr += attr[1];
	}

	/*
	 *	Enforce limit_proxy_state for Access-Request packets.
	 */
	if (code == FR_RADIUS_CODE_ACCESS_REQUEST) {
		if (limit_proxy_state && found_proxy_state && !found_message_authenticator) {
			fr_strerror_const("Proxy-State is not allowed without Message-Authenticator");
			return -FR_RADIUS_FAIL_PROXY_STATE_MISSING_MA;
		}
	}

	/*
	 *	The require_message_authenticator flag can be set for any of these packet types.  For other
	 *	packet types, we check it if it exists, but we allow packets to not contain it.
	 */
	if (require_message_authenticator && !found_message_authenticator) {
		fr_strerror_printf("%s is missing the required Message-Authenticator attribute",
				   fr_radius_packet_name[code]);
		return -FR_RADIUS_FAIL_MA_MISSING;
	}

	/*
	 *	Overwrite the contents of Message-Authenticator
	 *	with the one we calculate.
	 */
	rcode = fr_radius_sign(packet, vector, secret, secret_len);
	if (rcode < 0) {
		fr_strerror_const_push("Failed calculating correct authenticator");
		return -FR_RADIUS_FAIL_VERIFY;
	}

	/*
	 *	Check the Message-Authenticator first.
	 *
	 *	If it's invalid, restore the original
	 *	Message-Authenticator and Request Authenticator
	 *	fields.
	 *
	 *	If it's valid the original and calculated
	 *	message authenticators are the same, so we don't
	 *	need to do anything.
	 */
	if (msg &&
	    (fr_digest_cmp(message_authenticator, msg + 2, sizeof(message_authenticator)) != 0)) {
		memcpy(msg + 2, message_authenticator, sizeof(message_authenticator));
		memcpy(packet + 4, request_authenticator, sizeof(request_authenticator));

		fr_strerror_const("invalid Message-Authenticator (shared secret is incorrect)");
		return -FR_RADIUS_FAIL_MA_INVALID;
	}

	/*
	 *	These are random numbers, so there's no point in
	 *	comparing them.
	 */
	if ((code == FR_RADIUS_CODE_ACCESS_REQUEST) || (code == FR_RADIUS_CODE_STATUS_SERVER)) {
		return 0;
	}

	/*
	 *	Check the Request Authenticator.
	 */
	if (fr_digest_cmp(request_authenticator, packet + 4, sizeof(request_authenticator)) != 0) {
		memcpy(packet + 4, request_authenticator, sizeof(request_authenticator));
		if (vector) {
			fr_strerror_const("invalid Response Authenticator (shared secret is incorrect)");
		} else {
			fr_strerror_const("invalid Request Authenticator (shared secret is incorrect)");
		}
		return -FR_RADIUS_FAIL_VERIFY;
	}

	return 0;
}

void *fr_radius_next_encodable(fr_dcursor_t *cursor, void *current, void *uctx);

void *fr_radius_next_encodable(fr_dcursor_t *cursor, void *current, void *uctx)
{
	fr_pair_t	*c = current;
	fr_dict_t	*dict = talloc_get_type_abort(uctx, fr_dict_t);

	while ((c = fr_dcursor_list_next(cursor, c))) {
		PAIR_VERIFY(c);
		if ((c->da->dict == dict) &&
		    (!c->da->flags.internal || ((c->da->attr > FR_TAG_BASE) && (c->da->attr < (FR_TAG_BASE + 0x20))))) {
			break;
		}
	}

	return c;
}


/** Encode a packet, with a scratch structure which the caller fills in
 *
 *  The caller sets `common`, `packet`, `code`, and `rand_ctx` in the encode context.  The caller may set
 *  `request_authenticator` to override the Request Authenticator of the packet context, which only the
 *  test points do.
 *
 *  When encoding a request, the encoder sets `code` of the packet context, and copies the Authenticator
 *  of the encoded packet into `vector` of the packet context.  When encoding a reply, the encoder reads
 *  the packet context, and does not change the packet context.
 */
ssize_t fr_radius_encode_scratch(fr_dbuff_t *dbuff, fr_pair_list_t *vps, fr_radius_encode_ctx_t *encode_ctx)
{
	ssize_t			slen;
	fr_pair_t const		*vp;
	fr_dcursor_t		cursor;
	fr_dbuff_t		work_dbuff, length_dbuff;
	fr_radius_packet_ctx_t	*packet_ctx = encode_ctx->packet;
	fr_radius_ctx_t const	*common = encode_ctx->common;
	uint8_t			code = encode_ctx->code;
	bool			is_request;

	/*
	 *	fr_radius_sign() needs the shared secret.  RADIUS/1.1 packets are not signed.
	 */
	if (!common->radius_1_1 && !common->secret) {
		fr_strerror_const("Cannot sign a packet without a shared secret");
		return -1;
	}

	if (!code || (code >= FR_RADIUS_CODE_MAX) || !allowed_packets[code]) {
		fr_strerror_printf("Cannot encode unknown packet code %d", code);
		return -1;
	}

	is_request = (allowed_packets[code] == FR_RADIUS_ALLOWED_REQUEST);
	if (is_request) {
		if (packet_ctx->code != 0) {
			fr_strerror_const("Cannot send a request packet in response to a request packet");
			return -1;
		}

		packet_ctx->code = code;

	} else {
		if (!packet_ctx->code) {
			fr_strerror_const("Cannot encode response without request");
			return -1;
		}

		/*
		 *	Protocol error can reply to any packet.
		 *
		 *	Status-Server can get any reply.
		 *
		 *	Otherwise the reply code must be associated with the request code.
		 */
		if ((allowed_packets[code] != packet_ctx->code) &&
		    (code != FR_RADIUS_CODE_PROTOCOL_ERROR) &&
		    (packet_ctx->code != FR_RADIUS_CODE_STATUS_SERVER)) {
			fr_strerror_printf("Cannot encode %s in reply to %s",
					   fr_radius_packet_name[code], fr_radius_packet_name[packet_ctx->code]);
			return -1;
		}

		if (!encode_ctx->request_authenticator) encode_ctx->request_authenticator = packet_ctx->vector;
	}

	/*
	 *	The RADIUS header can't do more than 64K of data.
	 */
	work_dbuff = FR_DBUFF_MAX(dbuff, 65535);

	/*
	 *	RADIUS/1.1 uses a hard-code ID of 0x00
	 */
	FR_DBUFF_IN_BYTES_RETURN(&work_dbuff, code, common->radius_1_1 ? 0x00 : packet_ctx->id);
	length_dbuff = FR_DBUFF(&work_dbuff);
	FR_DBUFF_IN_RETURN(&work_dbuff, (uint16_t) RADIUS_HEADER_LENGTH);

	/*
	 *	A RADIUS/1.1 request has the token, and then zeros.  A RADIUS/1.1 reply copies the header from
	 *	the request, which _should_ include the token.
	 */
	if (common->radius_1_1) {
		if (is_request) {
			encode_ctx->request_authenticator = fr_dbuff_current(&work_dbuff);

			FR_DBUFF_IN_RETURN(&work_dbuff, packet_ctx->token);
			FR_DBUFF_MEMSET_RETURN(&work_dbuff, 0, RADIUS_AUTH_VECTOR_LENGTH - sizeof(packet_ctx->token));
			goto header_done;
		}

#ifndef NDEBUG
		if (fr_nbo_to_uint32(encode_ctx->request_authenticator) != packet_ctx->token) {
			fr_assert("RADIUS/1.1 response is not copying the Request Token" == NULL);
		}
#endif
		FR_DBUFF_IN_MEMCPY_RETURN(&work_dbuff, encode_ctx->request_authenticator, RADIUS_AUTH_VECTOR_LENGTH);
		goto header_done;
	}

	switch (code) {
	case FR_RADIUS_CODE_ACCESS_REQUEST:
	case FR_RADIUS_CODE_STATUS_SERVER:
		encode_ctx->request_authenticator = fr_dbuff_current(&work_dbuff);

		/*
		 *	Allow over-rides of the authentication vector for testing.
		 */
		vp = fr_pair_find_by_da(vps, NULL, attr_packet_authentication_vector);
		if (vp && (vp->vp_length >= RADIUS_AUTH_VECTOR_LENGTH)) {
			FR_DBUFF_IN_MEMCPY_RETURN(&work_dbuff, vp->vp_octets, RADIUS_AUTH_VECTOR_LENGTH);
		} else {
			int i;

			for (i = 0; i < 4; i++) {
				FR_DBUFF_IN_RETURN(&work_dbuff, (uint32_t) fr_rand());
			}
		}
		break;

	case FR_RADIUS_CODE_ACCOUNTING_REQUEST:
	case FR_RADIUS_CODE_DISCONNECT_REQUEST:
		/*
		 *	Tunnel-Password encoded attributes are allowed
		 *	in CoA-Request packets, by RFC 5176 Section
		 *	3.6.  HOWEVER, the tunnel passwords are
		 *	"encrypted" using the Request Authenticator,
		 *	which is all zeros!  That makes them much
		 *	easier to decrypt.  The only solution here is
		 *	to say "don't do that!"
		 */
	case FR_RADIUS_CODE_COA_REQUEST:
		encode_ctx->request_authenticator = fr_dbuff_current(&work_dbuff);

		FR_DBUFF_MEMSET_RETURN(&work_dbuff, 0, RADIUS_AUTH_VECTOR_LENGTH);
		break;

	default:		/* replies */
		FR_DBUFF_IN_MEMCPY_RETURN(&work_dbuff, encode_ctx->request_authenticator, RADIUS_AUTH_VECTOR_LENGTH);
		break;
	}

header_done:
	/*
	 *	RADIUS/1.1 can only be done over a secure transport.
	 */
	fr_assert(!common->radius_1_1 || common->secure_transport);

	/*
	 *	Always add Message-Authenticator after the packet
	 *	header for insecure transport protocols.  RADIUS/1.1 packets are never signed.
	 */
	if (!common->secure_transport) switch (code) {
	case FR_RADIUS_CODE_ACCESS_ACCEPT:
	case FR_RADIUS_CODE_ACCESS_REJECT:
	case FR_RADIUS_CODE_ACCESS_CHALLENGE:
#ifdef NAS_VIOLATES_RFC
		/*
		 *	Allow ridiculous behavior for vendors who violate the RFCs.
		 *
		 *	But only if there's no EAP-Message in the packet.
		 */
		if (common->allow_vulnerable_clients && !fr_pair_find_by_da(vps, NULL, attr_eap_message)) {
			break;
		}
		FALL_THROUGH;
#endif

	case FR_RADIUS_CODE_ACCESS_REQUEST:
	case FR_RADIUS_CODE_STATUS_SERVER:
	case FR_RADIUS_CODE_PROTOCOL_ERROR:
		FR_DBUFF_IN_BYTES_RETURN(&work_dbuff, FR_MESSAGE_AUTHENTICATOR, 0x12,
					 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00);
		encode_ctx->seen_message_authenticator = true;
		break;

	default:
		break;
	}

	/*
	 *	If we're sending Protocol-Error, add in Original-Packet-Code manually.  If the user adds it
	 *	later themselves, well, too bad.
	 */
	if (!common->radius_1_1 && (code == FR_RADIUS_CODE_PROTOCOL_ERROR)) {
		FR_DBUFF_IN_BYTES_RETURN(&work_dbuff, FR_EXTENDED_ATTRIBUTE_1, 0x07, 0x04 /* Original-Packet-Code */,
					 0x00, 0x00, 0x00, packet_ctx->code);
	}

	/*
	 *	Loop over the reply attributes for the packet.
	 */
	fr_pair_dcursor_iter_init(&cursor, vps, fr_radius_next_encodable, dict_radius);
	while ((vp = fr_dcursor_current(&cursor))) {
		PAIR_VERIFY(vp);

		/*
		 *	Encode an individual VP
		 */
		slen = fr_radius_encode_pair(&work_dbuff, &cursor, encode_ctx);
		if (slen < 0) return slen;
	} /* done looping over all attributes */

	/*
	 *	Add Proxy-State to the end of the packet if the caller requested it.
	 */
	if (packet_ctx->add_proxy_state) {
		FR_DBUFF_IN_BYTES_RETURN(&work_dbuff, FR_PROXY_STATE, (uint8_t) (2 + sizeof(common->proxy_state)));
		FR_DBUFF_IN_RETURN(&work_dbuff, common->proxy_state);
	}

	/*
	 *	Fill in the length field we zeroed out earlier.
	 *
	 */
	fr_dbuff_in(&length_dbuff, (uint16_t) (fr_dbuff_used(&work_dbuff)));

	/*
	 *	RADIUS/1.1 packets are not signed.  fr_radius_sign() uses `request_authenticator` only for a
	 *	reply.
	 */
	if (!common->radius_1_1 &&
	    (fr_radius_sign(fr_dbuff_start(&work_dbuff), encode_ctx->request_authenticator,
			    (uint8_t const *) common->secret, common->secret_length) < 0)) {
		return -1;
	}

	/*
	 *	The decoder of the reply verifies the reply with the Authenticator of the signed request.
	 */
	if (is_request) {
		memcpy(packet_ctx->vector, fr_dbuff_start(&work_dbuff) + 4, RADIUS_AUTH_VECTOR_LENGTH);
	}

	FR_PROTO_HEX_DUMP(fr_dbuff_start(&work_dbuff), fr_dbuff_used(&work_dbuff), "%s encoded packet", __FUNCTION__);

	return fr_dbuff_set(dbuff, &work_dbuff);
}

/** Encode a request or a reply
 *
 *  For legacy RADIUS, the encoder signs the packet with fr_radius_sign(), and the shared secret MUST be
 *  set.  For RADIUS/1.1, the encoder does not sign the packet.
 *
 *  When `code` is a request code, the caller sets `id`, `token`, and `add_proxy_state` in the packet
 *  context.  The encoder sets `code` and `vector` in the packet context from the encoded request.
 *
 *  When `code` is a reply code, the packet context MUST describe the request, e.g. from fr_radius_decode().
 *  The encoder checks that `code` can answer the request, and signs the reply with `vector` as the Request
 *  Authenticator.
 *
 * @param[out] dbuff		where the packet goes.
 * @param[in] vps		the attributes to encode.
 * @param[in] packet_ctx	the request of the exchange.
 * @param[in] code		the code of the packet to encode.
 * @return
 *	- <0 on error.
 *	- the length of the packet.
 */
ssize_t fr_radius_encode(fr_dbuff_t *dbuff, fr_pair_list_t *vps, fr_radius_packet_ctx_t *packet_ctx,
			 fr_radius_packet_code_t code)
{
	fr_radius_encode_ctx_t	encode_ctx;

	if (!code || (code >= FR_RADIUS_CODE_MAX)) {
		fr_strerror_printf("Cannot encode unknown packet code %d", code);
		return -1;
	}

	encode_ctx = (fr_radius_encode_ctx_t) {
		.common = packet_ctx->common,
		.packet = packet_ctx,
		.rand_ctx = (fr_fast_rand_t) {
			.a = fr_rand(),
			.b = fr_rand(),
		},
		.code = code,
	};

	return fr_radius_encode_scratch(dbuff, vps, &encode_ctx);
}

/** Decode a packet, with a scratch structure which the caller fills in
 *
 *  The caller sets `common`, `packet`, `tmp_ctx`, and `end` in the decode context.  The caller may set
 *  `request_authenticator` to override the Request Authenticator, which only the test points do.
 *
 *  When decoding a request, the decoder fills in the packet context from the header of the request.  When
 *  decoding a reply, the decoder reads the packet context, and does not change the packet context.
 */
ssize_t	fr_radius_decode_scratch(TALLOC_CTX *ctx, fr_pair_list_t *out,
				 uint8_t *packet, size_t packet_len,
				 fr_radius_decode_ctx_t *decode_ctx)
{
	ssize_t			slen;
	uint8_t const		*attr, *end;
	fr_radius_packet_ctx_t	*packet_ctx = decode_ctx->packet;
	unsigned int		code = packet[0];
	bool			is_request;
	static const uint8_t   	zeros[RADIUS_AUTH_VECTOR_LENGTH] = {};

	packet_ctx->reason = FR_RADIUS_FAIL_NONE;

	if (!code || (code >= FR_RADIUS_CODE_MAX) || !allowed_packets[code]) {
		fr_strerror_printf("Unknown packet code %u", code);
		packet_ctx->reason = FR_RADIUS_FAIL_UNKNOWN_PACKET_CODE;
		return -1;
	}

	is_request = (allowed_packets[code] == FR_RADIUS_ALLOWED_REQUEST);
	if (is_request) {
		/*
		 *	fr_radius_verify() writes to the packet, so copy the header first.
		 */
		packet_ctx->code = code;
		packet_ctx->id = packet[1];
		memcpy(packet_ctx->vector, packet + 4, sizeof(packet_ctx->vector));

		/*
		 *	Copy the token over for RADIUS/1.1
		 */
		packet_ctx->token = decode_ctx->common->radius_1_1 ? fr_nbo_to_uint32(packet + 4) : 0;

		if (!decode_ctx->request_authenticator) switch (code) {
		case FR_RADIUS_CODE_ACCOUNTING_REQUEST:
		case FR_RADIUS_CODE_COA_REQUEST:
		case FR_RADIUS_CODE_DISCONNECT_REQUEST:
			if (!decode_ctx->common->radius_1_1) {
				decode_ctx->request_authenticator = zeros;
				break;
			}
			FALL_THROUGH;

		default:
			decode_ctx->request_authenticator = packet_ctx->vector;
			break;
		}

	} else {
		if (!packet_ctx->code) {
			fr_strerror_const("No request was passed for reply decode");
			packet_ctx->reason = FR_RADIUS_FAIL_NO_MATCHING_REQUEST;
			return -1;
		}

		if (packet_ctx->code >= FR_RADIUS_CODE_MAX) {
			packet_ctx->reason = FR_RADIUS_FAIL_UNKNOWN_PACKET_CODE;
			return -1;
		}

		/*
		 *	Protocol error can reply to any packet.
		 *
		 *	Status-Server can get any reply.
		 *
		 *	Otherwise the reply code must be associated with the request code we sent.
		 */
		if ((allowed_packets[code] != packet_ctx->code) &&
		    (code != FR_RADIUS_CODE_PROTOCOL_ERROR) &&
		    (packet_ctx->code != FR_RADIUS_CODE_STATUS_SERVER)) {
			packet_ctx->reason = FR_RADIUS_FAIL_UNEXPECTED_RESPONSE_CODE;
			return -1;
		}

		if (!decode_ctx->request_authenticator) decode_ctx->request_authenticator = packet_ctx->vector;
	}

	/*
	 *	We can skip verification for dynamic client checks, and for RADIUS/1.1 where packets are unsigned.
	 */
	if (decode_ctx->common->verify && !decode_ctx->common->radius_1_1) {
		bool require_message_authenticator;
		bool limit_proxy_state;

		/*
		 *	The BlastRADIUS mitigations are only applied to Access-* packets and Protocol-Error.
		 *
		 *	@todo - Replies to Status-Server don't need Message-Authenticator, because the Status-Server
		 *	packets always contain Message-Authenticator, and always verify it.
		 *
		 *	limit_proxy_state applies only to requests.
		 */
		if (!is_request) {
			require_message_authenticator = decode_ctx->common->require_message_authenticator &&
							(packet_ctx->code == FR_RADIUS_CODE_ACCESS_REQUEST);
			limit_proxy_state = false;
		} else {
			require_message_authenticator = decode_ctx->common->require_message_authenticator &&
							(packet[0] == FR_RADIUS_CODE_ACCESS_REQUEST);
			limit_proxy_state = decode_ctx->common->limit_proxy_state &&
					    (packet[0] == FR_RADIUS_CODE_ACCESS_REQUEST);
		}

		if (fr_radius_verify(packet, decode_ctx->request_authenticator,
				     (uint8_t const *) decode_ctx->common->secret, decode_ctx->common->secret_length,
				     require_message_authenticator, limit_proxy_state) < 0) {
			packet_ctx->reason = FR_RADIUS_FAIL_VERIFY;
			return -1;
		}
	}

	attr = packet + 20;
	end = packet + packet_len;

	/*
	 *	The caller MUST have called fr_radius_ok() first.  If
	 *	he doesn't, all hell breaks loose.
	 */
	while (attr < end) {
		/*
		 *	Silently omit Message-Authenticator for RADIUS/1.1
		 */
		if (unlikely(decode_ctx->common->radius_1_1 && (attr[0] == FR_MESSAGE_AUTHENTICATOR))) {
			attr += attr[1];
			continue;
		}

		slen = fr_radius_decode_pair(ctx, out, attr, (end - attr), decode_ctx);
		if (slen < 0) {
			packet_ctx->reason = FR_RADIUS_FAIL_ATTRIBUTE_DECODE;
			return slen;
		}

		/*
		 *	If slen is larger than the room in the packet,
		 *	all kinds of bad things happen.
		 */
		 if (!fr_cond_assert(slen <= (end - attr))) {
			 return -slen;
		 }

		attr += slen;
		talloc_free_children(decode_ctx->tmp_ctx);
	}

	/*
	 *	We've parsed the whole packet, return that.
	 */
	return packet_len;
}

/** Decode a request or a reply
 *
 *  When the packet is a request, the decoder fills in the packet context from the header of the request.
 *  When the packet is a reply, the packet context MUST describe the request, e.g. from fr_radius_encode().
 *  The decoder checks that the reply answers the request, and verifies the reply with `vector` as the
 *  Request Authenticator.
 *
 *  After a failed decode, `reason` in the packet context says why the decode failed.
 *
 * @param[in] ctx		talloc ctx for the pairs.
 * @param[out] out		the list which receives the decoded pairs.
 * @param[in] packet		the packet to decode.  fr_radius_verify() writes to the packet while
 *				verifying the packet, and puts the original contents back.
 * @param[in] packet_len	length of the packet.
 * @param[in] packet_ctx	the request of the exchange.
 * @return
 *	- <0 on error.
 *	- the number of octets decoded.
 */
ssize_t	fr_radius_decode(TALLOC_CTX *ctx, fr_pair_list_t *out,
			 uint8_t *packet, size_t packet_len,
			 fr_radius_packet_ctx_t *packet_ctx)
{
	ssize_t			slen;
	fr_radius_decode_ctx_t	decode_ctx = {
		.common = packet_ctx->common,
		.packet = packet_ctx,
		.end = packet + packet_len,
	};

	decode_ctx.tmp_ctx = talloc(ctx, uint8_t);
	if (!decode_ctx.tmp_ctx) {
		fr_strerror_const("Out of memory");
		packet_ctx->reason = FR_RADIUS_FAIL_IO_ERROR;
		return -1;
	}

	slen = fr_radius_decode_scratch(ctx, out, packet, packet_len, &decode_ctx);

	talloc_free(decode_ctx.tmp_ctx);

	/*
	 *	fr_radius_decode_pair() allocates the tag cache in the NULL ctx.
	 */
	talloc_free(decode_ctx.tags);

	return slen;
}

/** Simple wrapper for callers who just need a shared secret
 *
 *  When `vector` is NULL, the packet is a request.  Otherwise the packet is a reply, and `vector` is the
 *  Request Authenticator of the request.
 *
 *  @note - All callers verify the packet via fr_radius_packet_verify() before calling this function.
 */
ssize_t	fr_radius_decode_simple(TALLOC_CTX *ctx, fr_pair_list_t *out,
				uint8_t *packet, size_t packet_len,
				uint8_t const *vector, char const *secret)
{
	fr_radius_ctx_t		common_ctx = {};
	fr_radius_packet_ctx_t	packet_ctx = {};

	common_ctx.secret = secret;
	common_ctx.secret_length = strlen(secret);

	packet_ctx.common = &common_ctx;

	/*
	 *	The callers do not know the code of the request.  Any request code which the reply can answer
	 *	is good enough, because fr_radius_decode() only uses the code of the request to check the code
	 *	of the reply, and to decide whether Message-Authenticator is required.  common_ctx does not
	 *	set `verify`, so the decoder does not check Message-Authenticator.
	 */
	if (vector && (packet[0] > 0) && (packet[0] < FR_RADIUS_CODE_MAX) &&
	    allowed_packets[packet[0]] && (allowed_packets[packet[0]] != FR_RADIUS_ALLOWED_REQUEST)) {
		packet_ctx.code = allowed_packets[packet[0]];
		memcpy(packet_ctx.vector, vector, sizeof(packet_ctx.vector));
	}

	return fr_radius_decode(ctx, out, packet, packet_len, &packet_ctx);
}

int fr_radius_global_init(void)
{
	if (instance_count > 0) {
		instance_count++;
		return 0;
	}

	instance_count++;

	if (fr_dict_autoload(libfreeradius_radius_dict) < 0) {
	fail:
		instance_count--;
		return -1;
	}

	if (fr_dict_attr_autoload(libfreeradius_radius_dict_attr) < 0) {
		fr_dict_autofree(libfreeradius_radius_dict);
		goto fail;
	}

	instantiated = true;
	return 0;
}

void fr_radius_global_free(void)
{
	if (!instantiated) return;

	if (--instance_count != 0) return;

	fr_dict_autofree(libfreeradius_radius_dict);

	instantiated = false;
}

static bool attr_valid(fr_dict_attr_t *da)
{
	fr_radius_attr_flags_t const *flags = fr_radius_attr_flags(da);

	if (da->parent->type == FR_TYPE_STRUCT) {
		if (flags->extended) {
			fr_strerror_const("Attributes with 'extended' flag cannot be used inside of a 'struct'");
			return false;
		}

		if (flags->long_extended) {
			fr_strerror_const("Attributes with 'long_extended' flag cannot be used inside of a 'struct'");
			return false;
		}


		if (flags->concat) {
			fr_strerror_const("Attributes with 'concat' flag cannot be used inside of a 'struct'");
			return false;
		}

		if (flags->has_tag) {
			fr_strerror_const("Attributes with 'tag' flag cannot be used inside of a 'struct'");
			return false;
		}

		if (flags->abinary) {
			fr_strerror_const("Attributes with 'abinary' flag cannot be used inside of a 'struct'");
			return false;
		}

		if (flags->encrypt > 0) {
			fr_strerror_const("Attributes with 'encrypt' flag cannot be used inside of a 'struct'");
			return false;
		}

		return true;
	}

	if (da->flags.length > 253) {
		fr_strerror_printf("Attributes cannot be more than 253 octets in length");
		return false;
	}
	/*
	 *	Secret things are secret.
	 */
	if (flags->encrypt != 0) da->flags.secret = true;

	if (flags->concat) {
		if (!da->parent->flags.is_root) {
			fr_strerror_const("Attributes with the 'concat' flag MUST be at the root of the dictionary");
			return false;
		}

		if (da->type != FR_TYPE_OCTETS) {
			fr_strerror_const("Attributes with the 'concat' flag MUST be of data type 'octets'");
			return false;
		}

		return true;	/* can't use any other flag */
	}

	/*
	 *	Tagged attributes can only be of two data types.  They
	 *	can, however, be VSAs.
	 */
	if (flags->has_tag) {
		if ((da->type != FR_TYPE_UINT32) && (da->type != FR_TYPE_STRING)) {
			fr_strerror_printf("The 'has_tag' flag can only be used for attributes of type 'integer' "
					   "or 'string'");
			return false;
		}

		if (!(da->parent->flags.is_root ||
		      ((da->parent->type == FR_TYPE_VENDOR) &&
		       (da->parent->parent && da->parent->parent->type == FR_TYPE_VSA)))) {
			fr_strerror_const("The 'has_tag' flag can only be used with RFC and VSA attributes");
			return false;
		}

		return true;
	}

	if (flags->extended) {
		if (da->type != FR_TYPE_TLV) {
			fr_strerror_const("The 'long' or 'extended' flag can only be used for attributes of type 'tlv'");
			return false;
		}

		if (!da->parent->flags.is_root) {
			fr_strerror_const("The 'long' flag can only be used for top-level RFC attributes");
			return false;
		}

		return true;
	}

	/*
	 *	Stupid hacks for MS-CHAP-MPPE-Keys.  The User-Password
	 *	encryption method has no provisions for encoding the
	 *	length of the data.  For User-Password, the data is
	 *	(presumably) all printable non-zero data.  For
	 *	MS-CHAP-MPPE-Keys, the data is binary crap.  So... we
	 *	MUST specify a length in the dictionary.
	 */
	if ((flags->encrypt == RADIUS_FLAG_ENCRYPT_USER_PASSWORD) && (da->type != FR_TYPE_STRING)) {
		if (da->type != FR_TYPE_OCTETS) {
			fr_strerror_printf("The 'encrypt=User-Password' flag can only be used with "
					   "attributes of type 'string'");
			return false;
		}

		if (da->flags.length == 0) {
			fr_strerror_printf("The 'encrypt=User-Password' flag MUST be used with an explicit length for "
					   "'octets' data types");
			return false;
		}
	}

	switch (da->type) {
	case FR_TYPE_STRING:
		break;

	case FR_TYPE_TLV:
	case FR_TYPE_IPV4_ADDR:
	case FR_TYPE_UINT32:
	case FR_TYPE_OCTETS:
		if (flags->encrypt != RADIUS_FLAG_ENCRYPT_ASCEND_SECRET) break;
		FALL_THROUGH;

	default:
		if (flags->encrypt) {
			fr_strerror_printf("The 'encrypt' flag cannot be used with attributes of type '%s'",
					   fr_type_to_str(da->type));
			return false;
		}
	}

	return true;
}

fr_dict_protocol_t libfreeradius_radius_dict_protocol = {
	.name = "radius",
	.default_type_size = 1,
	.default_type_length = 1,
	.attr = {
		.flags = {
			.table = radius_flags,
			.table_len = NUM_ELEMENTS(radius_flags),
			.len = sizeof(fr_radius_attr_flags_t),
		},
		.valid = attr_valid,
	},

	.init = fr_radius_global_init,
	.free = fr_radius_global_free,

	.decode = fr_radius_decode_foreign,
	.encode = fr_radius_encode_foreign,
};
