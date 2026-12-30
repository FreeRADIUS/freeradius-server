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
 * @file rlm_eap_fast.c
 * @brief contains the interfaces that are called from eap
 *
 * @author Alexander Clouter (alex@digriz.org.uk)
 *
 * @copyright 2016 Alan DeKok (aland@freeradius.org)
 * @copyright 2016 The FreeRADIUS server project
 */
RCSID("$Id$")
USES_APPLE_DEPRECATED_API	/* OpenSSL API has been deprecated by Apple */

#include <freeradius-devel/util/md5.h>
#include <freeradius-devel/tls/utils.h>
#include <freeradius-devel/unlang/function.h>
#include <openssl/rand.h>
#include "eap_fast.h"
#include "eap_fast_crypto.h"

typedef struct {
	SSL_CTX		*ssl_ctx;		//!< Thread local SSL_CTX.
} rlm_eap_fast_thread_t;

/*
 *	An instance of EAP-FAST
 */
typedef struct {
	fr_tls_conf_t		*tls_conf;				//!< Parsed from the `tls { ... }` subsection.

	char const		*default_provisioning_method_name;
	int			default_provisioning_method;

	virtual_server_t	*virtual_server;			//!< Virtual server to use for processing
									//!< inner EAP method.
	char const		*cipher_list;				//!< cipher list specific to EAP-FAST
	bool			req_client_cert;			//!< Whether we require a client cert
									//!< in the outer tunnel.

	int			stage;					//!< Processing stage.

	fr_time_delta_t		pac_lifetime;				//!< seconds to add to current time to describe PAC lifetime
	char const		*authority_identity;			//!< The identity we present in the EAP-TLS
	uint8_t			a_id[PAC_A_ID_LENGTH];			//!< The identity we present in the EAP-TLS
	char const		*pac_opaque_key;			//!< The key used to encrypt PAC-Opaque
} rlm_eap_fast_t;


static conf_parser_t submodule_config[] = {
	{ FR_CONF_SUBSECTION_ALLOC("tls", CONF_FLAG_REQUIRED, rlm_eap_fast_t, tls_conf, fr_tls_server_config),
	  .subcs_type = "fr_tls_conf_t" },

	{ FR_CONF_OFFSET("default_provisioning_eap_type", rlm_eap_fast_t, default_provisioning_method_name), .dflt = "mschapv2" },

	{ FR_CONF_OFFSET_TYPE_FLAGS("virtual_server", FR_TYPE_VOID, CONF_FLAG_REQUIRED | CONF_FLAG_NOT_EMPTY, rlm_eap_fast_t, virtual_server),
				    .func = virtual_server_cf_parse,
				    .uctx = &(virtual_server_cf_parse_uctx_t){ .process_module_name = "radius"} },

	{ FR_CONF_OFFSET("cipher_list", rlm_eap_fast_t, cipher_list) },

	{ FR_CONF_OFFSET("require_client_cert", rlm_eap_fast_t, req_client_cert), .dflt = "no" },

	{ FR_CONF_OFFSET("pac_lifetime", rlm_eap_fast_t, pac_lifetime), .dflt = "604800" },
	{ FR_CONF_OFFSET_FLAGS("authority_identity", CONF_FLAG_REQUIRED, rlm_eap_fast_t, authority_identity) },
	{ FR_CONF_OFFSET_FLAGS("pac_opaque_key", CONF_FLAG_REQUIRED, rlm_eap_fast_t, pac_opaque_key) },

	CONF_PARSER_TERMINATOR
};

static fr_dict_t const *dict_freeradius;
static fr_dict_t const *dict_radius;
static fr_dict_t const *dict_eap_fast;

extern fr_dict_autoload_t rlm_eap_fast_dict[];
fr_dict_autoload_t rlm_eap_fast_dict[] = {
	{ .out = &dict_freeradius, .proto = "freeradius" },
	{ .out = &dict_radius, .proto = "radius" },
	{ .out = &dict_eap_fast, .base_dir = "eap/fast", .proto = "eap-fast" },
	DICT_AUTOLOAD_TERMINATOR
};

static fr_dict_attr_t const *attr_eap_emsk;
static fr_dict_attr_t const *attr_eap_msk;
static fr_dict_attr_t const *attr_eap_tls_require_client_cert;
static fr_dict_attr_t const *attr_eap_type;
static fr_dict_attr_t const *attr_ms_chap_challenge;
static fr_dict_attr_t const *attr_ms_chap_peer_challenge;

static fr_dict_attr_t const *attr_eap_message;
static fr_dict_attr_t const *attr_microsoft;
static fr_dict_attr_t const *attr_ms_mppe_send_key;
static fr_dict_attr_t const *attr_ms_mppe_recv_key;
static fr_dict_attr_t const *attr_user_name;
static fr_dict_attr_t const *attr_user_password;

static fr_dict_attr_t const *attr_eap_fast_crypto_binding;
static fr_dict_attr_t const *attr_eap_fast_eap_payload;
static fr_dict_attr_t const *attr_eap_fast_error;
static fr_dict_attr_t const *attr_eap_fast_intermediate_result;
static fr_dict_attr_t const *attr_eap_fast_nak;
static fr_dict_attr_t const *attr_eap_fast_pac_a_id;
static fr_dict_attr_t const *attr_eap_fast_pac_a_id_info;
static fr_dict_attr_t const *attr_eap_fast_pac_acknowledge;
static fr_dict_attr_t const *attr_eap_fast_pac_i_id;
static fr_dict_attr_t const *attr_eap_fast_pac_info_a_id;
static fr_dict_attr_t const *attr_eap_fast_pac_info_a_id_info;
static fr_dict_attr_t const *attr_eap_fast_pac_info_i_id;
static fr_dict_attr_t const *attr_eap_fast_pac_info_pac_lifetime;
static fr_dict_attr_t const *attr_eap_fast_pac_info_pac_type;
static fr_dict_attr_t const *attr_eap_fast_pac_info_tlv;
static fr_dict_attr_t const *attr_eap_fast_pac_key;
static fr_dict_attr_t const *attr_eap_fast_pac_lifetime;
static fr_dict_attr_t const *attr_eap_fast_pac_opaque_i_id;
static fr_dict_attr_t const *attr_eap_fast_pac_opaque_pac_key;
static fr_dict_attr_t const *attr_eap_fast_pac_opaque_pac_lifetime;
static fr_dict_attr_t const *attr_eap_fast_pac_opaque_pac_type;
static fr_dict_attr_t const *attr_eap_fast_pac_opaque_tlv;
static fr_dict_attr_t const *attr_eap_fast_pac_tlv;
static fr_dict_attr_t const *attr_eap_fast_pac_type;
static fr_dict_attr_t const *attr_eap_fast_result;
static fr_dict_attr_t const *attr_eap_fast_vendor_specific;

extern fr_dict_attr_autoload_t rlm_eap_fast_dict_attr[];
fr_dict_attr_autoload_t rlm_eap_fast_dict_attr[] = {
	{ .out = &attr_eap_emsk, .name = "EAP-EMSK", .type = FR_TYPE_OCTETS, .dict = &dict_freeradius },
	{ .out = &attr_eap_msk, .name = "EAP-MSK", .type = FR_TYPE_OCTETS, .dict = &dict_freeradius },
	{ .out = &attr_eap_tls_require_client_cert, .name = "EAP-TLS-Require-Client-Cert", .type = FR_TYPE_UINT32, .dict = &dict_freeradius },
	{ .out = &attr_eap_type, .name = "EAP-Type", .type = FR_TYPE_UINT32, .dict = &dict_freeradius },
	{ .out = &attr_microsoft, .name = "Vendor-Specific.Microsoft", .type = FR_TYPE_VENDOR, .dict = &dict_radius },
	{ .out = &attr_ms_chap_challenge, .name = "Vendor-Specific.Microsoft.CHAP-Challenge", .type = FR_TYPE_OCTETS, .dict = &dict_radius },
	{ .out = &attr_ms_chap_peer_challenge, .name = "MS-CHAP-Peer-Challenge", .type = FR_TYPE_OCTETS, .dict = &dict_freeradius },

	{ .out = &attr_eap_message, .name = "EAP-Message", .type = FR_TYPE_OCTETS, .dict = &dict_radius },
	{ .out = &attr_ms_mppe_send_key, .name = "Vendor-Specific.Microsoft.MPPE-Send-Key", .type = FR_TYPE_OCTETS, .dict = &dict_radius },
	{ .out = &attr_ms_mppe_recv_key, .name = "Vendor-Specific.Microsoft.MPPE-Recv-Key", .type = FR_TYPE_OCTETS, .dict = &dict_radius },
	{ .out = &attr_user_name, .name = "User-Name", .type = FR_TYPE_STRING, .dict = &dict_radius },
	{ .out = &attr_user_password, .name = "User-Password", .type = FR_TYPE_STRING, .dict = &dict_radius },

	{ .out = &attr_eap_fast_crypto_binding, .name = "Crypto-Binding", .type = FR_TYPE_OCTETS, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_eap_payload, .name = "EAP-Payload", .type = FR_TYPE_OCTETS, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_error, .name = "Error", .type = FR_TYPE_UINT32, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_intermediate_result, .name = "Intermediate-Result", .type = FR_TYPE_OCTETS, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_nak, .name = "NAK", .type = FR_TYPE_OCTETS, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_pac_a_id, .name = "PAC.A-ID", .type = FR_TYPE_OCTETS, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_pac_a_id_info, .name = "PAC.A-ID-Info", .type = FR_TYPE_OCTETS, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_pac_acknowledge, .name = "PAC.Acknowledge", .type = FR_TYPE_UINT16, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_pac_i_id, .name = "PAC.I-ID", .type = FR_TYPE_OCTETS, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_pac_info_a_id, .name = "PAC.Info.A-ID", .type = FR_TYPE_OCTETS, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_pac_info_a_id_info, .name = "PAC.Info.A-ID-Info", .type = FR_TYPE_OCTETS, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_pac_info_i_id, .name = "PAC.Info.I-ID", .type = FR_TYPE_OCTETS, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_pac_info_pac_lifetime, .name = "PAC.Info.PAC-Lifetime", .type = FR_TYPE_UINT32, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_pac_info_pac_type, .name = "PAC.Info.PAC-Type", .type = FR_TYPE_UINT16, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_pac_info_tlv, .name = "PAC.Info", .type = FR_TYPE_TLV, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_pac_key, .name = "PAC.Key", .type = FR_TYPE_OCTETS, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_pac_lifetime, .name = "PAC.Lifetime", .type = FR_TYPE_UINT32, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_pac_opaque_i_id, .name = "PAC.Opaque.I-ID", .type = FR_TYPE_OCTETS, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_pac_opaque_pac_key, .name = "PAC.Opaque.PAC-Key", .type = FR_TYPE_OCTETS, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_pac_opaque_pac_lifetime, .name = "PAC.Opaque.PAC-Lifetime", .type = FR_TYPE_UINT32, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_pac_opaque_pac_type, .name = "PAC.Opaque.PAC-Type", .type = FR_TYPE_UINT16, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_pac_opaque_tlv, .name = "PAC.Opaque", .type = FR_TYPE_TLV, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_pac_tlv, .name = "PAC", .type = FR_TYPE_TLV, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_pac_type, .name = "PAC.Type", .type = FR_TYPE_UINT16, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_result, .name = "Result", .type = FR_TYPE_UINT16, .dict = &dict_eap_fast },
	{ .out = &attr_eap_fast_vendor_specific, .name = "Vendor-Specific", .type = FR_TYPE_OCTETS, .dict = &dict_eap_fast },

	DICT_AUTOLOAD_TERMINATOR
};

#define RANDFILL(x) do { fr_assert(sizeof(x) % sizeof(uint32_t) == 0); for (size_t i = 0; i < sizeof(x); i += sizeof(uint32_t)) *((uint32_t *)&x[i]) = fr_rand(); } while(0)

/**
 * RFC 4851 section 5.1 - EAP-FAST Authentication Phase 1: Key Derivations
 */
static void eap_fast_init_keys(request_t *request, fr_tls_session_t *tls_session)
{
	eap_fast_tunnel_t *t = talloc_get_type_abort(tls_session->opaque, eap_fast_tunnel_t);
	uint8_t *buf;
	uint8_t *scratch;
	size_t ksize;

	RDEBUG2("Deriving EAP-FAST keys");

	fr_assert(t->s_imck == NULL);

	ksize = fr_tls_utils_keyblock_size_get(request, tls_session->ssl);
	fr_assert(ksize > 0);
	buf = talloc_array(request, uint8_t, ksize + sizeof(*t->keyblock));
	scratch = talloc_array(request, uint8_t, ksize + sizeof(*t->keyblock));

	t->keyblock = talloc(t, eap_fast_keyblock_t);

	eap_fast_tls_gen_challenge(tls_session->ssl, SSL_version(tls_session->ssl), buf, scratch,
				   ksize + sizeof(*t->keyblock), "key expansion");
	memcpy(t->keyblock, &buf[ksize], sizeof(*t->keyblock));
	memset(buf, 0, ksize + sizeof(*t->keyblock));

	t->s_imck = talloc_array(t, uint8_t, EAP_FAST_SIMCK_LEN);
	memcpy(t->s_imck, t->keyblock, EAP_FAST_SKS_LEN);	/* S-IMCK[0] = session_key_seed */

	t->cmk = talloc_array(t, uint8_t, EAP_FAST_CMK_LEN);	/* note that CMK[0] is not defined */
	t->imck_count = 0;

	talloc_free(buf);
	talloc_free(scratch);
}

/**
 * RFC 4851 section 5.2 - Intermediate Compound Key Derivations
 */
static void eap_fast_update_icmk(request_t *request, fr_tls_session_t *tls_session, uint8_t *msk)
{
	eap_fast_tunnel_t *t = talloc_get_type_abort(tls_session->opaque, eap_fast_tunnel_t);
	uint8_t imck[EAP_FAST_SIMCK_LEN + EAP_FAST_CMK_LEN];

	RDEBUG2("Updating ICMK");

	T_PRF(t->s_imck, EAP_FAST_SIMCK_LEN, "Inner Methods Compound Keys", msk, 32, imck, sizeof(imck));	//-V512

	memcpy(t->s_imck, imck, EAP_FAST_SIMCK_LEN);
	RHEXDUMP3(t->s_imck, EAP_FAST_SIMCK_LEN, "S-IMCK[j]");

	memcpy(t->cmk, &imck[EAP_FAST_SIMCK_LEN], EAP_FAST_CMK_LEN);
	RHEXDUMP3(t->cmk, EAP_FAST_CMK_LEN, "CMK[j]");

	t->imck_count++;

	/*
         * Calculate MSK/EMSK at the same time as they are coupled to ICMK
         *
         * RFC 4851 section 5.4 - EAP Master Session Key Generation
         */
	t->msk = talloc_array(t, uint8_t, EAP_FAST_KEY_LEN);
	T_PRF(t->s_imck, EAP_FAST_SIMCK_LEN, "Session Key Generating Function", NULL, 0, t->msk, EAP_FAST_KEY_LEN);
	RHEXDUMP3(t->msk, EAP_FAST_KEY_LEN, "MSK");

	t->emsk = talloc_array(t, uint8_t, EAP_EMSK_LEN);
	T_PRF(t->s_imck, EAP_FAST_SIMCK_LEN, "Extended Session Key Generating Function", NULL, 0, t->emsk, EAP_EMSK_LEN);
	RHEXDUMP3(t->emsk, EAP_EMSK_LEN, "EMSK");
}

static void eap_fast_tlv_append(fr_tls_session_t *tls_session, fr_dict_attr_t const *tlv, bool mandatory, size_t length, void const *data)
{
	uint16_t hdr[2];

	hdr[0] = (mandatory) ? htons(tlv->attr | EAP_FAST_TLV_MANDATORY) : htons(tlv->attr);
	hdr[1] = htons(length);

	(void) fr_dbuff_in_memcpy_partial(&tls_session->clean_in, (uint8_t const *) &hdr, (size_t) 4);
	(void) fr_dbuff_in_memcpy_partial(&tls_session->clean_in, (uint8_t const *) data, length);
}

static void eap_fast_send_error(fr_tls_session_t *tls_session, int error)
{
	uint32_t value;
	value = htonl(error);

	eap_fast_tlv_append(tls_session, attr_eap_fast_error, true, sizeof(value), &value);
}

static void eap_fast_append_result(fr_tls_session_t *tls_session, fr_radius_packet_code_t code)
{
	eap_fast_tunnel_t	*t = talloc_get_type_abort(tls_session->opaque, eap_fast_tunnel_t);
	uint16_t		state;
	fr_dict_attr_t const	*da;


	da = (t->result_final) ? attr_eap_fast_result : attr_eap_fast_intermediate_result;
	state = htons((code == FR_RADIUS_CODE_ACCESS_REJECT) ? EAP_FAST_TLV_RESULT_FAILURE : EAP_FAST_TLV_RESULT_SUCCESS);

	eap_fast_tlv_append(tls_session, da, true, sizeof(state), &state);
}

static void eap_fast_send_identity_request(request_t *request, fr_tls_session_t *tls_session, eap_session_t *eap_session)
{
	eap_packet_hdr_t eap_packet;

	RDEBUG2("Sending EAP-Identity");

	eap_packet.code = FR_EAP_CODE_REQUEST;
	eap_packet.id = eap_session->this_round->response->id + 1;
	eap_packet.length[0] = 0;
	eap_packet.length[1] = EAP_HEADER_LEN + 1;
	eap_packet.data[0] = FR_EAP_METHOD_IDENTITY;

	eap_fast_tlv_append(tls_session, attr_eap_fast_eap_payload, true, sizeof(eap_packet), &eap_packet);
}

static void eap_fast_send_pac_tunnel(request_t *request, fr_tls_session_t *tls_session)
{
	eap_fast_tunnel_t			*t = talloc_get_type_abort(tls_session->opaque, eap_fast_tunnel_t);
	eap_fast_pac_t				pac;
	eap_fast_attr_pac_opaque_plaintext_t	opaque_plaintext;
	size_t					alen;
	int					dlen;

	memset(&pac, 0, sizeof(pac));
	memset(&opaque_plaintext, 0, sizeof(opaque_plaintext));

	RDEBUG2("Sending Tunnel PAC");

	pac.key.hdr.type = htons(EAP_FAST_TLV_MANDATORY | attr_eap_fast_pac_key->attr);
	pac.key.hdr.length = htons(sizeof(pac.key.data));
	fr_assert(sizeof(pac.key.data) % sizeof(uint32_t) == 0);
	RANDFILL(pac.key.data);

	pac.info.lifetime.hdr.type = htons(attr_eap_fast_pac_info_pac_lifetime->attr);
	pac.info.lifetime.hdr.length = htons(sizeof(pac.info.lifetime.data));
	pac.info.lifetime.data = htonl(fr_time_to_sec(fr_time_add(request->packet->timestamp, t->pac_lifetime)));

	pac.info.a_id.hdr.type = htons(EAP_FAST_TLV_MANDATORY | attr_eap_fast_pac_a_id->attr);
	pac.info.a_id.hdr.length = htons(sizeof(pac.info.a_id.data));
	memcpy(pac.info.a_id.data, t->a_id, sizeof(pac.info.a_id.data));

	pac.info.a_id_info.hdr.type = htons(attr_eap_fast_pac_a_id_info->attr);
	pac.info.a_id_info.hdr.length = htons(sizeof(pac.info.a_id_info.data));

#define MIN(a,b) (((a)>(b)) ? (b) : (a))
	alen = MIN(talloc_strlen(t->authority_identity), sizeof(pac.info.a_id_info.data));
	memcpy(pac.info.a_id_info.data, t->authority_identity, alen);

	pac.info.type.hdr.type = htons(EAP_FAST_TLV_MANDATORY | attr_eap_fast_pac_info_pac_type->attr);
	pac.info.type.hdr.length = htons(sizeof(pac.info.type.data));
	pac.info.type.data = htons(PAC_TYPE_TUNNEL);

	pac.info.hdr.type = htons(EAP_FAST_TLV_MANDATORY | attr_eap_fast_pac_info_tlv->attr);
	pac.info.hdr.length = htons(sizeof(pac.info.lifetime)
				+ sizeof(pac.info.a_id)
				+ sizeof(pac.info.a_id_info)
				+ sizeof(pac.info.type));

	memcpy(&opaque_plaintext.type, &pac.info.type, sizeof(opaque_plaintext.type));
	memcpy(&opaque_plaintext.lifetime, &pac.info.lifetime, sizeof(opaque_plaintext.lifetime));
	memcpy(&opaque_plaintext.key, &pac.key, sizeof(opaque_plaintext.key));

	RHEXDUMP3((uint8_t const *)&opaque_plaintext, sizeof(opaque_plaintext), "PAC-Opaque plaintext data section");

	fr_assert(PAC_A_ID_LENGTH <= EVP_GCM_TLS_TAG_LEN);
	memcpy(pac.opaque.aad, t->a_id, PAC_A_ID_LENGTH);

	/*
	 *	Generating the IV is not optional.  Do NOT put the
	 *	call to RAND_bytes() into an assertion, because the
	 *	build compiles assertions out when the build defines
	 *	NDEBUG.
	 */
	if (RAND_bytes(pac.opaque.iv, sizeof(pac.opaque.iv)) != 1) {
		RERROR("Failed generating random IV for the PAC-Opaque");
		return;
	}

	dlen = eap_fast_encrypt((unsigned const char *)&opaque_plaintext, sizeof(opaque_plaintext),
				    t->a_id, PAC_A_ID_LENGTH, t->pac_opaque_key, pac.opaque.iv,
				    pac.opaque.data, pac.opaque.tag);

	pac.opaque.hdr.type = htons(EAP_FAST_TLV_MANDATORY | attr_eap_fast_pac_opaque_tlv->attr);
	pac.opaque.hdr.length = htons(sizeof(pac.opaque) - sizeof(pac.opaque.hdr) - sizeof(pac.opaque.data) + dlen);
	RHEXDUMP3((uint8_t const *)&pac.opaque, sizeof(pac.opaque) - sizeof(pac.opaque.data) + dlen, "PAC-Opaque");

	eap_fast_tlv_append(tls_session, attr_eap_fast_pac_tlv, true, sizeof(pac) - sizeof(pac.opaque.data) + dlen, &pac);
}

static void eap_fast_append_crypto_binding(request_t *request, fr_tls_session_t *tls_session)
{
	eap_fast_tunnel_t		*t = talloc_get_type_abort(tls_session->opaque, eap_fast_tunnel_t);
	eap_tlv_crypto_binding_tlv_t	binding = {};
	int const			len = sizeof(binding) - (&binding.reserved - (uint8_t *)&binding);

	RDEBUG2("Sending Cryptobinding");

	binding.tlv_type = htons(EAP_FAST_TLV_MANDATORY | attr_eap_fast_crypto_binding->attr);
	binding.length = htons(len);
	binding.version = EAP_FAST_VERSION;
	binding.received_version = EAP_FAST_VERSION;	/* FIXME use the clients value */
	binding.subtype = EAP_FAST_TLV_CRYPTO_BINDING_SUBTYPE_REQUEST;

	fr_assert(sizeof(binding.nonce) % sizeof(uint32_t) == 0);
	RANDFILL(binding.nonce);
	binding.nonce[sizeof(binding.nonce) - 1] &= ~0x01; /* RFC 4851 section 4.2.8 */
	RHEXDUMP3(binding.nonce, sizeof(binding.nonce), "NONCE");

	RHEXDUMP3((uint8_t const *) &binding, sizeof(binding), "Crypto-Binding TLV for Compound MAC calculation");

	fr_hmac_sha1(binding.compound_mac, (uint8_t *)&binding, sizeof(binding), t->cmk, EAP_FAST_CMK_LEN);
	RHEXDUMP3(binding.compound_mac, sizeof(binding.compound_mac), "Compound MAC");

	eap_fast_tlv_append(tls_session, attr_eap_fast_crypto_binding, true, len, &binding.reserved);
}

#define EAP_FAST_TLV_MAX 13

static int eap_fast_verify(request_t *request, fr_tls_session_t *tls_session, uint8_t const *data, unsigned int data_len)
{
	uint16_t attr;
	uint16_t length;
	unsigned int remaining = data_len;
	int	total = 0;
	int	num[EAP_FAST_TLV_MAX + 1] = {0};
	eap_fast_tunnel_t *t = talloc_get_type_abort(tls_session->opaque, eap_fast_tunnel_t);
	uint32_t present = 0;
	fr_dict_attr_t const	*da = NULL, *tlv_da = fr_dict_root(dict_eap_fast);

	fr_assert(sizeof(present) * 8 > EAP_FAST_TLV_MAX);

	while (remaining > 0) {
		if (remaining < 4) {
			REDEBUG2("EAP-FAST TLV is too small (%u) to contain a EAP-FAST TLV header", remaining);
			return 0;
		}

		memcpy(&attr, data, sizeof(attr));
		attr = ntohs(attr) & EAP_FAST_TLV_TYPE;

		da = fr_dict_attr_child_by_num(tlv_da, attr);

		if (da && (attr < EAP_FAST_TLV_MAX)) {
			num[attr]++;
			present |= 1 << attr;

			if (num[attr_eap_fast_eap_payload->attr] > 1) {
				REDEBUG("Too many EAP-Payload TLVs");
unexpected:
				for (int i = 0; i < EAP_FAST_TLV_MAX; i++) {
					if (present & (1 << i)) RDEBUG2(" - attribute %d is present", i);
				}
				eap_fast_send_error(tls_session, EAP_FAST_ERR_UNEXPECTED_TLV);
				return 0;
			}

			if (num[attr_eap_fast_intermediate_result->attr] > 1) {
				REDEBUG("Too many Intermediate-Result TLVs");
				goto unexpected;
			}
		} else {
			if (!da && ((data[0] & 0x80) != 0)) {
				REDEBUG("Unknown mandatory TLV %02x", attr);
				goto unexpected;
			}

			num[0]++;
		}

		total++;

		memcpy(&length, data + 2, sizeof(length));
		length = ntohs(length);

		data += 4;
		remaining -= 4;

		if (length > remaining) {
			REDEBUG2("EAP-FAST TLV %s is longer than room remaining in the packet (%u > %u).",
				 da ? da->name : "<unknown>", length, remaining);
			return 0;
		}

		/*
		 * If the rest of the TLVs are larger than
		 * this attribute, continue.
		 *
		 * Otherwise, if the attribute over-flows the end
		 * of the TLCs, die.
		 */
		if (remaining < length) {
			REDEBUG2("EAP-FAST TLV %s overflows packet!", da ? da->name : "<unknown>");
			return 0;
		}

		/*
		 * If there's an error, we bail out of the
		 * authentication process before allocating
		 * memory.
		 */
		if ((da == attr_eap_fast_intermediate_result) || (da == attr_eap_fast_result)) {
			uint16_t status;

#ifdef __clang_analyzer__
			/*
			 *	Clang scan doesn't realise that the condition above means da is populated
			 */
			if (!da) return 0;
#endif

			if (length < 2) {
				REDEBUG("EAP-FAST TLV %s is too short.  Expected 2, got %d", da->name, length);
				return 0;
			}

			memcpy(&status, data, 2);
			status = ntohs(status);

			if (status == EAP_FAST_TLV_RESULT_FAILURE) {
				REDEBUG("EAP-FAST TLV %s value %d indicates failure.  Rejecting request", da->name, status);
				return 0;
			}

			if (status != EAP_FAST_TLV_RESULT_SUCCESS) {
				REDEBUG("EAP-FAST TLV %s contains unknown value %d.  Rejecting request", da->name, status);
				goto unexpected;
			}
		}

		/*
		 * remaining > length, continue.
		 */
		remaining -= length;
		data += length;
	}

	/*
	 * Check if the peer mixed & matched TLVs.
	 */
	if ((num[attr_eap_fast_nak->attr] > 0) && (num[attr_eap_fast_nak->attr] != total)) {
		REDEBUG("NAK TLV sent with non-NAK TLVs.  Rejecting request");
		goto unexpected;
	}

	/*
	 * Check mandatory or not mandatory TLVs.
	 */
	switch (t->stage) {
	case EAP_FAST_TLS_SESSION_HANDSHAKE:
		if (present) {
			REDEBUG("Unexpected TLVs in TLS Session Handshake stage");
			goto unexpected;
		}
		break;
	case EAP_FAST_AUTHENTICATION:
		if (present != (uint32_t)(1 << attr_eap_fast_eap_payload->attr)) {
			REDEBUG("Unexpected TLVs in authentication stage");
			goto unexpected;
		}
		break;
	case EAP_FAST_CRYPTOBIND_CHECK:
	{
		uint32_t bits = (t->result_final)
				? 1 << attr_eap_fast_result->attr
				: 1 << attr_eap_fast_intermediate_result->attr;
		if (present & ~(bits | (1 << attr_eap_fast_crypto_binding->attr) | (1 << attr_eap_fast_pac_tlv->attr))) {
			REDEBUG("Unexpected TLVs in cryptobind checking stage");
			goto unexpected;
		}
		break;
	}
	case EAP_FAST_PROVISIONING:
		if (present & ~((1 << attr_eap_fast_pac_tlv->attr) | (1 << attr_eap_fast_result->attr))) {
			REDEBUG("Unexpected TLVs in provisioning stage");
			goto unexpected;
		}
		break;
	case EAP_FAST_COMPLETE:
		if (present) {
			REDEBUG("Unexpected TLVs in complete stage");
			goto unexpected;
		}
		break;
	default:
		REDEBUG("Unexpected stage %u", t->stage);
		return 0;
	}

	/*
	 * We got this far.  It looks OK.
	 */
	return 1;
}

/**
 *
 * FIXME do something with mandatory
 */
static ssize_t eap_fast_decode_pair(TALLOC_CTX *ctx, request_t *request, fr_pair_list_t *out,
				    fr_dict_attr_t const *parent, uint8_t const *data, size_t data_len)
{
	fr_dict_attr_t const	*da;
	uint8_t	const		*p = data, *end = p + data_len;

	/*
	 *	Decode the TLVs
	 */
	while ((p + 4) <= end) {
		ssize_t		ret;
		uint16_t	attr;
		uint16_t	len;
		fr_pair_t	*vp;

		attr = fr_nbo_to_uint16(p) & EAP_FAST_TLV_TYPE;
		p += 2;
		len = fr_nbo_to_uint16(p);
		p += 2;

		/*
		 *	eap_fast_verify() only checks the lengths of the top-level TLVs.  We need to check the
		 *	length of every TLV here, including the nested TLVs.
		 */
		if ((size_t)(end - p) < len) {
			REDEBUG2("FAST TLV %d is longer than room remaining (%u > %zu)", attr, len, (size_t)(end - p));
			return -1;
		}

		da = fr_dict_attr_child_by_num(parent, attr);
		if (!da) {
			REDEBUG2("Unknown FAST TLV attribute %d", attr);
			return -1;
		}

		MEM(vp = fr_pair_afrom_da(ctx, da));

		if (da->type == FR_TYPE_TLV) {
			ret = eap_fast_decode_pair(vp, request, &vp->vp_group, da, p, len);
			if (ret < 0) return -1;

			/*
			 *	The recursive call stops when fewer than 4 bytes remain, so
			 *	"ret" can be smaller than "len".  Skip the whole value, or
			 *	the unused bytes are read as the header of the next TLV.
			 */
			p += len;
			fr_pair_append(out, vp);
			continue;
		}

		ret = fr_value_box_from_network(vp, &vp->data, vp->vp_type, vp->da,
						&FR_DBUFF_TMP(p, (size_t)len), len, true);
		if (ret != len) {
			fr_pair_raw_afrom_pair(vp, p, len);
		}
		fr_pair_append(out, vp);
		p += len;
	}

	return p - data;
}


/*
 * Use a reply packet to determine what to do.
 */
static unlang_action_t process_reply(unlang_result_t *p_result, request_t *request, void *uctx)
{
	eap_session_t		*eap_session = talloc_get_type_abort(uctx, eap_session_t);
	eap_tls_session_t	*eap_tls_session = talloc_get_type_abort(eap_session->opaque, eap_tls_session_t);
	fr_tls_session_t	*tls_session = eap_tls_session->tls_session;
	rlm_rcode_t		rcode = RLM_MODULE_REJECT;
	fr_dcursor_t		cursor;
	eap_fast_tunnel_t	*t = talloc_get_type_abort(tls_session->opaque, eap_fast_tunnel_t);
	fr_packet_t		*reply = request->reply;

	/*
	 * If the response packet was Access-Accept, then
	 * we're OK.  If not, die horribly.
	 *
	 * FIXME: EAP-Messages can only start with 'identity',
	 * NOT 'eap start', so we should check for that....
	 */
	switch (reply->code) {
	case FR_RADIUS_CODE_ACCESS_ACCEPT:
	{
		fr_pair_t	*ms_vp = fr_pair_find_by_da_nested (&request->reply_pairs, attr_microsoft);
		if (!ms_vp) break;

		rcode = RLM_MODULE_OK;
		t->stage = EAP_FAST_CRYPTOBIND_CHECK;

		/*
		 * Copy what we need into the FAST tunnel and leave
		 * the rest to be cleaned up.
		 */
		fr_pair_list_foreach(&ms_vp->vp_group, vp){
			/* FIXME must be a better way to capture/re-derive this later for ISK */
			switch (vp->da->attr) {
			case FR_MSCHAP_MPPE_SEND_KEY:
				if (vp->vp_length != MD5_DIGEST_LENGTH) {
				wrong_length:
					REDEBUG("Found %s with incorrect length.  Expected %zu, got %zu",
						vp->da->name, (size_t)MD5_DIGEST_LENGTH, vp->vp_length);
					rcode = RLM_MODULE_INVALID;
					break;
				}

				memcpy(t->isk.mppe_send, vp->vp_octets, MD5_DIGEST_LENGTH);
				break;

			case FR_MSCHAP_MPPE_RECV_KEY:
				if (vp->vp_length != MD5_DIGEST_LENGTH) goto wrong_length;
				memcpy(t->isk.mppe_recv, vp->vp_octets, MD5_DIGEST_LENGTH);
				break;

			case FR_MSCHAP2_SUCCESS:
				RDEBUG2("Got %s, tunneling it to the client in a challenge", vp->da->name);
				rcode = RLM_MODULE_HANDLED;
				t->authenticated = true;
				break;

			default:
				break;
			}
		}
		RHEXDUMP3((uint8_t *)&t->isk, 2 * MD5_DIGEST_LENGTH, "ISK[j]"); /* FIXME (part of above) */
	}
		break;

	case FR_RADIUS_CODE_ACCESS_REJECT:
		rcode = RLM_MODULE_REJECT;
		break;

	case FR_RADIUS_CODE_ACCESS_CHALLENGE:
	{
		fr_pair_t	*vp;

		/*
		 *	Copy the EAP-Message back to the tunnel.
		 */
		for (vp = fr_pair_dcursor_by_da_init(&cursor, &request->reply_pairs, attr_eap_message);
		     vp;
		     vp = fr_dcursor_next(&cursor)) {
			eap_fast_tlv_append(tls_session, attr_eap_fast_eap_payload, true, vp->vp_length, vp->vp_octets);
		}

		rcode = RLM_MODULE_HANDLED;
	}
		break;

	default:
		REDEBUG("Unknown RADIUS packet type %u: rejecting tunneled user", reply->code);
		rcode = RLM_MODULE_INVALID;
		break;
	}

	RETURN_UNLANG_RCODE(rcode);
}

static unlang_action_t eap_fast_eap_payload(unlang_result_t *p_result, request_t *request, eap_session_t *eap_session,
				    fr_tls_session_t *tls_session, fr_pair_t *tlv_eap_payload)
{
	fr_pair_t		*vp;
	eap_fast_tunnel_t	*t;
	request_t		*child;

	RDEBUG2("Processing received EAP Payload");

	MEM(child = unlang_subrequest_alloc(request, request->proto_dict));
	fr_assert(fr_pair_list_empty(&child->request_pairs));

	t = talloc_get_type_abort(tls_session->opaque, eap_fast_tunnel_t);

	/*
	 *	Add the tunneled EAP-Message to the child request.
	 */
	MEM(vp = fr_pair_afrom_da(child->request_ctx, attr_eap_message));
	fr_pair_append(&child->request_pairs, vp);
	fr_pair_value_memdup(vp, tlv_eap_payload->vp_octets, tlv_eap_payload->vp_length, false);

	RDEBUG2("Got tunneled request");
	log_request_pair_list(L_DBG_LVL_2, child, NULL, &child->request_pairs, NULL);

	/*
	 *	If there's no User-Name in the stored data, look for
	 *	an EAP-Identity, and pull it out of there.
	 */
	if (!t->username) {
		fr_assert(vp->da == attr_eap_message); /* cached from above */

		if ((vp->vp_length >= EAP_HEADER_LEN + 2) &&
		    (vp->vp_strvalue[0] == FR_EAP_CODE_RESPONSE) &&
		    (vp->vp_strvalue[EAP_HEADER_LEN] == FR_EAP_METHOD_IDENTITY) &&
		    (vp->vp_strvalue[EAP_HEADER_LEN + 1] != 0)) {

			/*
			 *	Disallow attacks which embed a C string NUL terminator.
			 */
			if (!data_is_safe_for_c(vp->vp_octets + 5, vp->vp_length - 5)) {
				REDEBUG("Rejecting tunneled identity with embedded NUL bytes (zero)");
				goto fail;
			}

			/*
			 *	Create and remember a User-Name
			 */
			MEM(t->username = fr_pair_afrom_da(t, attr_user_name));
			t->username->vp_tainted = true;
			fr_pair_value_bstrndup(t->username, (char const *)vp->vp_octets + 5, vp->vp_length - 5, true);

			RDEBUG2("Got tunneled identity of %pV", &t->username->data);
		} else {
			/*
			 * Don't reject the request outright,
			 * as it's permitted to do EAP without
			 * user-name.
			 */
			RWDEBUG2("No EAP-Identity found to start EAP conversation");
		}
	} /* else there WAS a t->username */

	if (t->username) {
		MEM(vp = fr_pair_copy(child->request_ctx, t->username));
		fr_pair_append(&child->request_pairs, vp);
	}

	if (t->stage == EAP_FAST_AUTHENTICATION) {	/* FIXME do this only for MSCHAPv2 */
		fr_pair_t *tvp;

		MEM(tvp = fr_pair_afrom_da(child->control_ctx, attr_eap_type));
		tvp->vp_uint32 = t->default_provisioning_method;
		fr_pair_append(&child->control_pairs, tvp);

		/*
		 * RFC 5422 section 3.2.3 - Authenticating Using EAP-FAST-MSCHAPv2
		 */
		if (t->mode == EAP_FAST_PROVISIONING_ANON) {
			MEM(tvp = fr_pair_afrom_da(child->control_ctx, attr_ms_chap_challenge));
			fr_pair_value_memdup(tvp, t->keyblock->server_challenge, MD5_DIGEST_LENGTH, false);
			fr_pair_append(&child->control_pairs, tvp);
			RHEXDUMP3(t->keyblock->server_challenge, MD5_DIGEST_LENGTH, "MSCHAPv2 auth_challenge");

			MEM(tvp = fr_pair_afrom_da(child->control_ctx, attr_ms_chap_peer_challenge));
			fr_pair_value_memdup(tvp, t->keyblock->client_challenge, MD5_DIGEST_LENGTH, false);
			fr_pair_append(&child->control_pairs, tvp);
			RHEXDUMP3(t->keyblock->client_challenge, MD5_DIGEST_LENGTH, "MSCHAPv2 peer_challenge");
		}
	}

	if (unlang_subrequest_child_push(&eap_session->submodule_result, child, child,
					 false, UNLANG_SUB_FRAME) < 0)  {
	fail:
		/*
		 *	We can't just free the child, we need to detach it
		 *	and then let the interpreter to unwind and eventually
		 *	free the request.
		 */
		request_detach(child);
		unlang_interpret_signal(child, FR_SIGNAL_CANCEL);

		RETURN_UNLANG_FAIL;
	}

	if (unlang_function_push_with_result(&eap_session->submodule_result, child, NULL, process_reply, NULL, FR_SIGNAL_NONE,
					     UNLANG_SUB_FRAME, eap_session) != UNLANG_ACTION_PUSHED_CHILD) goto fail;

	/*
	 *	Call inner-tunnel virtual server, which will do PAP, CHAP, MS-CHAP, etc.
	 */
	if (unlikely(eap_virtual_server(child, eap_session, t->virtual_server) == UNLANG_ACTION_FAIL)) goto fail;

	return UNLANG_ACTION_PUSHED_CHILD;
}

static int eap_fast_crypto_binding(request_t *request, UNUSED eap_session_t *eap_session,
				   fr_tls_session_t *tls_session, eap_tlv_crypto_binding_tlv_t *binding)
{
	uint8_t			cmac[sizeof(binding->compound_mac)];
	eap_fast_tunnel_t	*t = talloc_get_type_abort(tls_session->opaque, eap_fast_tunnel_t);

	memcpy(cmac, binding->compound_mac, sizeof(cmac));
	memset(binding->compound_mac, 0, sizeof(binding->compound_mac));

	RHEXDUMP3((uint8_t const *) binding, sizeof(*binding), "Crypto-Binding TLV for Compound MAC calculation");
	RHEXDUMP3(cmac, sizeof(cmac), "Received Compound MAC");

	fr_hmac_sha1(binding->compound_mac, (uint8_t *)binding, sizeof(*binding), t->cmk, EAP_FAST_CMK_LEN);
	if (memcmp(binding->compound_mac, cmac, sizeof(cmac))) {
		RDEBUG2("Crypto-Binding TLV mismatch");
		RHEXDUMP3((uint8_t const *) binding->compound_mac,
                sizeof(binding->compound_mac), "Calculated Compound MAC");
		return -1;
	}

	return 0;
}

static unlang_action_t eap_fast_process_tlvs_result(unlang_result_t *p_result, request_t *request, void *uctx)
{
	eap_session_t		*eap_session = talloc_get_type_abort(uctx, eap_session_t);
	eap_tls_session_t	*eap_tls_session = talloc_get_type_abort(eap_session->opaque, eap_tls_session_t);
	fr_tls_session_t	*tls_session = eap_tls_session->tls_session;
	eap_fast_tunnel_t	*t = talloc_get_type_abort(tls_session->opaque, eap_fast_tunnel_t);

	fr_pair_list_free(&t->fast_vps);

	if (p_result->rcode == RLM_MODULE_REJECT) RETURN_UNLANG_REJECT;

	switch (t->stage) {
	case EAP_FAST_AUTHENTICATION:
		RETURN_UNLANG_HANDLED;

	case EAP_FAST_CRYPTOBIND_CHECK:
	{
		if (t->mode != EAP_FAST_PROVISIONING_ANON && !t->pac.send)
			t->result_final = true;

		eap_fast_append_result(tls_session, FR_RADIUS_CODE_ACCESS_ACCEPT);

		eap_fast_update_icmk(request, tls_session, (uint8_t *)&t->isk);
		eap_fast_append_crypto_binding(request, tls_session);

		RETURN_UNLANG_HANDLED;
	}
	case EAP_FAST_PROVISIONING:
		t->result_final = true;

		eap_fast_append_result(tls_session, FR_RADIUS_CODE_ACCESS_ACCEPT);

		if (t->pac.send) {
			RDEBUG2("Peer requires new PAC");
			eap_fast_send_pac_tunnel(request, tls_session);
			RETURN_UNLANG_HANDLED;
		}

		t->stage = EAP_FAST_COMPLETE;
		FALL_THROUGH;

	case EAP_FAST_COMPLETE:
		/*
		 * RFC 5422 section 3.5 - Network Access after EAP-FAST Provisioning
		 */
		if (t->pac.type && t->pac.expired) {
			REDEBUG("Rejecting expired PAC.");
			RETURN_UNLANG_HANDLED;
		}

		if (t->mode == EAP_FAST_PROVISIONING_ANON) {
			REDEBUG("Rejecting unauthenticated provisioning");
			RETURN_UNLANG_HANDLED;
		}

		/*
		 * eap_crypto_mppe_keys() is unsuitable for EAP-FAST as Cisco decided
		 * it would be a great idea to flip the recv/send keys around
		 */
		#define EAPTLS_MPPE_KEY_LEN 32
		eap_add_reply(request->parent, attr_ms_mppe_recv_key, t->msk, EAPTLS_MPPE_KEY_LEN);
		eap_add_reply(request->parent, attr_ms_mppe_send_key, &t->msk[EAPTLS_MPPE_KEY_LEN], EAPTLS_MPPE_KEY_LEN);
		eap_add_reply(request->parent, attr_eap_msk, t->msk, EAP_FAST_KEY_LEN);
		eap_add_reply(request->parent, attr_eap_emsk, t->emsk, EAP_EMSK_LEN);

		break;

	default:
		RERROR("Internal sanity check failed in EAP-FAST at %u", t->stage);
		RETURN_UNLANG_REJECT;
	}

	RETURN_UNLANG_OK;
}

static unlang_action_t eap_fast_process_tlvs(unlang_result_t *p_result, request_t *request, void *uctx)
{
	eap_session_t			*eap_session = talloc_get_type_abort(uctx, eap_session_t);
	eap_tls_session_t		*eap_tls_session = talloc_get_type_abort(eap_session->opaque, eap_tls_session_t);
	fr_tls_session_t		*tls_session = eap_tls_session->tls_session;
	eap_fast_tunnel_t		*t = talloc_get_type_abort(tls_session->opaque, eap_fast_tunnel_t);
	eap_tlv_crypto_binding_tlv_t	my_binding, *binding = NULL;
	rlm_rcode_t			rcode = RLM_MODULE_REJECT;

	/*
	 *	Cache if a Crypto-Binding TLV is required, as the loop changes t->stage when it sees a Result
	 *	TLV.
	 */
	bool				need_cryptobind = (t->stage == EAP_FAST_CRYPTOBIND_CHECK);

	fr_pair_list_foreach(&t->fast_vps, vp) {
		if (vp->da == attr_eap_fast_eap_payload) {
			return eap_fast_eap_payload(p_result, request, eap_session, tls_session, vp);
		} else if ((vp->da == attr_eap_fast_result) ||
			   (vp->da == attr_eap_fast_intermediate_result)) {
			rcode = RLM_MODULE_OK;
			t->stage = EAP_FAST_PROVISIONING;
		} else if (vp->da == attr_eap_fast_crypto_binding) {
			if (vp->vp_length == (sizeof(*binding) - 2 * sizeof(uint16_t))) {
				my_binding.tlv_type = htons(EAP_FAST_TLV_MANDATORY | attr_eap_fast_crypto_binding->attr);
				my_binding.length = htons(sizeof(*binding) - 2 * sizeof(uint16_t));
				memcpy(&my_binding.reserved, vp->vp_octets, sizeof(my_binding) - 4);
				binding = &my_binding;
			}
			continue;
		} else if (vp->da == attr_eap_fast_pac_tlv) {
			fr_pair_list_foreach(&vp->vp_group, pac_vp) {
				if (pac_vp->da == attr_eap_fast_pac_acknowledge) {
					if (pac_vp->vp_uint32 == EAP_FAST_TLV_RESULT_SUCCESS) {
						t->pac.expires = fr_time_max();
						t->pac.expired = false;
						t->stage = EAP_FAST_COMPLETE;
					}
					break;
				} else if (pac_vp->da == attr_eap_fast_pac_info_pac_type) {
					if (pac_vp->vp_uint32 != PAC_TYPE_TUNNEL) {
						RDEBUG2("only able to serve Tunnel PAC's, ignoring request");
						continue;
					}
					t->pac.send = true;
					continue;
				} else {
					RDEBUG2("ignoring unknown EAP-FAST-PAC-TLV %pP", vp);
					continue;
				}
			}
			break;
		} else {
			RDEBUG3("Ignoring %pP", vp);
			continue;
		}

		if (rcode == RLM_MODULE_REJECT) RETURN_UNLANG_REJECT;
	}

	if (need_cryptobind && !binding) {
		REDEBUG("Missing or malformed Crypto-Binding TLV");
		RETURN_UNLANG_REJECT;
	}

	if (binding) {
		if (eap_fast_crypto_binding(request, eap_session, tls_session, binding) < 0) RETURN_UNLANG_REJECT;
		t->stage = EAP_FAST_PROVISIONING;
	}

	return eap_fast_process_tlvs_result(p_result, request, uctx);
}

/*
 *	Send the tunneled challenge, once any session ticket has been written.
 */
static unlang_action_t mod_challenge_send(unlang_result_t *p_result, request_t *request, void *uctx)
{
	eap_session_t		*eap_session = talloc_get_type_abort(uctx, eap_session_t);
	eap_tls_session_t	*eap_tls_session = talloc_get_type_abort(eap_session->opaque, eap_tls_session_t);

	fr_tls_session_send(request, eap_tls_session->tls_session);
	eap_tls_request(request, eap_session);
	RETURN_UNLANG_HANDLED;
}

static unlang_action_t process_rcode(unlang_result_t *p_result, module_ctx_t const *mctx, request_t *request)
{
	eap_session_t		*eap_session = talloc_get_type_abort(mctx->rctx, eap_session_t);
	eap_tls_session_t	*eap_tls_session = talloc_get_type_abort(eap_session->opaque, eap_tls_session_t);
	fr_tls_session_t	*tls_session = eap_tls_session->tls_session;

	RDEBUG3("Tunneled request complete");

	switch (eap_session->submodule_result.rcode) {
	case RLM_MODULE_REJECT:
		p_result->rcode = RLM_MODULE_REJECT;
		return eap_tls_fail(request, eap_session);

	/*
	 *      Access-Challenge, continue tunneled conversation.
	 */
	case RLM_MODULE_HANDLED:
	{
		eap_fast_tunnel_t *t = talloc_get_type_abort(tls_session->opaque, eap_fast_tunnel_t);

		/*
		 *	The last message from the server carries any stateless session ticket.  EAP-FAST ends
		 *	with a message from the server, so the ticket and the message leave in the same EAP
		 *	request.
		 */
		if (t->result_final) {
			return fr_tls_ticket_stateless_issue(p_result, request, tls_session,
							     mod_challenge_send, eap_session);
		}
	}
		return mod_challenge_send(p_result, request, eap_session);

	/*
	 *      Success.
	 */
	case RLM_MODULE_OK:
		p_result->rcode = RLM_MODULE_OK;
		return eap_tls_success(request, eap_session, NULL);

        default:
                break;
        }

	/*
	 *      Something we don't understand: Reject it.
	 */
	p_result->rcode = RLM_MODULE_FAIL;
	return eap_tls_fail(request, eap_session);
}

/*
 * Process the inner tunnel data
 */
static unlang_action_t eap_fast_process(unlang_result_t *p_result, request_t *request,
					eap_session_t *eap_session, fr_tls_session_t *tls_session)
{
	uint8_t const		*data;
	size_t			data_len;
	eap_fast_tunnel_t	*t;

	/*
	 * Read the buffer directly, rather than copying the
	 * octets out of it.
	 */
	data_len = fr_dbuff_used(&tls_session->clean_out);
	data = fr_dbuff_start(&tls_session->clean_out);
	fr_tls_record_init(&tls_session->clean_out);

	t = talloc_get_type_abort(tls_session->opaque, eap_fast_tunnel_t);

	fr_pair_list_init(&t->fast_vps);

	/*
	 * See if the tunneled data is well formed.
	 */
	if (!eap_fast_verify(request, tls_session, data, data_len)) RETURN_UNLANG_REJECT;

	if (t->stage == EAP_FAST_TLS_SESSION_HANDSHAKE) {
		char buf[256];

		fr_assert(t->mode == EAP_FAST_UNKNOWN);

		if (strstr(SSL_CIPHER_description(SSL_get_current_cipher(tls_session->ssl),
						  buf, sizeof(buf)), "Au=None")) {
			/* FIXME enforce MSCHAPv2 - RFC 5422 section 3.2.2 */
			RDEBUG2("Using anonymous provisioning");
			t->mode = EAP_FAST_PROVISIONING_ANON;
			t->pac.send = true;
		} else {
			fr_time_t renew;

			if (SSL_session_reused(tls_session->ssl)) {
				RDEBUG2("Session Resumed from PAC");
				t->mode = EAP_FAST_NORMAL_AUTH;
			} else {
				RDEBUG2("Using authenticated provisioning");
				t->mode = EAP_FAST_PROVISIONING_AUTH;
			}

			/*
			 *	Send a new pac at 60% of the lifetime,
			 *	or if the PAC has expired, or if no lifetime was set.
			 */
			renew = fr_time_add(request->packet->timestamp,
					    fr_time_delta_wrap((fr_time_delta_unwrap(t->pac_lifetime) * 3) / 5));

			if (t->pac.expired || fr_time_eq(t->pac.expires, fr_time_wrap(0)) ||
			     fr_time_lteq(t->pac.expires, renew)) {
				t->pac.send = true;
			}
		}

		eap_fast_init_keys(request, tls_session);

		eap_fast_send_identity_request(request, tls_session, eap_session);

		t->stage = EAP_FAST_AUTHENTICATION;
		RETURN_UNLANG_HANDLED;
	}

	if (eap_fast_decode_pair(t, request, &t->fast_vps, fr_dict_root(dict_eap_fast),
				 data, data_len) < 0) RETURN_UNLANG_REJECT;

	RDEBUG2("Got Tunneled FAST TLVs");
	log_request_pair_list(L_DBG_LVL_2, request, NULL, &t->fast_vps, NULL);

	return unlang_function_push_with_result(p_result, request, eap_fast_process_tlvs, eap_fast_process_tlvs_result,
						NULL, FR_SIGNAL_NONE, UNLANG_SUB_FRAME, eap_session);
}

/** Allocate the FAST per-session data
 *
 */
static eap_fast_tunnel_t *eap_fast_alloc(TALLOC_CTX *ctx, rlm_eap_fast_t const *inst)
{
	eap_fast_tunnel_t *t = talloc_zero(ctx, eap_fast_tunnel_t);

	t->mode = EAP_FAST_UNKNOWN;
	t->stage = EAP_FAST_TLS_SESSION_HANDSHAKE;

	t->default_provisioning_method = inst->default_provisioning_method;

	t->pac_lifetime = inst->pac_lifetime;
	t->authority_identity = inst->authority_identity;
	t->a_id = inst->a_id;
	t->pac_opaque_key = (uint8_t const *)inst->pac_opaque_key;
	t->virtual_server = inst->virtual_server;

	return t;
}

static void eap_fast_session_ticket(fr_tls_session_t *tls_session, const SSL *s,
				    uint8_t *secret, int *secret_len)
{
	eap_fast_tunnel_t	*t = talloc_get_type_abort(tls_session->opaque, eap_fast_tunnel_t);
	uint8_t			seed[2 * SSL3_RANDOM_SIZE];

	fr_assert(t->pac.key);

	SSL_get_server_random(s, seed, SSL3_RANDOM_SIZE);
	SSL_get_client_random(s, &seed[SSL3_RANDOM_SIZE], SSL3_RANDOM_SIZE);

	T_PRF(t->pac.key, PAC_KEY_LENGTH, "PAC to master secret label hash",
	      seed, sizeof(seed), secret, SSL_MAX_MASTER_KEY_LENGTH);
	*secret_len = SSL_MAX_MASTER_KEY_LENGTH;
}

static int _session_secret(SSL *s, void *secret, int *secret_len,
			   UNUSED STACK_OF(SSL_CIPHER) *peer_ciphers,
			   UNUSED SSL_CIPHER const **cipher, void *arg)
{
	// FIXME enforce non-anon cipher

	request_t		*request = fr_tls_session_request(s);
	fr_tls_session_t	*tls_session = arg;
	eap_fast_tunnel_t	*t;

	if (!tls_session) return 0;

	t = talloc_get_type_abort(tls_session->opaque, eap_fast_tunnel_t);

	if (!t->pac.key) return 0;

	RDEBUG2("processing PAC-Opaque");

	eap_fast_session_ticket(tls_session, s, secret, secret_len);

	memset(t->pac.key, 0, PAC_KEY_LENGTH);
	talloc_free(t->pac.key);
	t->pac.key = NULL;

	return 1;
}

/*
 * hints from hostap:src/crypto/tls_openssl.c:fr_tls_session_ticket_ext_cb()
 *
 * N.B. we actually always tell OpenSSL we have digested the ticket so that
 *      it does not cause a fail loop and enables us to update the PAC easily
 *
 */
static int _session_ticket(SSL *s, uint8_t const *data, int len, void *arg)
{
	fr_tls_session_t	*tls_session = talloc_get_type_abort(arg, fr_tls_session_t);
	request_t		*request = fr_tls_session_request(s);
	eap_fast_tunnel_t	*t;
	fr_pair_list_t		fast_vps;
	fr_pair_t		*vp;
	char const		*errmsg;
	int			dlen, plen;
	uint16_t		length;
	eap_fast_attr_pac_opaque_t const	*opaque = (eap_fast_attr_pac_opaque_t const *) data;
	eap_fast_attr_pac_opaque_t		opaque_plaintext;

	if (!tls_session) return 0;

	fr_pair_list_init(&fast_vps);
	t = talloc_get_type_abort(tls_session->opaque, eap_fast_tunnel_t);

	RDEBUG2("PAC provided via ClientHello SessionTicket extension");
	RHEXDUMP3(data, len, "PAC-Opaque");

	/*
	 *	Check that the ticket is large enough to contain a
	 *	header, before we read the header.
	 */
	if (len < (int) sizeof(opaque->hdr)) {
		errmsg = "PAC is too small to contain a header";
		goto error;
	}

	if ((ntohs(opaque->hdr.type) & EAP_FAST_TLV_TYPE) != attr_eap_fast_pac_opaque_tlv->attr) {
		errmsg = "PAC is not of type Opaque";
error:
		RERROR("%s, sending alert to client", errmsg);
		if (fr_tls_session_alert(request, tls_session, SSL3_AL_FATAL, SSL_AD_BAD_CERTIFICATE)) {
			RERROR("too many alerts");
			return 0;
		}
		if (t->pac.key) talloc_free(t->pac.key);

		memset(&t->pac, 0, sizeof(t->pac));
		if (!fr_pair_list_empty(&fast_vps)) fr_pair_list_free(&fast_vps);
		return 1;
	}

	/*
	 * we would like to use the length of the SessionTicket
	 * but Cisco hates everyone and sends a zero padding payload
	 * so we have to use the length in the PAC-Opaque header
	 */
	length = ntohs(opaque->hdr.length);
	if (length > ((size_t) len - sizeof(opaque->hdr))) {
		errmsg = "PAC has bad length in header";
		goto error;
	}

	if (length < PAC_A_ID_LENGTH + EVP_MAX_IV_LENGTH + EVP_GCM_TLS_TAG_LEN + 1) {
		errmsg = "PAC file too short";
		goto error;
	}

	/*
	 *	eap_fast_decrypt() writes the decrypted data to
	 *	opaque_plaintext, which is a fixed-size structure on
	 *	the stack.  Bound the length by that structure, and
	 *	not by the size of the ticket that the peer sent.
	 */
	if ((size_t) length > sizeof(*opaque) - sizeof(opaque->hdr)) {
		errmsg = "PAC is too long";
		goto error;
	}

	if (memcmp(opaque->aad, t->a_id, PAC_A_ID_LENGTH)) {
		errmsg = "PAC has incorrect A_ID";
		goto error;
	}

	dlen = length - sizeof(opaque->aad) - sizeof(opaque->iv) - sizeof(opaque->tag);
	plen = eap_fast_decrypt(opaque->data, dlen, opaque->aad, PAC_A_ID_LENGTH,
			        (uint8_t const *) opaque->tag, t->pac_opaque_key, opaque->iv,
			        (uint8_t *)&opaque_plaintext);
	if (plen == -1) {
		errmsg = "PAC failed to decrypt";
		goto error;
	}

	RHEXDUMP3((uint8_t const *)&opaque_plaintext, plen, "PAC-Opaque plaintext data section");

	if (eap_fast_decode_pair(tls_session, request, &fast_vps, attr_eap_fast_pac_opaque_tlv,
				 (uint8_t *)&opaque_plaintext, plen) < 0) {
		errmsg = fr_strerror();
		goto error;
	}

	RDEBUG2("Got FAST TLVs from session ticket");
	log_request_pair_list(L_DBG_LVL_2, request, NULL, &fast_vps, NULL);

	for (vp = fr_pair_list_head(&fast_vps);
	     vp;
	     vp = fr_pair_list_next(&fast_vps, vp)) {
		if (vp->da == attr_eap_fast_pac_opaque_pac_type) {
			fr_assert(t->pac.type == 0);
			t->pac.type = vp->vp_uint16;
		} else if (vp->da == attr_eap_fast_pac_opaque_pac_lifetime) {
			fr_assert(fr_time_eq(t->pac.expires, fr_time_wrap(0)));
			t->pac.expires = fr_time_add(request->packet->timestamp, vp->vp_time_delta);
			t->pac.expired = false;
		} else if (vp->da == attr_eap_fast_pac_opaque_pac_key) {
			fr_assert(t->pac.key == NULL);
			fr_assert(vp->vp_length == PAC_KEY_LENGTH);
			t->pac.key = talloc_array(t, uint8_t, PAC_KEY_LENGTH);
			fr_assert(t->pac.key != NULL);
			memcpy(t->pac.key, vp->vp_octets, PAC_KEY_LENGTH);
		} else {
			RERROR("unknown TLV: %pP", vp);
			errmsg = "unknown TLV";
			goto error;
		}
	}

	fr_pair_list_free(&fast_vps);

	if (!t->pac.type) {
		errmsg = "PAC missing type TLV";
		goto error;
	}

	if (t->pac.type != PAC_TYPE_TUNNEL) {
		errmsg = "PAC is of not of tunnel type";
		goto error;
	}

	if (fr_time_eq(t->pac.expires, fr_time_wrap(0))) {
		errmsg = "PAC missing lifetime TLV";
		goto error;
	}

	if (!t->pac.key) {
		errmsg = "PAC missing key TLV";
		goto error;
	}

	if (!SSL_set_session_secret_cb(tls_session->ssl, _session_secret, tls_session)) {
		RERROR("Failed setting SSL session secret callback");
		return 0;
	}

	return 1;
}

static unlang_action_t mod_handshake_resume(unlang_result_t *p_result, module_ctx_t const *mctx, request_t *request)
{
	eap_session_t		*eap_session = talloc_get_type_abort(mctx->rctx, eap_session_t);
	eap_tls_session_t	*eap_tls_session = talloc_get_type_abort(eap_session->opaque, eap_tls_session_t);
	fr_tls_session_t	*tls_session = eap_tls_session->tls_session;

	if ((eap_tls_session->state == EAP_TLS_INVALID) || (eap_tls_session->state == EAP_TLS_FAIL)) {
		REDEBUG("[eap-tls process] = %s", fr_table_str_by_value(eap_tls_status_table, eap_tls_session->state, "<INVALID>"));
	} else {
		RDEBUG2("[eap-tls process] = %s", fr_table_str_by_value(eap_tls_status_table, eap_tls_session->state, "<INVALID>"));
	}

	switch (eap_tls_session->state) {
	/*
	 *	EAP-TLS handshake was successful, tell the
	 *	client to keep talking.
	 *
	 *	If this was EAP-TLS, we would just return
	 *	an EAP-TLS-Success packet here.
	 */
	case EAP_TLS_ESTABLISHED:
		fr_tls_session_send(request, tls_session);
		fr_assert(tls_session->opaque != NULL);
		break;

	/*
	 *	The TLS code is still working on the TLS
	 *	exchange, and it's a valid TLS request.
	 *	do nothing.
	 */
	case EAP_TLS_HANDLED:
		RETURN_UNLANG_HANDLED;

	/*
	 *	Handshake is done, proceed with decoding tunneled
	 *	data.
	 */
	case EAP_TLS_RECORD_RECV_COMPLETE:
		break;

	/*
	 *	Anything else: fail.
	 */
	default:
		p_result->rcode = RLM_MODULE_FAIL;
		return eap_tls_fail(request, eap_session);
	}

	/*
	 *	Session is established, proceed with decoding
	 *	tunneled data.
	 */
	RDEBUG2("Session established.  Proceeding to decode tunneled attributes");

	(void) unlang_module_yield(request, process_rcode, NULL, FR_SIGNAL_NONE, eap_session);

	return eap_fast_process(&eap_session->submodule_result, request, eap_session, tls_session);
}

/*
 *	Do authentication, by letting EAP-TLS do most of the work.
 */
static unlang_action_t mod_handshake_process(UNUSED unlang_result_t *p_result, UNUSED module_ctx_t const *mctx,
					     request_t *request)
{
	eap_session_t		*eap_session = eap_session_get(request->parent);

	/*
	 *	Setup the resumption frame to process the result
	 */
	(void)unlang_module_yield(request, mod_handshake_resume, NULL, FR_SIGNAL_NONE, eap_session);

	/*
	 *	Process TLS layer until done.
	 */
	return eap_tls_process(request, eap_session);
}

/*
 *	Send an initial eap-tls request to the peer, using the libeap functions.
 */
static unlang_action_t mod_session_init(unlang_result_t *p_result, module_ctx_t const *mctx, request_t *request)
{
	rlm_eap_fast_t const	*inst = talloc_get_type_abort_const(mctx->mi->data, rlm_eap_fast_t);
	rlm_eap_fast_thread_t	*thread = talloc_get_type_abort(mctx->thread, rlm_eap_fast_thread_t);
	eap_session_t		*eap_session = eap_session_get(request->parent);
	eap_tls_session_t 	*eap_tls_session;
	fr_tls_session_t	*tls_session;

	fr_pair_t		*vp;
	bool			client_cert;

	eap_session->tls = true;

	/*
	 *	EAP-TLS-Require-Client-Cert attribute will override
	 *	the require_client_cert configuration option.
	 */
	vp = fr_pair_find_by_da(&request->control_pairs, NULL, attr_eap_tls_require_client_cert);
	if (vp) {
		client_cert = vp->vp_uint32 ? true : false;
	} else {
		client_cert = inst->req_client_cert;
	}

	eap_session->opaque = eap_tls_session = eap_tls_session_init(request, eap_session, thread->ssl_ctx, client_cert);
	if (!eap_tls_session) RETURN_UNLANG_FAIL;

	tls_session = eap_tls_session->tls_session;

	if (inst->cipher_list) {
		RDEBUG2("Over-riding main cipher list with '%s'", inst->cipher_list);

		if (!SSL_set_cipher_list(tls_session->ssl, inst->cipher_list)) {
			REDEBUG("Failed over-riding cipher list to '%s'.  EAP-FAST will likely not work",
				inst->cipher_list);
		}
	}

	/*
	 *	Push TLV of authority_identity into tls_record
	 *	call eap_tls_compose() with args
	 *
	 *	RFC 4851 section 4.1.1
	 *	N.B. mandatory/reserved flags are not applicable here
	 */
	eap_fast_tlv_append(tls_session, attr_eap_fast_pac_info_a_id, false, PAC_A_ID_LENGTH, inst->a_id);

	/*
	 *	TLS session initialization is over.  Now handle TLS
	 *	related handshaking or application data.
	 */
	/*
	 *	eap_tls_compose() reads from clean_in, so clean_in stops
	 *	filling and starts draining for the duration of the call.
	 */
	fr_tls_record_drain(&tls_session->clean_in);

	if (eap_tls_compose(request, eap_session, EAP_TLS_START_SEND,
			    SET_START(eap_tls_session->base_flags) | EAP_FAST_VERSION,
			    &tls_session->clean_in, fr_dbuff_remaining(&tls_session->clean_in),
			    fr_dbuff_remaining(&tls_session->clean_in)) < 0) {
		talloc_free(tls_session);
		RETURN_UNLANG_FAIL;
	}

	fr_tls_record_init(&tls_session->clean_in);	/* done draining, fill it again */

	tls_session->opaque = eap_fast_alloc(tls_session, inst);
	eap_session->process = mod_handshake_process;

	if (!SSL_set_session_ticket_ext_cb(tls_session->ssl, _session_ticket, tls_session)) {
		RERROR("Failed setting SSL session ticket callback");
		RETURN_UNLANG_FAIL;
	}

	RETURN_UNLANG_HANDLED;
}

static int mod_thread_instantiate(module_thread_inst_ctx_t const *mctx)
{
	rlm_eap_fast_t		*inst = talloc_get_type_abort(mctx->mi->data, rlm_eap_fast_t);
	rlm_eap_fast_thread_t	*t = talloc_get_type_abort(mctx->thread, rlm_eap_fast_thread_t);

	t->ssl_ctx = fr_tls_ctx_alloc(inst->tls_conf, false);
	if (!t->ssl_ctx) return -1;

	return 0;
}

static int mod_thread_detach(module_thread_inst_ctx_t const *mctx)
{
	rlm_eap_fast_thread_t	*t = talloc_get_type_abort(mctx->thread, rlm_eap_fast_thread_t);

	if (likely(t->ssl_ctx != NULL)) SSL_CTX_free(t->ssl_ctx);
	t->ssl_ctx = NULL;

	return 0;
}

/*
 *	Attach the module.
 */
static int mod_instantiate(module_inst_ctx_t const *mctx)
{
	rlm_eap_fast_t		*inst = talloc_get_type_abort(mctx->mi->data, rlm_eap_fast_t);
	CONF_SECTION		*conf = mctx->mi->conf;

	inst->default_provisioning_method = eap_name2type(inst->default_provisioning_method_name);
	if (!inst->default_provisioning_method) {
		cf_log_err_by_child(conf, "default_provisioning_eap_type", "Unknown EAP type %s",
				   inst->default_provisioning_method_name);
		return -1;
	}

	eap_tls_conf_check(conf, inst->tls_conf, true);

	/*
	 *	Limit TLS version to 1.2.  More work is needed to support TLS 1.3
	 */
	if ((inst->tls_conf->tls_max_version <= (float) 0.0) || (inst->tls_conf->tls_max_version > (float) 1.2)) {
		cf_log_warn(conf, "Max TLS version supported for EAP-FAST is 1.2");
		inst->tls_conf->tls_max_version = (float) 1.2;
	}

	if (talloc_strlen(inst->pac_opaque_key) != 32) {
		cf_log_err_by_child(conf, "pac_opaque_key", "Must be 32 bytes long");
		return -1;
	}

	if (!fr_time_delta_ispos(inst->pac_lifetime)) {
		cf_log_err_by_child(conf, "pac_lifetime", "must be non-zero");
		return -1;
	}

	fr_assert(PAC_A_ID_LENGTH == MD5_DIGEST_LENGTH);

	fr_md5_calc(inst->a_id, (uint8_t const *)inst->authority_identity,
		    talloc_strlen(inst->authority_identity));

	return 0;
}

/*
 *	The module name should be the only globally exported symbol.
 *	That is, everything else should be 'static'.
 */
extern rlm_eap_submodule_t rlm_eap_fast;
rlm_eap_submodule_t rlm_eap_fast = {
	.common = {
		.magic			= MODULE_MAGIC_INIT,
		.name			= "eap_fast",

		.inst_size		= sizeof(rlm_eap_fast_t),
		.config			= submodule_config,
		.instantiate		= mod_instantiate,	/* Create new submodule instance */

		.thread_inst_size	= sizeof(rlm_eap_fast_thread_t),
		.thread_instantiate	= mod_thread_instantiate,
		.thread_detach		= mod_thread_detach,
	},
	.provides		= { FR_EAP_METHOD_FAST },
	.session_init		= mod_session_init,	/* Initialise a new EAP session */
	.tunnel			= true
};
