/*
 *   This program is is free software; you can redistribute it and/or modify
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

RCSID("$Id$")

#include "eap_teap.h"
#include "eap_teap_crypto.h"
#include <freeradius-devel/sha1.h>
#include <openssl/ssl.h>
#include <openssl/rand.h>

/*
 * TEAP-Type-{Machine,User} values from dictionary.freeradius.internal
 */
#define TEAP_TYPE_NONE		0
#define TEAP_TYPE_NAK		3

#define EAPTLS_MPPE_KEY_LEN 32

#define RDEBUGHEX(_label, _data, _length) \
do { if (fr_debug_lvl > 2) {\
	char __buf[8192];\
	__buf[0] = '\0';\
	for (size_t i = 0; (i < (size_t) _length) && ((3*i + 4) <= sizeof(__buf)); i++) {\
		sprintf(&__buf[3*i], " %02x", (uint8_t)(_data)[i]);\
	}\
	RDEBUG2("%s - hexdump(len=%zu):%s", _label, (size_t)_length, __buf);\
}} while (0)

#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
#define MIN(a,b) (((a)>(b)) ? (b) : (a))

struct crypto_binding_buffer {
	uint16_t			tlv_type;
	uint16_t			length;
	eap_tlv_crypto_binding_tlv_t	binding;
	uint8_t				eap_type;
	uint8_t				outer_tlvs[1];
} CC_HINT(__packed__);
#define CRYPTO_BINDING_BUFFER_INIT(_cbb) \
do {\
	_cbb->tlv_type = htons(EAP_TEAP_TLV_MANDATORY | EAP_TEAP_TLV_CRYPTO_BINDING);\
	_cbb->length = htons(sizeof(struct eap_tlv_crypto_binding_tlv_t));\
	_cbb->eap_type = PW_EAP_TEAP;\
} while (0)

static struct teap_imck_t imck_zeros = { };

/**
 * RFC 7170 EAP-TEAP Authentication Phase 1: Key Derivations
 */
static void eap_teap_init_keys(REQUEST *request, tls_session_t *tls_session)
{
	teap_tunnel_t *t = tls_session->opaque;

	const EVP_MD *md = SSL_CIPHER_get_handshake_digest(SSL_get_current_cipher(tls_session->ssl));
	const int md_type = EVP_MD_type(md);

	RDEBUG3("Phase 2: Using MAC %s (%d)", OBJ_nid2sn(md_type), md_type);

	RDEBUG3("Phase 2: Deriving keys");

	rad_assert(t->received_version > -1);
	rad_assert(t->imckc == 0);

	/* S-IMCK[0] = session_key_seed (RFC7170, Section 5.1) */
	eaptls_gen_keys_only(request, tls_session->ssl, "EXPORTER: teap session key seed", NULL, 0, t->imck_msk.simck, EAP_TEAP_SIMCK_LEN);
	memcpy(t->imck_emsk.simck, t->imck_msk.simck, EAP_TEAP_SIMCK_LEN);
	RDEBUGHEX("Phase 2: S-IMCK[0]", t->imck_msk.simck, EAP_TEAP_SIMCK_LEN);
}

/**
 * RFC 7170 EAP-TEAP Intermediate Compound Key Derivations - Section 5.2
 */
/**
 * RFC 7170 - Intermediate Compound Key Derivations
 */
static void eap_teap_derive_imck(REQUEST *request, tls_session_t *tls_session,
				 uint8_t *msk, size_t msklen,
				 uint8_t *emsk, size_t emsklen)
{
	teap_tunnel_t *t = tls_session->opaque;

	t->imck_emsk_available = emsklen > 0;
	t->imckc++;
	RDEBUG2("Phase 2: Calculating ICMK for round (j = %d)", t->imckc);

	uint8_t imsk_msk[EAP_TEAP_IMSK_LEN] = {0};
	uint8_t imsk_emsk[EAP_TEAP_IMSK_LEN + 32];	// +32 for EMSK overflow
	struct teap_imck_t imck_msk, imck_emsk;

	uint8_t imck_label[27] = "Inner Methods Compound Keys";	// width trims trailing \0
	struct iovec imck_seed[2] = {
		{ (void *)imck_label, sizeof(imck_label) },
		{ NULL, EAP_TEAP_IMSK_LEN }
	};

	if (msklen) {
		memcpy(imsk_msk, msk, MIN(msklen, EAP_TEAP_IMSK_LEN));
		RDEBUGHEX("Phase 2: IMSK from MSK", imsk_msk, EAP_TEAP_IMSK_LEN);
	} else {
		RDEBUGHEX("Phase 2: IMSK Zero", imsk_msk, EAP_TEAP_IMSK_LEN);
	}
	imck_seed[1].iov_base = imsk_msk;
	TLS_PRF(tls_session->ssl,
		t->imck_msk.simck, EAP_TEAP_SIMCK_LEN,
		imck_seed, ARRAY_SIZE(imck_seed),
		(uint8_t *)&imck_msk, sizeof(imck_msk));

	/* IMCK[j] 60 octets => S-IMCK[j] first 40 octets, CMK[j] last 20 octets */
	RDEBUGHEX("Phase 2: MSK S-IMCK[j]", imck_msk.simck, EAP_TEAP_SIMCK_LEN);
	RDEBUGHEX("Phase 2: MSK CMK[j]", imck_msk.cmk, EAP_TEAP_CMK_LEN);

	if (emsklen) {
		uint8_t emsk_label[20] = "TEAPbindkey@ietf.org";
		uint8_t null[1] = {0};
		uint8_t length[2] = {0,64};	/* length of 64 bytes in two bytes in network order */
		struct iovec emsk_seed[] = {
			{ (void *)emsk_label, sizeof(emsk_label) },
			{ (void *)null, sizeof(null) },
			{ (void *)length, sizeof(length) }
		};

		/*
		 *	IMSK[j] = First 32 octets of TLS-PRF(
		 *			EMSK[j],
		 *			"TEAPbindkey@ietf.org",
		 *			0x00 | 0x00 | 0x40)
		 */
		TLS_PRF(tls_session->ssl,
			emsk, emsklen,
			emsk_seed, ARRAY_SIZE(emsk_seed),
			imsk_emsk, sizeof(imsk_emsk));

		RDEBUGHEX("Phase 2: IMSK from EMSK", imsk_emsk, EAP_TEAP_IMSK_LEN);

		/*
		 *	IMCK[j] = the first 60 octets of TLS-PRF(S-IMCK[j-1],
		 *			"Inner Methods Compound Keys",
		 *			IMSK[j])
		 */
		imck_seed[1].iov_base = imsk_emsk;
		TLS_PRF(tls_session->ssl,
			t->imck_emsk.simck, EAP_TEAP_SIMCK_LEN,
			imck_seed, ARRAY_SIZE(imck_seed),
			(uint8_t *)&imck_emsk, sizeof(imck_emsk));

		/* IMCK[j] 60 octets => S-IMCK[j] first 40 octets, CMK[j] last 20 octets */
		RDEBUGHEX("Phase 2: EMSK S-IMCK[j]", imck_emsk.simck, EAP_TEAP_SIMCK_LEN);
		RDEBUGHEX("Phase 2: EMSK CMK[j]", imck_emsk.cmk, EAP_TEAP_CMK_LEN);

		memcpy(&t->imck_emsk, &imck_emsk, sizeof(imck_emsk));
	}

	/*
	 *	RFC 9930 section 6.2.2 is silent on the situation when there's no MSK and no EMSK.
	 *	wpa_supplicant uses the new CMK[j] for the Compound MAC, but keeps S-IMCK[j-1] as the key for
	 *	the session keys.  We do the same for compatability.
	 */
	if (!msklen && !emsklen) {
		memcpy(imck_msk.simck, t->imck_msk.simck, sizeof(imck_msk.simck));
		memcpy(imck_emsk.simck, t->imck_emsk.simck, sizeof(imck_emsk.simck));
	}

	memcpy(&t->imck_msk, &imck_msk, sizeof(imck_msk));
}

static void eap_teap_tlv_append(REQUEST *request, tls_session_t *tls_session, int tlv, bool mandatory, int length, const void *data)
{
	uint16_t hdr[2];
	char buf[1024];

	buf[0] = '\0';		/* an empty TLV prints nothing in the loop below */

	hdr[0] = htons(tlv | (mandatory ? EAP_TEAP_TLV_MANDATORY : 0));
	hdr[1] = htons(length);

	if ((rad_debug_lvl > 1) && ((size_t) length < sizeof(buf) / 3)) {
		DICT_ATTR const *da;

		da = dict_attrbyvalue((tlv << 8) | PW_FREERADIUS_EAP_TEAP_TLV, VENDORPEC_FREERADIUS);
		if (da) {

			for (size_t i = 0; i < (size_t) length; i++) {
				sprintf(&buf[2*i], "%02x", ((const uint8_t *)data)[i]);
			}

			RDEBUG("  %s = 0x%s", da->name, buf);
		}
	}

	tls_session->record_plus(&tls_session->clean_in, &hdr, 4);
	tls_session->record_plus(&tls_session->clean_in, data, length);
}

static void eap_teap_send_error(REQUEST *request, tls_session_t *tls_session, int error)
{
	uint32_t value;
	value = htonl(error);

	eap_teap_tlv_append(request, tls_session, EAP_TEAP_TLV_ERROR, true, sizeof(value), &value);
}

static void eap_teap_append_identity_type(REQUEST *request, tls_session_t *tls_session, int value)
{
	uint16_t identity;
	identity = htons(value);
	teap_tunnel_t *t = (teap_tunnel_t *) tls_session->opaque;

	fr_assert(value != 0);
	fr_assert(value <= 2);

	/*
	 *      We can send something, even if it isn't required.
	 */
	t->identity_types[value].sent = true;

	/*
	 *	We use this to populate &session-state:TEAP-Type-{Machine,User}
	 */
	t->identity_type = value;

	eap_teap_tlv_append(request, tls_session, EAP_TEAP_TLV_IDENTITY_TYPE, false, sizeof(identity), &identity);
}

static void eap_teap_append_result(REQUEST *request, tls_session_t *tls_session, PW_CODE code)
{
	teap_tunnel_t *t = (teap_tunnel_t *) tls_session->opaque;

	int type = (t->result_final)
			? EAP_TEAP_TLV_RESULT
			: EAP_TEAP_TLV_INTERMED_RESULT;

	char const *name = (t->result_final) ? "Result" : "Intermediate-Result";

	uint16_t state = (code == PW_CODE_ACCESS_REJECT)
			? EAP_TEAP_TLV_RESULT_FAILURE
			: EAP_TEAP_TLV_RESULT_SUCCESS;
	state = htons(state);

	char const *state_name = (code == PW_CODE_ACCESS_REJECT) ? "Failure" : "Success";

	RDEBUG("Phase 2: %s = %s", name, state_name);

	eap_teap_tlv_append(request, tls_session, type, true, sizeof(state), &state);
}

static void eap_teap_append_eap_identity_request(REQUEST *request, tls_session_t *tls_session, eap_handler_t *eap_session)
{
	eap_packet_raw_t eap_packet;

	RDEBUG("Phase 2: Sending EAP-Identity");

	eap_packet.code = PW_EAP_REQUEST;
	eap_packet.id = eap_session->eap_ds->response->id + 1;
	eap_packet.length[0] = 0;
	eap_packet.length[1] = EAP_HEADER_LEN + 1;
	eap_packet.data[0] = PW_EAP_IDENTITY;

	eap_teap_tlv_append(request, tls_session, EAP_TEAP_TLV_EAP_PAYLOAD, true, sizeof(eap_packet), &eap_packet);
}

/*
 * RFC7170 and the consequences of EID5768, EID5770 and EID5775 makes the path forward unclear,
 * so just do what hostapd does...which the IETF probably agree with anyway:
 * https://mailarchive.ietf.org/arch/msg/emu/mXzpSGEn86Zx_fa4f1uULYMhMoM/
 */
static void eap_teap_append_crypto_binding(REQUEST *request, tls_session_t *tls_session)
{
	teap_tunnel_t			*t = tls_session->opaque;
	uint8_t				mac_msk[EVP_MAX_MD_SIZE], mac_emsk[EVP_MAX_MD_SIZE];
	unsigned int			maclen = EVP_MAX_MD_SIZE;
	uint8_t				*buf;
	size_t				olen, buflen;
	struct crypto_binding_buffer	*cbb;
	uint8_t				*outer_tlvs;

	olen = tls_session->outer_tlvs_octets_server ? talloc_array_length(tls_session->outer_tlvs_octets_server) : 0;
	olen += tls_session->outer_tlvs_octets_peer ? talloc_array_length(tls_session->outer_tlvs_octets_peer) : 0;

	buflen = sizeof(struct crypto_binding_buffer) - 1/*outer_tlvs*/ + olen;

	MEM(buf = talloc_zero_array(request, uint8_t, buflen));

	cbb = (struct crypto_binding_buffer *)buf;

	CRYPTO_BINDING_BUFFER_INIT(cbb);
	cbb->binding.version = EAP_TEAP_VERSION;
	cbb->binding.received_version = t->received_version;

	cbb->binding.subtype = ((t->imck_emsk_available ? EAP_TEAP_TLV_CRYPTO_BINDING_FLAGS_CMAC_BOTH : EAP_TEAP_TLV_CRYPTO_BINDING_FLAGS_CMAC_MSK) << 4) | EAP_TEAP_TLV_CRYPTO_BINDING_SUBTYPE_REQUEST;

	RDEBUG("Phase 2: Sending Crypto-Binding Flags=%d", t->imck_emsk_available ? EAP_TEAP_TLV_CRYPTO_BINDING_FLAGS_CMAC_BOTH : EAP_TEAP_TLV_CRYPTO_BINDING_FLAGS_CMAC_MSK);

	RAND_bytes(cbb->binding.nonce, sizeof(cbb->binding.nonce));
	cbb->binding.nonce[sizeof(cbb->binding.nonce) - 1] &= ~0x01; /* RFC 7170, Section 4.2.13 */

	/*
	 *	Save the nonce so we can validate the response.
	 */
	memcpy(t->crypto_binding_nonce, cbb->binding.nonce, sizeof(t->crypto_binding_nonce));
	t->sent_crypto_binding = true;

	outer_tlvs = &cbb->outer_tlvs[0];

	if (tls_session->outer_tlvs_octets_server) {
		size_t len = talloc_array_length(tls_session->outer_tlvs_octets_server);

		memcpy(outer_tlvs, tls_session->outer_tlvs_octets_server, len);
		outer_tlvs += len;
	}

	if (tls_session->outer_tlvs_octets_peer) {
		size_t len = talloc_array_length(tls_session->outer_tlvs_octets_peer);

		memcpy(outer_tlvs, tls_session->outer_tlvs_octets_peer, len);
	}

	RDEBUGHEX("Phase 2: BUFFER for Compound MAC calculation", buf, buflen);

	const EVP_MD *md = SSL_CIPHER_get_handshake_digest(SSL_get_current_cipher(tls_session->ssl));

	/*
	 *	RFC 7170, section 5.3, both of these require zero'ed out MACs in the CB
	 *	so do not fold the condition below into this as an 'optimization'
	 */
	HMAC(md, &t->imck_msk.cmk, EAP_TEAP_CMK_LEN, buf, buflen, mac_msk, &maclen);
	if (t->imck_emsk_available) {
		HMAC(md, &t->imck_emsk.cmk, EAP_TEAP_CMK_LEN, buf, buflen, mac_emsk, &maclen);
	}

	RDEBUGHEX("Phase 2: Compound MAC (MSK)", mac_msk, sizeof(cbb->binding.msk_compound_mac));
	memcpy(cbb->binding.msk_compound_mac, &mac_msk, sizeof(cbb->binding.msk_compound_mac));

	if (t->imck_emsk_available) {
		RDEBUGHEX("Phase 2: Compound MAC (EMSK)", mac_emsk, sizeof(cbb->binding.emsk_compound_mac));
		memcpy(cbb->binding.emsk_compound_mac, &mac_emsk, sizeof(cbb->binding.emsk_compound_mac));
	}

	eap_teap_tlv_append(request, tls_session, EAP_TEAP_TLV_CRYPTO_BINDING, true, sizeof(cbb->binding), (uint8_t *)&cbb->binding);
}

/*
 * We have to be _very_ careful here as it is useful to still decode for debugging
 * responses but of course there could be _really_ bad data in here so we try to
 * work through all the errors but for wholely invalid packets we just bail early
 * with RLM_MODULE_INVALID to indicate "do not decode!"
 *  - RLM_MODULE_OK: all well
 *  - RLM_MODULE_REJECT: bad, but safe to call eap_teap_teap2vp
 *  - RLM_MODULE_INVALID: its terrible, do not touch this packet!
 */
static int eap_teap_verify(REQUEST *request, tls_session_t *tls_session, uint8_t const *data, unsigned int data_len)
{
	uint16_t attr;
	uint16_t length;
	unsigned int remaining = data_len;
	int	total = 0;
	int	num[EAP_TEAP_TLV_MAX] = {0};
	teap_tunnel_t *t = (teap_tunnel_t *) tls_session->opaque;
	uint32_t present = 0;
	uint32_t error = 0;
	uint16_t status = 0;

	rad_assert(sizeof(present) * 8 > EAP_TEAP_TLV_MAX);

	/*
	 * we compromise on debugging by making everything in this
	 * section return RLM_MODULE_INVALID but it is a *lot* safer
	 */
	while (remaining > 0) {
		if (remaining < 4) {
			REDEBUG("Phase 2: Data is too small (%u) to contain a TLV header", remaining);
			return RLM_MODULE_INVALID;
		}

		memcpy(&attr, data, sizeof(attr));
		attr = ntohs(attr) & EAP_TEAP_TLV_TYPE;

		switch (attr) {
		case EAP_TEAP_TLV_CRYPTO_BINDING:
			if (num[EAP_TEAP_TLV_CRYPTO_BINDING] > 0) {
				REDEBUG("Phase 2: Too many Crypto-Binding TLVs");
				goto unexpected;
			}
			goto update_count;

		case EAP_TEAP_TLV_BASIC_PASSWORD_AUTH_RESP:
			if (num[EAP_TEAP_TLV_BASIC_PASSWORD_AUTH_RESP] > 0) {
				REDEBUG("Phase 2: Too many Basic-Password-Auth-Resp TLVs");
				goto unexpected;
			}
			goto update_count;

		case EAP_TEAP_TLV_INTERMED_RESULT:
			if (num[EAP_TEAP_TLV_INTERMED_RESULT] > 0) {
				REDEBUG("Phase 2: Too many Intermediate-Result TLVs");
				goto unexpected;
			}
			goto update_count;

		case EAP_TEAP_TLV_EAP_PAYLOAD:
			if (num[EAP_TEAP_TLV_EAP_PAYLOAD] > 0) {
				REDEBUG("Phase 2: Too many EAP-Payload TLVs");
unexpected:
				for (int i = 0; i < EAP_TEAP_TLV_MAX; i++) {
					DICT_ATTR const *da;

					if (!(present & (1 << i))) continue;

					da = dict_attrbyvalue((i << 8) | PW_FREERADIUS_EAP_TEAP_TLV, VENDORPEC_FREERADIUS);
					if (da) {
						RDEBUG("Phase 2: - attribute %s is present", da->name);
					} else {
						RDEBUG("Phase 2: - attribute %d is present", i);
					}
				}
				eap_teap_send_error(request, tls_session, EAP_TEAP_ERR_UNEXPECTED_TLV);
				return RLM_MODULE_INVALID;
			}
			goto update_count;

		case EAP_TEAP_TLV_IDENTITY_TYPE:
		case EAP_TEAP_TLV_RESULT:
		case EAP_TEAP_TLV_NAK:
		case EAP_TEAP_TLV_ERROR:
		case EAP_TEAP_TLV_VENDOR_SPECIFIC:
update_count:
			num[attr]++;
			present |= 1 << attr;
			break;

			/*
			 *	Only the server sends Basic-Password-Auth-Req.
			 */
		case EAP_TEAP_TLV_BASIC_PASSWORD_AUTH_REQ:
			REDEBUG("Phase 2: Peer sent a Basic-Password-Auth-Req TLV, which only the server can send");
			goto unexpected;

		default:
			if ((data[0] & 0x80) != 0) {
				REDEBUG("Phase 2: Unknown mandatory TLV %02x", attr);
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
			REDEBUG2("Phase 2: TLV %u is longer than room remaining in the packet (%u > %u).", attr,
				length, remaining);
			return RLM_MODULE_INVALID;
		}

		if (attr == EAP_TEAP_TLV_ERROR) {
			if (length != 4) goto fail_length;
			error = (data[0] << 24) | (data[1] << 16) | (data[2] << 8) | data[3];
		}

		/*
		 * If there's an error, we bail out of the
		 * authentication process before allocating
		 * memory.
		 */
		if ((attr == EAP_TEAP_TLV_INTERMED_RESULT) || (attr == EAP_TEAP_TLV_RESULT)) {
			if (length != 2) {
			fail_length:
				REDEBUG("Phase 2: TLV %u is too short.  Expected 2, got %d.", attr, length);
				return RLM_MODULE_INVALID;
			}

			status = (data[0] << 8) | data[1];
			if (status == 0) goto unknown_value;
		}

		/*
		 *	1 octet length + User-Name
		 *	1 octet length + User-Password
		 */
		if (attr == EAP_TEAP_TLV_BASIC_PASSWORD_AUTH_RESP) {
			uint8_t const *p = data;
			uint16_t vlen = length;

			if (vlen <= 2) {
				REDEBUG("Phase 2: Basic-Password-Auth-Resp TLV is too short.  Expected >2, got %d.", vlen);
				return RLM_MODULE_INVALID;
			}

			/*
			 *	Can't be zero.  We must have MORE than "1 octet length + User-Name"
			 */
			if (!p[0] || ((p[0] + 1) >= vlen)) {
				REDEBUG("Phase 2: Basic-Password-Auth-Resp TLV is invalid.  User-Name field has bad lenth %u", p[0]);
				return RLM_MODULE_INVALID;
			}

			vlen -= p[0] + 1;
			if (!vlen) {
				REDEBUG("Phase 2: Basic-Password-Auth-Resp TLV is invalid.  Password field is missing");
				return RLM_MODULE_INVALID;
			}

			p += p[0] + 1;
			if (!p[0] || (p[0] >= vlen)) {
				REDEBUG("Phase 2: Basic-Password-Auth-Resp TLV is invalid.  Password field has bad lenth %u", p[0]);
				return RLM_MODULE_INVALID;
			}
		}

		if (attr == EAP_TEAP_TLV_IDENTITY_TYPE) {
			if (length != 2) goto fail_length;

			if ((data[0] != 0) || (data[1] == 0) || (data[1] > 2)) {
				REDEBUG("Phase 2: Identity-Type TLV contains invalid value %02x%02x",
				       data[0], data[1]);
				return RLM_MODULE_INVALID;
			}
		}

		/*
		 *	Check the size of Crypto-Binding TLV, and the TEAP version.
		 */
		if (attr == EAP_TEAP_TLV_CRYPTO_BINDING) {
			if (length != sizeof(eap_tlv_crypto_binding_tlv_t)) {
				REDEBUG("Phase 2: Crypto-Binding TLV has incorrect length %u", length);
				return RLM_MODULE_INVALID;
			}

			if (data[1] != EAP_TEAP_VERSION) {
				REDEBUG("Phase 2: Crypto-Binding TLV has incorrect version %u", data[1]);
				return RLM_MODULE_INVALID;
			}
		}

		/*
		 * remaining > length, continue.
		 */
		remaining -= length;
		data += length;
	}

	/*
	 *	Safe to return RLM_MODULE_REJECT now that calling eap_teap_teap2vp is safe
	 */

	/*
	 *	Check status if we have it.
	 */
	if (status) {
		if (status == EAP_TEAP_TLV_RESULT_FAILURE) {
			if (error) {
				REDEBUG("Phase 2: Received Result TLV from peer which indicates failure with error %u.  Rejecting request.", error);
			} else {
				REDEBUG("Phase 2: Received Result TLV from peer which indicates failure.  Rejecting request.");
			}
			return RLM_MODULE_REJECT;
		}

		if (status != EAP_TEAP_TLV_RESULT_SUCCESS) {
		unknown_value:
			REDEBUG("Phase 2: Received Result TLV from peer with unknown value %u.  Rejecting request.", status);
			return RLM_MODULE_REJECT;
		}
	}

	/*
	 *	Success + fatal Error = Failure
	 *
	 *	A fatal error MUST be accompanied by a Result TLV indicating Failure.  But if the other end
	 *	doesn't do that, we still tear down the session on Success + fatal error.
	 */
	if ((error >= 2000) && (error <= 2999)) {
		REDEBUG("Phase 2: Received Error TLV from peer which indicates fatal error %u.  Rejecting request.",
			error);
		return RLM_MODULE_REJECT;
	}

	/*
	 * Check if the peer mixed & matched TLVs.
	 */
	if ((num[EAP_TEAP_TLV_NAK] > 0) && (num[EAP_TEAP_TLV_NAK] != total)) {
		REDEBUG("Phase 2: NAK TLV was sent along with non-NAK TLVs.  Rejecting request.");
		return RLM_MODULE_REJECT;
	}

	/*
	 * RFC7170 EID5844 says we can have Intermediate-Result and Result TLVs all in one
	 */

	/*
	 * Check mandatory or not mandatory TLVs.
	 */
	switch (t->stage) {
	case TLS_SESSION_HANDSHAKE:
		if (present) {
			REDEBUG("Phase 2: Unexpected TLVs in TLS Session Handshake stage");
			return RLM_MODULE_REJECT;
		}
		break;
	case AUTHENTICATION:
		if (present & ~((1 << EAP_TEAP_TLV_IDENTITY_TYPE) | (1 << EAP_TEAP_TLV_EAP_PAYLOAD) | (1 << EAP_TEAP_TLV_CRYPTO_BINDING) | (1 << EAP_TEAP_TLV_INTERMED_RESULT) | (1 << EAP_TEAP_TLV_RESULT) | (1 << EAP_TEAP_TLV_BASIC_PASSWORD_AUTH_RESP))) {
			REDEBUG("Phase 2: Unexpected TLVs in authentication stage");
			return RLM_MODULE_REJECT;
		}

		/*
		 *	A password request must yield a password response.
		 */
		if (t->sent_basic_password && ((present & (1 << EAP_TEAP_TLV_BASIC_PASSWORD_AUTH_RESP)) == 0)) {
			REDEBUG("Phase 2: Sent Basic-Password-Auth-Req but reply does not contain Basic-Password-Auth-Resp");
			return RLM_MODULE_REJECT;
		}

		/*
		 *	Reject a password response without a password request.
		 */
		if (!t->sent_basic_password && ((present & (1 << EAP_TEAP_TLV_BASIC_PASSWORD_AUTH_RESP)) != 0)) {
			REDEBUG("Phase 2: Received Basic-Password-Auth-Resp, but we did not send Basic-Password-Auth-Req");
			return RLM_MODULE_REJECT;
		}

		/*
		 *	If we have Identity-Type, the packet must also
		 *	contain either EAP-Payload or
		 *	Basic-Password-Auth-Resp.
		 */
		if (((present & (1 << EAP_TEAP_TLV_IDENTITY_TYPE)) != 0) &&
		    ((present & (1 << EAP_TEAP_TLV_EAP_PAYLOAD)) == 0) &&
		    ((present & (1 << EAP_TEAP_TLV_BASIC_PASSWORD_AUTH_RESP)) == 0)) {
			REDEBUG("Phase 2: Received Identity-Type without EAP-Payload or Basic-Password-Auth-Resp");
			return RLM_MODULE_REJECT;
		}

		break;
	case PROVISIONING:
		if (present & ~((1 << EAP_TEAP_TLV_RESULT) | (1 << EAP_TEAP_TLV_CRYPTO_BINDING) | (1 << EAP_TEAP_TLV_INTERMED_RESULT))) {
			REDEBUG("Phase 2: Unexpected TLVs in provisioning stage");
			return RLM_MODULE_REJECT;
		}
		break;
	case COMPLETE:
		/*
		 *	We allow signalling TLVs in the COMPLETE state.
		 */
		present &= ~((1 << EAP_TEAP_TLV_CRYPTO_BINDING) | (1 << EAP_TEAP_TLV_INTERMED_RESULT) |
			     (1 << EAP_TEAP_TLV_RESULT) | (1 << EAP_TEAP_TLV_ERROR));
		if (present) {
			REDEBUG("Phase 2: Unexpected TLVs in complete stage");
			return RLM_MODULE_REJECT;
		}
		break;
	default:
		REDEBUG("Phase 2: Internal error, invalid stage %d", t->stage);
		return RLM_MODULE_REJECT;
	}

	/*
	 * We got this far.  It looks OK.
	 */
	return RLM_MODULE_OK;
}

static ssize_t eap_teap_decode_vp(TALLOC_CTX *request, DICT_ATTR const *parent,
				  uint8_t const *data, size_t const attr_len, VALUE_PAIR **out)
{
	int8_t			tag = TAG_NONE;
	VALUE_PAIR		*vp;
	uint8_t const		*p = data;

	/*
	 *	FIXME: Attrlen can be larger than 253 for extended attrs!
	 */
	if (!parent || !out ) {
		RERROR("eap_teap_decode_vp: Invalid arguments");
		return -1;
	}
	*out = NULL;

	/*
	 *	Silently ignore zero-length attributes.
	 */
	if (attr_len == 0) return 0;

	if (attr_len < dict_attr_sizes[parent->type][0]) {
		REDEBUG("TLV %s has invalid length %lu < %lu", parent->name, attr_len, dict_attr_sizes[parent->type][0]);
		return -1;
	}

	if (attr_len > dict_attr_sizes[parent->type][1]) {
		REDEBUG("TLV %s has invalid length %lu > %lu", parent->name, attr_len, dict_attr_sizes[parent->type][1]);
		return -1;
	}

	/*
	 *	And now that we've verified the basic type
	 *	information, decode the actual p.
	 */
	vp = fr_pair_afrom_da(request, parent);
	if (!vp) return -1;

	vp->vp_length = attr_len;
	vp->tag = tag;

	switch (parent->type) {
	case PW_TYPE_STRING:
		fr_pair_value_bstrncpy(vp, p, attr_len);
		break;

	case PW_TYPE_OCTETS:
		fr_pair_value_memcpy(vp, p, attr_len);
		break;

	case PW_TYPE_ABINARY:
		if (vp->vp_length > sizeof(vp->vp_filter)) {
			vp->vp_length = sizeof(vp->vp_filter);
		}
		memcpy(vp->vp_filter, p, vp->vp_length);
		break;

	case PW_TYPE_BYTE:
		vp->vp_byte = p[0];
		break;

	case PW_TYPE_SHORT:
		vp->vp_short = (p[0] << 8) | p[1];
		break;

	case PW_TYPE_INTEGER:
	case PW_TYPE_SIGNED:	/* overloaded with vp_integer */
		memcpy(&vp->vp_integer, p, 4);
		vp->vp_integer = ntohl(vp->vp_integer);
		break;

	case PW_TYPE_INTEGER64:
		memcpy(&vp->vp_integer64, p, 8);
		vp->vp_integer64 = ntohll(vp->vp_integer64);
		break;

	case PW_TYPE_DATE:
		memcpy(&vp->vp_date, p, 4);
		vp->vp_date = ntohl(vp->vp_date);
		break;

	case PW_TYPE_ETHERNET:
		memcpy(vp->vp_ether, p, 6);
		break;

	case PW_TYPE_IPV4_ADDR:
		memcpy(&vp->vp_ipaddr, p, 4);
		break;

	case PW_TYPE_IFID:
		memcpy(vp->vp_ifid, p, 8);
		break;

	case PW_TYPE_IPV6_ADDR:
		memcpy(&vp->vp_ipv6addr, p, 16);
		break;

	case PW_TYPE_IPV6_PREFIX:
		/*
		 *	FIXME: double-check that
		 *	(vp->vp_octets[1] >> 3) matches vp->vp_length + 2
		 */
		memcpy(vp->vp_ipv6prefix, p, vp->vp_length);
		if (vp->vp_length < 18) {
			memset(((uint8_t *)vp->vp_ipv6prefix) + vp->vp_length, 0,
			       18 - vp->vp_length);
		}
		break;

	case PW_TYPE_IPV4_PREFIX:
		/* FIXME: do the same double-check as for IPv6Prefix */
		memcpy(vp->vp_ipv4prefix, p, vp->vp_length);

		/*
		 *	/32 means "keep all bits".  Otherwise, mask
		 *	them out.
		 */
		if ((p[1] & 0x3f) > 32) {
			uint32_t addr, mask;

			memcpy(&addr, vp->vp_octets + 2, sizeof(addr));
			mask = 1;
			mask <<= (32 - (p[1] & 0x3f));
			mask--;
			mask = ~mask;
			mask = htonl(mask);
			addr &= mask;
			memcpy(vp->vp_ipv4prefix + 2, &addr, sizeof(addr));
		}
		break;

	default:
		RERROR("eap_teap_decode_vp: type %d Internal sanity check  %d ", parent->type, __LINE__);
		fr_pair_list_free(&vp);
		return -1;
	}

	vp->type = VT_DATA;
	*out = vp;
	return attr_len;
}


VALUE_PAIR *eap_teap_teap2vp(REQUEST *request, UNUSED SSL *ssl, uint8_t const *data, size_t data_len,
                             DICT_ATTR const *teap_da, vp_cursor_t *out)
{
	uint16_t	attr;
	uint16_t	length;
	size_t		data_left = data_len;
	VALUE_PAIR	*first = NULL;
	VALUE_PAIR	*vp = NULL;
	DICT_ATTR const *da;
	vp_cursor_t	cursor;

	if (!teap_da) {
		teap_da = dict_attrbyvalue(PW_FREERADIUS_EAP_TEAP_TLV, VENDORPEC_FREERADIUS);
		rad_assert(teap_da != NULL);
	}

	if (!out) {
		out = &cursor;
		fr_cursor_init(out, &first);
	}

	/*
	 * Decode the TLVs
	 */
	while (data_left > 0) {
		ssize_t decoded;

		if (data_left < 4) {
			REDEBUG2("Data is too short for TLV header");
			return NULL;
		}

		/* FIXME do something with mandatory */

		memcpy(&attr, data, sizeof(attr));
		attr = ntohs(attr) & EAP_TEAP_TLV_TYPE;

		memcpy(&length, data + 2, sizeof(length));
		length = ntohs(length);

		data += 4;
		data_left -= 4;

		if (length > data_left) {
			REDEBUG2("TLV header Length field overflows available data");
			return NULL;
		}

		/*
		 *	eap_teap_verify() checks TLVs by their full 14-bit type, but the dictionary lookup
		 *	below keeps only the low 8 bits of the type.  We therefore ignore types which are
		 *	known to be invalid.
		 */
		if (attr > 0xff) {
			RDEBUG3("Phase 2: Skipping unknown attribute %u", attr);
			goto next_attr;
		}

		/*
		 *	Look up the TLV.
		 *
		 *	For now, if it doesn't exist, ignore it.
		 */
		da = dict_attrbyparent(teap_da, attr, teap_da->vendor);
		if (!da) {
			RDEBUG3("Phase 2: Skipping unknown attribute %u", attr);
			goto next_attr;
		}
		if (da->type == PW_TYPE_TLV) {
			RDEBUG3("Phase 2: Skipping unsupported TLV %s", da->name);
			goto next_attr;
		}

		decoded = eap_teap_decode_vp(request, da, data, length, &vp);
		if (decoded < 0) {
			REDEBUG3("Phase 2: Failed decoding %s: %s", da->name, fr_strerror());
			goto next_attr;
		}

		/*
		 *	Zero-length TLVs are ignored, and do not create a VP.  Merging
		 *	the VP from the previous TLV would link that VP to itself.
		 */
		if (!decoded) goto next_attr;

		fr_cursor_merge(out, vp);

	next_attr:
		while (fr_cursor_next(out)) {
			/* nothing */
		}

		data += length;
		data_left -= length;
	}

	/*
	 * We got this far.  It looks OK.
	 */
	return first;
}


static void eapteap_copy_request_to_tunnel(REQUEST *request, REQUEST *fake) {
	VALUE_PAIR *copy, *vp;
	vp_cursor_t cursor;

	for (vp = fr_cursor_init(&cursor, &request->packet->vps);
		 vp;
		 vp = fr_cursor_next(&cursor)) {
		/*
		 * The attribute is a server-side thingy,
		 * don't copy it.
		 */
		if ((vp->da->attr > 255) && (((vp->da->attr >> 16) & 0xffff) == 0)) {
			continue;
		}

		/*
		 * The outside attribute is already in the
		 * tunnel, don't copy it.
		 *
		 * This works for BOTH attributes which
		 * are originally in the tunneled request,
		 * AND attributes which are copied there
		 * from below.
		 */
		if (fr_pair_find_by_da(fake->packet->vps, vp->da, TAG_ANY)) continue;

		/*
		 *	Some attributes are handled specially.
		 */
		if (!vp->da->vendor) switch (vp->da->attr) {
			/*
			 * NEVER copy Message-Authenticator,
			 * EAP-Message, or State.  They're
			 * only for outside of the tunnel.
			 */
		case PW_USER_NAME:
		case PW_USER_PASSWORD:
		case PW_CHAP_PASSWORD:
		case PW_CHAP_CHALLENGE:
		case PW_PROXY_STATE:
		case PW_MESSAGE_AUTHENTICATOR:
		case PW_EAP_MESSAGE:
		case PW_STATE:
			continue;

			/*
			 * By default, copy it over.
			 */
		default:
			break;
		}

		/*
		 * Don't copy from the head, we've already
		 * checked it.
		 */
		copy = fr_pair_list_copy_by_num(fake->packet, vp, vp->da->attr, vp->da->vendor, TAG_ANY);
		fr_pair_add(&fake->packet->vps, copy);
	}
}

static const char *stage_name[] = {
	"TLS session handshake",
	"Authentication",
	"Provisioning",
	"Complete"
};

/*
 * Use a reply packet to determine what to do.
 */
static rlm_rcode_t CC_HINT(nonnull) process_reply(eap_handler_t *eap_session,
						  tls_session_t *tls_session,
						  REQUEST *request, RADIUS_PACKET *reply)
{
	rlm_rcode_t			rcode = RLM_MODULE_REJECT;
	VALUE_PAIR			*vp;
	vp_cursor_t			cursor;
	uint8_t				msk[2 * EAPTLS_MPPE_KEY_LEN] = {0}, emsk[2 * EAPTLS_MPPE_KEY_LEN] = {0};
	size_t				msklen = 0, emsklen = 0;
	bool				doing_eap, msk1, msk2;
	bool				sent_identity_type = false;
	bool				got_mschap2_success = false;

	teap_tunnel_t	*t = tls_session->opaque;

	rad_assert(eap_session->request == request);

	RDEBUG("Phase 2: Stage %s", stage_name[t->stage]);

	/*
	 *	If the response packet was Access-Accept, then we're
	 *	OK.  If not, die horribly.
	 *
	 *	FIXME: EAP-Messages can only start with 'identity',
	 *	NOT 'eap start', so we should check for that....
	 */
	switch (reply->code) {
	case PW_CODE_ACCESS_ACCEPT:
		RDEBUG("Phase 2: Got tunneled Access-Accept");
		msk1 = msk2 = false;

		for (vp = fr_cursor_init(&cursor, &reply->vps); vp; vp = fr_cursor_next(&cursor)) {
			if (vp->da->vendor == 0) {
				if (vp->da->attr == PW_EAP_EMSK) {
					emsklen = MIN(vp->vp_length, sizeof(emsk));
					memcpy(emsk, vp->vp_octets, emsklen);
					continue;
				}

				if (vp->da->attr == PW_EAP_MSK) {
					msk1 = msk2 = true;
					msklen = MIN(vp->vp_length, sizeof(msk));
					memcpy(msk, vp->vp_octets, msklen);
					continue;
				}
			}

			if (msk1 && msk2 && emsklen) break;

			if (vp->da->vendor != VENDORPEC_MICROSOFT) continue;

			switch (vp->da->attr) {
			case PW_MSCHAP_MPPE_SEND_KEY:
				if (vp->vp_length == EAPTLS_MPPE_KEY_LEN) {
					if (msk2) {
						fr_assert(memcmp(&msk[EAPTLS_MPPE_KEY_LEN], vp->vp_octets, EAPTLS_MPPE_KEY_LEN) == 0);
					} else {
						memcpy(&msk[EAPTLS_MPPE_KEY_LEN], vp->vp_octets, EAPTLS_MPPE_KEY_LEN);
						msk2 = true;
					}

				} else if (vp->vp_length == CHAP_VALUE_LENGTH) { /* reversed, like EAP-FAST */
					msk2 = true;
					memcpy(msk, vp->vp_octets, CHAP_VALUE_LENGTH);

				} else {
				wrong_length:
					REDEBUG("Phase 2: Found %s with incorrect length.  Expected %u or %u, got %zu",
						vp->da->name, CHAP_VALUE_LENGTH, EAPTLS_MPPE_KEY_LEN, vp->vp_length);
					return RLM_MODULE_INVALID;
				}

				RDEBUGHEX("Phase 2: MSCHAP-MPPE-Send-Key", vp->vp_octets, vp->vp_length);
				msklen += vp->vp_length;
				break;

			case PW_MSCHAP_MPPE_RECV_KEY:
				if (vp->vp_length == EAPTLS_MPPE_KEY_LEN) {
					if (msk1) {
						fr_assert(memcmp(msk, vp->vp_octets, EAPTLS_MPPE_KEY_LEN) == 0);
					} else {
						memcpy(msk, vp->vp_octets, EAPTLS_MPPE_KEY_LEN);
						msk1 = true;
					}

				} else if (vp->vp_length == CHAP_VALUE_LENGTH) {
					msk1 = true;
					memcpy(&msk[CHAP_VALUE_LENGTH], vp->vp_octets, CHAP_VALUE_LENGTH);
				} else {
					goto wrong_length;
				}

				RDEBUGHEX("Phase 2: MSCHAP-MPPE-Recv-Key", vp->vp_octets, vp->vp_length);
				msklen += vp->vp_length;
				break;

			case PW_MSCHAP2_SUCCESS:
				RDEBUG("Phase 2: Got %s, tunneling it to the client in a challenge", vp->da->name);
				got_mschap2_success = true;
				break;

			default:
				break;
			}
		}

		/*
		 *	The cursor above caches the next pair in the list.  Deleting or moving pairs while the
		 *	loop runs frees the pair which the cursor is pointing to.  Once the loop has read the
		 *	MPPE keys, is safe to delete them.
		 */
		if (got_mschap2_success && t->use_tunneled_reply) {
			/*
			 *	Clean up the tunneled reply.
			 */
			fr_pair_delete_by_num(&reply->vps, PW_PROXY_STATE, 0, TAG_ANY);
			fr_pair_delete_by_num(&reply->vps, PW_EAP_MESSAGE, 0, TAG_ANY);
			fr_pair_delete_by_num(&reply->vps, PW_MESSAGE_AUTHENTICATOR, 0, TAG_ANY);

			/*
			 *	Delete MPPE keys & encryption policy.  We don't
			 *	want these here.
			 */
			fr_pair_delete_by_num(&reply->vps, 7, VENDORPEC_MICROSOFT, TAG_ANY);
			fr_pair_delete_by_num(&reply->vps, 8, VENDORPEC_MICROSOFT, TAG_ANY);
			fr_pair_delete_by_num(&reply->vps, 16, VENDORPEC_MICROSOFT, TAG_ANY);
			fr_pair_delete_by_num(&reply->vps, 17, VENDORPEC_MICROSOFT, TAG_ANY);

			fr_pair_list_free(&t->accept_vps); /* for proxying MS-CHAP2 */
			fr_pair_list_mcopy_by_num(t, &t->accept_vps, &reply->vps, 0, 0, TAG_ANY);
			rad_assert(!reply->vps);
		}

		if ((msk1 && msk2) || emsklen || t->sent_basic_password) t->authenticated = true;

		if (t->use_tunneled_reply) {
			/*
			 *	Clean up the tunneled reply.
			 */
			fr_pair_delete_by_num(&reply->vps, PW_EAP_EMSK, 0, TAG_ANY);
			fr_pair_delete_by_num(&reply->vps, PW_EAP_MSK, 0, TAG_ANY);
			fr_pair_delete_by_num(&reply->vps, PW_EAP_SESSION_ID, 0, TAG_ANY);
		}

		/*
		 *	RFC 9930 section 6.2.1: a round with Basic-Password-Auth, or with
		 *	no MSK or EMSK, uses IMSK[j] = all zeroes.  The round still
		 *	counts as round j, so derive IMCK[j] for every successful round.
		 */
		if ((msk1 && msk2) || emsklen || t->sent_basic_password) {
			eap_teap_derive_imck(request, tls_session, msk, msklen, emsk, emsklen);
		}

		if (t->authenticated) {
			/*
			 * When skipping the first round, Windows uses an unknown crypto-binding
			 * calculation if you send it one. So we do not.
			 */
			eap_teap_append_crypto_binding(request, tls_session);

			/*
			 * The effect of sending an Intermediate-Result (even failure) causes
			 * Windows to respond with a Error=Unexpected-TLVs and Result=Failure
			 * so only send this when we include a crypto-binding.
			 */
			eap_teap_append_result(request, tls_session, reply->code);
		}

		vp = fr_pair_find_by_num(request->state, PW_EAP_TEAP_TLV_IDENTITY_TYPE, VENDORPEC_FREERADIUS, TAG_ANY);
		if (vp) {
			if (!vp->vp_short || (vp->vp_short > 2)) {
				REDEBUG("Invalid value in &session-state.Identity-Type = %d", vp->vp_short);
				goto fail;
			}

			RDEBUG("Phase 2: Continuing with Identity-Type = %s",
			       (vp->vp_short == EAP_TEAP_IDENTITY_TYPE_USER) ? "User" : "Machine");

			/* RFC3748, Section 2.1 - does not explictly tell us to but we need to eat the EAP-Success */
			fr_pair_delete_by_num(&reply->vps, PW_EAP_MESSAGE, 0, TAG_ANY);

			/* new identity */
			talloc_free(t->username);
			t->username = NULL;

			t->sent_basic_password = false;

			/* RFC7170, Appendix C.6 */
			eap_teap_append_identity_type(request, tls_session, vp->vp_short);
			sent_identity_type = true;

			if (t->default_method || ((vp->vp_short == EAP_TEAP_IDENTITY_TYPE_USER || vp->vp_short == EAP_TEAP_IDENTITY_TYPE_MACHINE) && t->eap_method[vp->vp_short])) {
				eap_teap_append_eap_identity_request(request, tls_session, eap_session);
			}

			if (!t->auto_chain) goto challenge;

			if (!(t->default_method || ((vp->vp_short == EAP_TEAP_IDENTITY_TYPE_USER || vp->vp_short == EAP_TEAP_IDENTITY_TYPE_MACHINE) && t->eap_method[vp->vp_short]))) {
				RDEBUG("Phase 2: No %s EAP methods configured - assuming password",
				       (vp->vp_short == EAP_TEAP_IDENTITY_TYPE_USER) ? "User" : "Machine");

				vp = fr_pair_afrom_num(reply, PW_EAP_TEAP_TLV_BASIC_PASSWORD_AUTH_REQ, VENDORPEC_FREERADIUS);
				if (vp) {
					fr_pair_add(&reply->vps, vp);
					t->sent_basic_password = true;
				} else {
					RERROR("Failed adding attribute &reply:FreeRADIUS-EAP-TEAP-Basic-Password-Auth-Req");
					goto fail;
				}
			}

			/*
			 *	Always challenge, as we're sending EAP-Identity.
			 */
			goto challenge;
		}

		/*
		 *	If no inner method succeeded, then authentication as a whole has failed.
		 */
		if (!t->authenticated) {
			REDEBUG("Phase 2: No inner authentication succeeded - rejecting the session");
			goto fail;
		}

		RDEBUG("Phase 2: All inner authentications have succeeded");

		t->sent_basic_password = false;

		t->result_final = true;
		eap_teap_append_result(request, tls_session, reply->code);

		tls_session->authentication_success = true;
		rcode = RLM_MODULE_OK;

		break;

	case PW_CODE_ACCESS_REJECT:
		RDEBUG("Phase 2: Got tunneled Access-Reject");

	fail:
		eap_teap_append_result(request, tls_session, PW_CODE_ACCESS_REJECT);
		rcode = RLM_MODULE_REJECT;
		break;

	/*
	 * Handle Access-Challenge, but only if we
	 * send tunneled reply data.  This is because
	 * an Access-Challenge means that we MUST tunnel
	 * a Reply-Message to the client.
	 */
	case PW_CODE_ACCESS_CHALLENGE:
		RDEBUG("Phase 2: Got tunneled Access-Challenge");
challenge:
		/*
		 *	Keep the State attribute, if necessary.
		 *
		 *	Get rid of the old State, too.
		 */
		fr_pair_list_free(&t->state);
		fr_pair_list_mcopy_by_num(t, &t->state, &reply->vps, PW_STATE, 0, TAG_ANY);

		t->sent_basic_password = false;
		doing_eap = false;

		/*
		 *	Copy the EAP-Message back to the tunnel.  Note
		 *	that there can only be one EAP-Message
		 *	attribute.  The RADIUS encoder takes care of
		 *	splitting it into multiple chunks in a RADIUS
		 *	packet.
		 *
		 *	For TEAP, we can only send one EAP-Payload TLV
		 *	in a packet.
		 */
		vp = fr_pair_find_by_num(reply->vps, PW_EAP_MESSAGE, 0, TAG_ANY);
		if (vp) {
			doing_eap = true;
			eap_teap_tlv_append(request, tls_session, EAP_TEAP_TLV_EAP_PAYLOAD, true, vp->vp_length, vp->vp_octets);
		}

		/*
		 *	When chaining, we 'goto challenge' and can use
		 *	that to now signal back to unlang that a
		 *	method has completed and we can now move to
		 *	the next
		 */
		rcode = reply->code == PW_CODE_ACCESS_CHALLENGE ? RLM_MODULE_HANDLED : RLM_MODULE_OK;

		/*
		 *	The next identity in an auto-chain may use a
		 *	password.  The request has to go out with the
		 *	Identity-Type, and sent_basic_password has to stay
		 *	set, or eap_teap_verify() rejects the response.
		 */
		if (!doing_eap) {
			vp = fr_pair_find_by_num(reply->vps, PW_EAP_TEAP_TLV_BASIC_PASSWORD_AUTH_REQ, VENDORPEC_FREERADIUS, TAG_ANY);
			if (!vp) {
				if (!sent_identity_type) RWDEBUG("Phase 2: Not configured to use EAP or passwords.  Authentication will likely fail.");
				break;
			}

			t->sent_basic_password = true;

			RDEBUG("Phase 2: Sending Basic-Password-Auth-Req");
			eap_teap_tlv_append(request, tls_session, EAP_TEAP_TLV_BASIC_PASSWORD_AUTH_REQ, true, vp->vp_length, vp->vp_strvalue);
		}

		break;

	default:
		RDEBUG("Phase 2: Unknown RADIUS packet type %d: rejecting tunneled user", reply->code);
		rcode = RLM_MODULE_INVALID;
		break;
	}


	return rcode;
}

static PW_CODE eap_teap_phase2(REQUEST *request, eap_handler_t *eap_session,
			       tls_session_t *tls_session, REQUEST *fake)
{
	PW_CODE			code = PW_CODE_ACCESS_REJECT;
	rlm_rcode_t		rcode;
	VALUE_PAIR		*tvp;
	teap_tunnel_t		*t = (teap_tunnel_t *)tls_session->opaque;
	int			eap_method = 0;
	uint16_t		result_attr = t->identity_type == EAP_TEAP_IDENTITY_TYPE_MACHINE ? PW_TEAP_TYPE_MACHINE : PW_TEAP_TYPE_USER;

	RDEBUG3("Phase 2: Processing received EAP Payload");

	RDEBUG("Phase 2: Got tunneled request");
	rdebug_pair_list(L_DBG_LVL_1, request, fake->packet->vps, NULL);

	/*
	 * Tell the request that it's a fake one.
	 */
	fr_pair_make(fake->packet, &fake->packet->vps, "Freeradius-Proxied-To", "127.0.0.1", T_OP_EQ);

	/*
	 * No User-Name in the stored data, look for
	 * an EAP-Identity, and pull it out of there.
	 */
	if (!t->username) {
		tvp = fr_pair_find_by_num(fake->packet->vps, PW_EAP_MESSAGE, 0, TAG_ANY);
		if (tvp &&
		    (tvp->vp_length >= EAP_HEADER_LEN + 2) &&
		    (tvp->vp_strvalue[0] == PW_EAP_RESPONSE) &&
		    (tvp->vp_strvalue[EAP_HEADER_LEN] == PW_EAP_IDENTITY) &&
		    (tvp->vp_strvalue[EAP_HEADER_LEN + 1] != 0)) {
			/*
			 * Create & remember a User-Name
			 */
			t->username = fr_pair_make(t, NULL, "User-Name", NULL, T_OP_EQ);
			rad_assert(t->username != NULL);

			fr_pair_value_bstrncpy(t->username, tvp->vp_octets + 5, tvp->vp_length - 5);

			RDEBUG("Phase 2: Got tunneled identity of %s", t->username->vp_strvalue);

		} else if (!fake->username) {
			/*
			 * Don't reject the request outright,
			 * as it's permitted to do EAP without
			 * user-name.
			 */
			RWDEBUG2("Phase 2: No EAP-Identity found to start EAP conversation");
		}
	} /* else there WAS a t->username */

	if (t->username && !fake->username) {
		tvp = fr_pair_list_copy(fake->packet, t->username);
		if (tvp) {
			fr_pair_add(&fake->packet->vps, tvp);
			fake->username = tvp;
		}
	}

	/*
	 *	Add the State attribute, too, if it exists.
	 */
	if (t->state) {
		tvp = fr_pair_list_copy(fake->packet, t->state);
		if (tvp) fr_pair_add(&fake->packet->vps, tvp);
	}

	if (t->stage == AUTHENTICATION) {
		VALUE_PAIR *vp;

		eap_method = t->default_method;

		RDEBUG2("Phase 2: Authentication");

		/*
		 *	See which method we're doing.  If we're told to do a particular kind of identity
		 *	check, AND there's not any EAP-Type already set, THEN do it.
		 */
		vp = fr_pair_find_by_num(fake->packet->vps, PW_EAP_TEAP_TLV_IDENTITY_TYPE, VENDORPEC_FREERADIUS, TAG_ANY);
		if (vp && (!vp->vp_short || (vp->vp_short > 2))) {
			REDEBUG("Invalid value in &request.Identity-Type = %d", vp->vp_short);
			goto fail;
		}

		if (vp) {
			VALUE_PAIR *vp_config;
			uint16_t identity_type_received = vp->vp_short;
repeat:
			vp_config = fr_pair_find_by_num(request->state, PW_EAP_TEAP_TLV_IDENTITY_TYPE, VENDORPEC_FREERADIUS, TAG_ANY);

			if (vp_config && !(vp_config->vp_short == EAP_TEAP_IDENTITY_TYPE_USER || vp_config->vp_short == EAP_TEAP_IDENTITY_TYPE_MACHINE)) {
				REDEBUG("Invalid value in &session-state.Identity-Type = %d", vp_config->vp_short);
				goto fail;
			}

			if (vp_config) {
				const char *identity_type_str = vp_config->vp_short == EAP_TEAP_IDENTITY_TYPE_USER ? "User" : "Machine";
				uint16_t identity_type_requested = vp_config->vp_short;

				/*
				 *	We sent a method, and didn't receive it.  If
				 *	the method is required, then complain.
				 *	Otherwise, it's OK to send it and not get a
				 *	response.
				 */
				if (t->identity_types[identity_type_requested].sent &&
				    (identity_type_received != identity_type_requested)) {
					if (t->identity_types[identity_type_requested].required) {
						REDEBUG("Phase 2: We sent Identity-Type = %s, but the supplicant did not use that method - rejecting the session", identity_type_str);
fail:
						vp = fr_pair_afrom_num(fake, PW_AUTH_TYPE, 0);
						if (vp) {
							fr_pair_add(&fake->config, vp);
							vp->vp_integer = PW_AUTH_TYPE_REJECT;
						}
						goto done;
					}

					RWDEBUG("Phase 2: We sent Identity-Type = %s, but the supplicant did not use that method - skipping optional method", identity_type_str);
					RDEBUG("Phase 2: Deleting &session-state:FreeRADIUS-EAP-TEAP-Identity-Type += %s", identity_type_str);
					fr_pair_delete(&request->state, vp_config);

					tvp = fr_pair_afrom_num(request->state_ctx, result_attr, 0);
					if (tvp) {
						fr_pair_add(&request->state, tvp);
						tvp->vp_integer = TEAP_TYPE_NAK;
					}

					goto repeat;
				}

				/*
				 *      Delete the &session-state:FreeRADIUS-EAP-TEAP-TLV-Identity-Type
				 *      which we found.
				 *
				 *      If there are more than one, then the
				 *      next round will pick up the next one.
				 */
				RDEBUG("Phase 2: Deleting &session-state:FreeRADIUS-EAP-TEAP-Identity-Type += %s",
					(identity_type_requested == EAP_TEAP_IDENTITY_TYPE_USER) ? "User" : "Machine");
				fr_pair_delete(&request->state, vp_config);

				/*
				 *	handle differing implementation behaviour around optional methods
				 */
				if (!t->identity_types[identity_type_requested].required) {
					vp = fr_pair_find_by_num(fake->packet->vps, PW_EAP_MESSAGE, 0, TAG_ANY);

					/*
					 * wpa_supplicant continues the authentication even when there are no remaining
					 * methods configured for it but without providing any credentials, so we finish
					 */
					if (t->identities_remaining == 1 && !vp &&
					    !fr_pair_find_by_num(fake->packet->vps, PW_USER_PASSWORD, 0, TAG_ANY)) {
						RDEBUG("QUIRK: optional inner authentication method workaround for wpa_supplicant");
						goto quirk_wpa_supplicant;
					}

					/*
					 * Win11 returns a non-standard empty (zero length) EAP Identity when it
					 * does not have suitable credentials for the type being requested. It exhibits
					 * this behavior for both for the first and second inner methods.
					 *
					 * Another observation is moving to the next credential (eg. '?user,machine')
					 * Windows again returns an empty EAP Identity. It does not seem possible
					 * to move the authentication beyound this point.
					 *
					 * Unfortunately attempting to skip the method causes Windows to return
					 * Error=Unexpected-TLVs and it also includes a Result=Fail; this seemingly
					 * is due to our sending of EAP-TEAP-Identity-Type to attempt to start the
					 * following method.
					 *
					 * All this means 'identity_types' may not contain an optional credential for
					 * the first method (ie. '?machine,user' or '?user,machine') unless you know
					 * all Windows supplicants are correctly for two inner methods, which then
					 * makes using an optional method pointless as no other supplicants support
					 * TEAP (hostapd is behind a 'here be dragons' compile time flag).
					 */
					if (vp &&
					    (vp->vp_length == EAP_HEADER_LEN + 1) &&
					    (vp->vp_strvalue[0] == PW_EAP_RESPONSE) &&
					    (vp->vp_strvalue[EAP_HEADER_LEN] == PW_EAP_IDENTITY)) {
						RDEBUG("QUIRK: optional inner authentication method workaround for Microsoft Windows 11");
						// prevent Auth-Type=eap being added
						fr_pair_delete(&fake->packet->vps, vp);
						goto quirk_win11;
					}

					goto no_quirk;
quirk_wpa_supplicant:
quirk_win11:
					/*
					 *	Skipping an optional method is only allowed after a previous round
					 *	has succeeded.  We don't want peers to send Result=Success immediately
					 *	after the TLS tunnel has been established.  This check also catches
					 *	the Windows 11 empty EAP-Identity quirk.
					 */
					if (!t->authenticated) {
						RWDEBUG("Phase 2: Did not find authentication material, and previous round was not authenticated");
						goto fail;
					}

					RWDEBUG("Phase 2: We sent Identity-Type = %s, but the supplicant did not send any authentication material - skipping optional method", identity_type_str);

					vp = fr_pair_afrom_num(fake, PW_AUTH_TYPE, 0);
					if (vp) {
						fr_pair_add(&fake->config, vp);
						vp->vp_integer = PW_AUTH_TYPE_ACCEPT;
					}

					tvp = fr_pair_afrom_num(request->state_ctx, result_attr, 0);
					if (tvp) {
						fr_pair_add(&request->state, tvp);
						tvp->vp_integer = TEAP_TYPE_NAK;
					}

					goto done;
no_quirk:
					/*
					 * hush the C compiler
					 */
					(void)0;
				}
			}
			vp_config = NULL;

			if (!t->identity_types[identity_type_received].received) {
				t->identity_types[identity_type_received].received = true;
				if (t->identities_remaining == 0) {
					RDEBUG("Phase 2: Configured to send too many identities, failing the session");
					goto fail;
				}
				t->identities_remaining--;
			}

			/*
			 *	User auth.  Prefer:
			 *		* values set by the admin for this session.
			 *	 	* otherwise configured in the TEAP module
			 *		* otherwise default_eap_type
			 *		* otherwise ???
			 */
			if (identity_type_received == EAP_TEAP_IDENTITY_TYPE_USER) {
				tvp = fr_pair_find_by_num(request->config, PW_TEAP_TYPE_USER, 0, TAG_ANY);
				if (tvp) {
					eap_method = tvp->vp_integer;

					RDEBUG("Phase 2: Setting User EAP-Type = %s from &config:TEAP-Type-User",
					       eap_type2name(eap_method));

				} else if (t->eap_method[identity_type_received]) {
					eap_method = t->eap_method[identity_type_received];

					RDEBUG("Phase 2: Setting User EAP-Type = %s from TEAP configuration user_eap_type",
					       eap_type2name(eap_method));

				} else if (eap_method) {
					RDEBUG("Phase 2: Setting User EAP-Type = %s from TEAP configuration default_eap_type",
					       eap_type2name(eap_method));

				} else if (fake->password) {
					RDEBUG("Phase 2: User is not doing EAP, but instead is doing User-Password authentication");

				} else {
					RWDEBUG("Phase 2: Not setting User EAP-Type");
				}
			}

			if (identity_type_received == EAP_TEAP_IDENTITY_TYPE_MACHINE) {
				tvp = fr_pair_find_by_num(request->config, PW_TEAP_TYPE_MACHINE, 0, TAG_ANY);
				if (tvp) {
					eap_method = tvp->vp_integer;

					RDEBUG("Phase 2: Setting Machine EAP-Type = %s from &config:TEAP-Type-Machine",
					       eap_type2name(eap_method));

				} else if (t->eap_method[identity_type_received]) {
					eap_method = t->eap_method[identity_type_received];

					RDEBUG("Phase 2: Setting Machine EAP-Type = %s from TEAP configuration machine_eap_type",
					       eap_type2name(eap_method));

				} else if (eap_method) {
					RDEBUG("Phase 2: Using Machine EAP-Type = %s from TEAP configuration default_eap_type",
					       eap_type2name(eap_method));

				} else if (fake->password) {
					RDEBUG("Phase 2: Machine is not doing EAP, but instead is doing User-Password authentication");

				} else {
					RWDEBUG("Phase 2: Not setting Machine EAP-Type");
				}
			}
		}
		vp = NULL;

		if (eap_method) {
			/*
			 *	RFC 7170 - Authenticating Using EAP-TEAP-MSCHAPv2
			 */
			if (eap_method == PW_EAP_MSCHAPV2 && t->mode == EAP_TEAP_PROVISIONING_ANON) {
				tvp = fr_pair_afrom_num(fake, PW_MSCHAP_CHALLENGE, VENDORPEC_MICROSOFT);
				if (tvp) {
					//fr_pair_value_memcpy(tvp, t->keyblock->server_challenge, CHAP_VALUE_LENGTH);
					fr_pair_add(&fake->config, tvp);
				}

				tvp = fr_pair_afrom_num(fake, PW_MS_CHAP_PEER_CHALLENGE, 0);
				if (tvp) {
					//fr_pair_value_memcpy(tvp, t->keyblock->client_challenge, CHAP_VALUE_LENGTH);
					fr_pair_add(&fake->config, tvp);
				}
			}

			/*
			 *	Set the configuration to force a particular EAP-Type.
			 */
			RDEBUG("Phase 2: Forcing inner TEAP authentication to &control:EAP-Type = %s", eap_type2name(eap_method));
			vp = fr_pair_afrom_num(fake, PW_EAP_TYPE, 0);
			if (vp) {
				fr_pair_add(&fake->config, vp);
				vp->vp_integer = eap_method;
			}

		} else if (!fake->password) {
			RWDEBUG("Phase 2: No explicit EAP-Type set.");
		} else {
			/* else it's User-Password authentication */
		}
	}
done:
	if (t->copy_request_to_tunnel) {
		eapteap_copy_request_to_tunnel(request, fake);
	}

	if ((tvp = fr_pair_find_by_num(request->config, PW_VIRTUAL_SERVER, 0, TAG_ANY)) != NULL) {
		fake->server = tvp->vp_strvalue;

	} else if (t->virtual_server) {
		fake->server = t->virtual_server;

	} /* else fake->server == request->server */

	/*
	 * Call authentication recursively, which will
	 * do PAP, CHAP, MS-CHAP, etc.
	 */
	rad_virtual_server(fake, true);

	/*
	 * Decide what to do with the reply.
	 */
	switch (fake->reply->code) {
	case 0:
		tvp = fr_pair_find_by_num(fake->config, PW_RESPONSE_PACKET_TYPE, 0, TAG_ANY);
		if (tvp && (tvp->vp_integer == PW_CODE_ACCESS_CHALLENGE)) {
			fake->reply->code = PW_CODE_ACCESS_CHALLENGE;
			goto do_reply;
		}

		RDEBUG("Phase 2: No tunneled reply was found, rejecting the user.");
		code = PW_CODE_ACCESS_REJECT;
		break;

	case PW_CODE_ACCESS_ACCEPT:
		tvp = fr_pair_find_by_num(fake->packet->vps, PW_EAP_TYPE, 0, TAG_ANY);
		if (tvp) {
			eap_method = tvp->vp_integer;
			tvp = fr_pair_afrom_num(request->state_ctx, result_attr, 0);
			if (tvp) {
				fr_pair_add(&request->state, tvp);
				tvp->vp_integer = t->sent_basic_password ? TEAP_TYPE_NONE : eap_method;
			}
		}
		/* FALL-THROUGH */

	default:
	do_reply:
		/*
		 * Returns RLM_MODULE_FOO, and we want to return PW_FOO
		 */
		rcode = process_reply(eap_session, tls_session, request, fake->reply);
		switch (rcode) {
		case RLM_MODULE_REJECT:
			code = PW_CODE_ACCESS_REJECT;
			break;

		case RLM_MODULE_HANDLED:
			code = PW_CODE_ACCESS_CHALLENGE;
			break;

		case RLM_MODULE_OK:
			code = PW_CODE_ACCESS_ACCEPT;
			break;

		default:
			code = PW_CODE_ACCESS_REJECT;
			break;
		}
		break;
	}

	return code;
}

static PW_CODE eap_teap_validate_crypto_binding(REQUEST *request, UNUSED eap_handler_t *eap_session,
						tls_session_t *tls_session, eap_tlv_crypto_binding_tlv_t const *binding)
{
	teap_tunnel_t			*t = tls_session->opaque;
	uint8_t				*buf;
	size_t				olen, buflen;
	struct crypto_binding_buffer	*cbb;
	uint8_t				mac[EVP_MAX_MD_SIZE];
	unsigned int			maclen = sizeof(mac);
	unsigned int			flags;
	struct teap_imck_t	 	*imck = NULL;
	uint8_t				*outer_tlvs;
	uint8_t				expected_nonce[32];

	/*
	 *	@todo - put crypto binding calculations into a common function,
	 */
	olen = tls_session->outer_tlvs_octets_server ? talloc_array_length(tls_session->outer_tlvs_octets_server) : 0;
	olen += tls_session->outer_tlvs_octets_peer ? talloc_array_length(tls_session->outer_tlvs_octets_peer) : 0;

	buflen = sizeof(struct crypto_binding_buffer) - 1/*outer_tlvs*/ + olen;

	MEM(buf = talloc_zero_array(request, uint8_t, buflen));

	cbb = (struct crypto_binding_buffer *)buf;

	/*
	 *	binding->version is what they are using.
	 *	binding->received_version is what they got from us.
	 */
	if (binding->version != t->received_version || binding->received_version != EAP_TEAP_VERSION) {
		RWDEBUG2("Phase 2: Crypto-Binding TLV version mis-match (possible downgrade attack!)");
		RWDEBUG2("Phase 2: Expected client to send %d, got %d.  We sent %d, they echoed back %d",
			t->received_version, binding->version,
			EAP_TEAP_VERSION, binding->received_version);
		return PW_CODE_ACCESS_REJECT;
	}
	if ((binding->subtype & 0xf) != EAP_TEAP_TLV_CRYPTO_BINDING_SUBTYPE_RESPONSE) {
		RWDEBUG2("Phase 2: Crypto-Binding TLV contains unexpected response");
		return PW_CODE_ACCESS_REJECT;
	}
	flags = binding->subtype >> 4;

	/*
	 *	The peer sends Crypto-Binding only after we send one.
	 */
	if (!t->sent_crypto_binding) {
		REDEBUG2("Phase 2: Peer sent unexpected Crypto-Binding - rejecting session");
		return PW_CODE_ACCESS_REJECT;
	}
	t->sent_crypto_binding = false;

	/*
	 *	RFC 7170, Section 4.2.13: The nonce in a response MUST
	 *	have the same value as the request nonce except the
	 *	least significant bit MUST be set to one (1).
	 */
	memcpy(expected_nonce, t->crypto_binding_nonce, sizeof(expected_nonce));
	expected_nonce[sizeof(expected_nonce) - 1] |= 0x01;

	if (memcmp(binding->nonce, expected_nonce, sizeof(expected_nonce)) != 0) {
		RWDEBUG2("Phase 2: Crypto-Binding nonce mis-match (possible replay attack)");
		return PW_CODE_ACCESS_REJECT;
	}

	/*
	 *	The Flags field is 4 bits.  It is a value, not a bit
	 *	mask, and says which Compound MACs are present:
	 *
	 *		0 - invalid
	 *		1 - EMSK Compound MAC only
	 *		2 - MSK Compound MAC only
	 *		3 - both Compound MACs
	 *		4 and above - invalid
	 */
	if ((flags == 0) || (flags > 3)) {
		RWDEBUG2("Phase 2: Invalid Crypto-Binding Flags=%d", flags);
		return PW_CODE_ACCESS_REJECT;
	}

	RDEBUG("Phase 2: Received Crypto-Binding Flags=%d", flags);

	CRYPTO_BINDING_BUFFER_INIT(cbb);
	memcpy(&cbb->binding, binding, sizeof(cbb->binding) - sizeof(cbb->binding.emsk_compound_mac) - sizeof(cbb->binding.msk_compound_mac));

	outer_tlvs = &cbb->outer_tlvs[0];

	if (tls_session->outer_tlvs_octets_server) {
		size_t len = talloc_array_length(tls_session->outer_tlvs_octets_server);

		memcpy(outer_tlvs, tls_session->outer_tlvs_octets_server, len);
		outer_tlvs += len;
	}

	if (tls_session->outer_tlvs_octets_peer) {
		size_t len = talloc_array_length(tls_session->outer_tlvs_octets_peer);

		memcpy(outer_tlvs, tls_session->outer_tlvs_octets_peer, len);
	}

	RDEBUGHEX("Phase 2: BUFFER for Compound MAC calculation", buf, buflen);

	/*
	 * we carry forward the S-IMCK[j] based on what we verified for session key generation
	 *
	 * https://mailarchive.ietf.org/arch/msg/emu/mXzpSGEn86Zx_fa4f1uULYMhMoM/
	 * https://github.com/emu-wg/teap-errata/pull/13
	 */
	const EVP_MD *md = SSL_CIPHER_get_handshake_digest(SSL_get_current_cipher(tls_session->ssl));

	/*
	 *	We verify cryptobinding MSK and EMSK, but we prefer
	 *	EMSK for the later IMCK deriviation.
	 */
	if ((flags & EAP_TEAP_TLV_CRYPTO_BINDING_FLAGS_CMAC_MSK) != 0) {
		RDEBUGHEX("Phase 2: CMK for Compound MAC calculation (MSK)", t->imck_msk.cmk, EAP_TEAP_CMK_LEN);
		HMAC(md, &t->imck_msk.cmk, EAP_TEAP_CMK_LEN, buf, buflen, mac, &maclen);
		if (rad_digest_cmp(binding->msk_compound_mac, mac, sizeof(binding->msk_compound_mac)) != 0) {
			RWDEBUG2("Phase 2: Crypto-Binding TLV (MSK) mis-match");
			return PW_CODE_ACCESS_REJECT;
		}
		imck = &t->imck_msk;
	}

	/*
	 *	The peer says that it sent an EMSK Compound MAC, but we have no
	 *	EMSK to check it with.  Skipping the check would leave "imck"
	 *	unset, and the keys would be derived from all zeroes without
	 *	any Compound MAC having been verified.
	 */
	if (((flags & EAP_TEAP_TLV_CRYPTO_BINDING_FLAGS_CMAC_EMSK) != 0) && !t->imck_emsk_available) {
		RWDEBUG2("Phase 2: Crypto-Binding Flags=%d includes an EMSK Compound MAC, but there is no EMSK to verify it", flags);
		return PW_CODE_ACCESS_REJECT;
	}

	if (((flags & EAP_TEAP_TLV_CRYPTO_BINDING_FLAGS_CMAC_EMSK) != 0) && t->imck_emsk_available) {
		RDEBUGHEX("Phase 2: CMK for Compound MAC calculation (EMSK)", t->imck_emsk.cmk, EAP_TEAP_CMK_LEN);
		HMAC(md, &t->imck_emsk.cmk, EAP_TEAP_CMK_LEN, buf, buflen, mac, &maclen);
		if (rad_digest_cmp(binding->emsk_compound_mac, mac, sizeof(binding->emsk_compound_mac)) != 0) {
			RWDEBUG2("Phase 2: Crypto-Binding TLV (EMSK) mis-match");
			return PW_CODE_ACCESS_REJECT;
		}

		RDEBUG3("Phase 2: Using all EMSK for ICMK");
		imck = &t->imck_emsk;

	} else if (imck) {
		RDEBUG3("Phase 2: Using all MSK for ICMK");

	} else {
		RDEBUG3("Phase 2: Using all zeroes for ICMK");
		imck = &imck_zeros;
	}

	/* IMCK[j] 60 octets => S-IMCK[j] first 40 octets, CMK[j] last 20 octets */
	RDEBUGHEX("Phase 2: S-IMCK[j]", imck->simck, sizeof(imck->simck));

	uint8_t mk_msk_label[31] = "Session Key Generating Function";

	struct iovec mk_msk_seed[1] = {
		{ (void *)mk_msk_label, sizeof(mk_msk_label) }
	};
	TLS_PRF(tls_session->ssl,
		imck->simck, sizeof(imck->simck),
		mk_msk_seed, ARRAY_SIZE(mk_msk_seed),
		(uint8_t *)&t->msk, sizeof(t->msk));
	RDEBUGHEX("Phase 2: Derived key (MSK)", t->msk, sizeof(t->msk));

	uint8_t mk_emsk_label[40] = "Extended Session Key Generating Function";
	struct iovec mk_emsk_seed[1] = {
		{ (void *)mk_emsk_label, sizeof(mk_emsk_label) }
	};
	TLS_PRF(tls_session->ssl,
		imck->simck, sizeof(imck->simck),
		mk_emsk_seed, ARRAY_SIZE(mk_emsk_seed),
		(uint8_t *)&t->emsk, sizeof(t->emsk));
	RDEBUGHEX("Phase 2: Derived key (EMSK)", t->emsk, sizeof(t->emsk));

	return PW_CODE_ACCESS_ACCEPT;
}


static PW_CODE eap_teap_process_tlvs(REQUEST *request, eap_handler_t *eap_session,
				     tls_session_t *tls_session, VALUE_PAIR *teap_vps)
{
	teap_tunnel_t			*t = (teap_tunnel_t *) tls_session->opaque;
	VALUE_PAIR			*vp, *copy;
	vp_cursor_t			cursor;
	PW_CODE				code = PW_CODE_ACCESS_ACCEPT;
	uint8_t const			*p;
	bool				gotintermedresult = false, gotresult = false, gotcryptobinding = false;
	REQUEST				*fake;

	/*
	 * Allocate a fake REQUEST structure.
	 */
	MEM(fake = request_alloc_fake(request));

	fake->eap_inner_tunnel = true;

	for (vp = fr_cursor_init(&cursor, &teap_vps); vp; vp = fr_cursor_next(&cursor)) {
		char *value;
		DICT_ATTR const *parent_da = NULL;

		parent_da = dict_parent(vp->da->attr, vp->da->vendor);
		if (parent_da == NULL || vp->da->vendor != VENDORPEC_FREERADIUS ||
		    ((vp->da->attr & 0xff) != PW_FREERADIUS_EAP_TEAP_TLV)) {
			continue;
		}

		switch (parent_da->attr) {
		case PW_FREERADIUS_EAP_TEAP_TLV:
			switch (vp->da->attr >> 8) {
			case EAP_TEAP_TLV_IDENTITY_TYPE:
				MEM(copy = fr_pair_copy(fake->packet, vp));
				fr_pair_add(&fake->packet->vps, copy);
				break;

				/*
				 *	Copy EAP-Payload to EAP-Message
				 */
			case EAP_TEAP_TLV_EAP_PAYLOAD:
				MEM(copy = fr_pair_afrom_num(fake->packet, PW_EAP_MESSAGE, 0));
				fr_pair_value_memcpy(copy, vp->vp_octets, vp->vp_length);
				fr_pair_add(&fake->packet->vps, copy);
				break;

				/*
				 *	We copy the full attribute, even if the administrator
				 *	isn't ever going to use it.  The existence of the attribute
				 *	is a signal that we have a password response, and not an EAP-Message.
				 */
			case EAP_TEAP_TLV_BASIC_PASSWORD_AUTH_RESP:
				p = vp->vp_octets;

				/*
				 *	eap_teap_verify() has already checked the lengths.  Check them again
				 *	here, for defense in depth.
				 */
				if ((vp->vp_length < 4) || !p[0] || ((size_t) (p[0] + 1) >= vp->vp_length) ||
				    !p[p[0] + 1] || ((size_t) (p[p[0] + 1] + p[0] + 2) > vp->vp_length)) {
					REDEBUG("Phase 2: Basic-Password-Auth-Resp TLV has invalid User-Name or Password length - rejecting the session");
					code = PW_CODE_ACCESS_REJECT;
					break;
				}

				MEM(copy = fr_pair_copy(fake->packet, vp));
				fr_pair_add(&fake->packet->vps, copy);

				MEM(copy = fr_pair_afrom_num(fake->packet, PW_USER_NAME, 0));
				fr_pair_value_bstrncpy(copy, p + 1, p[0]);
				fr_pair_add(&fake->packet->vps, copy);
				fake->username = copy;

				p += p[0] + 1;

				MEM(copy = fr_pair_afrom_num(fake->packet, PW_USER_PASSWORD, 0));
				fr_pair_value_bstrncpy(copy, p + 1, p[0]);
				fr_pair_add(&fake->packet->vps, copy);
				fake->password = copy;
				break;

				/*
				 *	The rest of the TEAP
				 *	attributes are signalling, and
				 *	aren't needed by the inner-tunnel virtual server.
				 */
			case EAP_TEAP_TLV_RESULT:
				if (vp->vp_short != EAP_TEAP_TLV_RESULT_SUCCESS) {
					REDEBUG("Phase 2: Peer sent Result = Failure - rejecting the session");
					code = PW_CODE_ACCESS_REJECT;
				} else {
					gotresult = true;
				}
				break;

			case EAP_TEAP_TLV_INTERMED_RESULT:
				if (vp->vp_short != EAP_TEAP_TLV_RESULT_SUCCESS) {
					REDEBUG("Phase 2: Peer sent Intermediate-Result = Failure - rejecting the session");
					code = PW_CODE_ACCESS_REJECT;
				} else {
					gotintermedresult = true;
				}
				break;

			case EAP_TEAP_TLV_CRYPTO_BINDING:
				code = eap_teap_validate_crypto_binding(request, eap_session, tls_session,
									(eap_tlv_crypto_binding_tlv_t const *)vp->vp_octets);
				gotcryptobinding = (code == PW_CODE_ACCESS_ACCEPT);
				break;

			default:
				value = vp_aprints_value(request->packet, vp, '"');
				RDEBUG2("Ignoring unknown attribute %s", value);
				talloc_free(value);
			}
			break;

		default:
			value = vp_aprints(request->packet, vp, '"');
			RDEBUG2("Ignoring TEAP TLV %s", value);
			talloc_free(value);
		}

		if (code == PW_CODE_ACCESS_REJECT) {
			talloc_free(fake);
			return PW_CODE_ACCESS_REJECT;
		}
	}

	/*
	 *	Move to the provisioning stage only if we have a final result.
	 */
	if ((t->stage == AUTHENTICATION) && t->result_final) {
		if (gotcryptobinding && gotintermedresult) t->stage = PROVISIONING;
		/* rollback if we have an EAP sequence (chaining) */
		if (t->stage == PROVISIONING && !gotresult && vp) t->stage = AUTHENTICATION;
	}

	if (t->stage == PROVISIONING) {
		if (gotcryptobinding && gotresult) t->stage = COMPLETE;
	}

	if (t->stage == COMPLETE) {
		if (!gotcryptobinding) {
			RWDEBUG("Phase 2: Peer did not send Crypto-Binding - rejecting");
			talloc_free(fake);
			return PW_CODE_ACCESS_REJECT;
		}

		if (!gotresult) {
			RWDEBUG("Phase 2: Peer did not send Result - rejecting");
			talloc_free(fake);
			return PW_CODE_ACCESS_REJECT;
		}

	}  else {
		code = eap_teap_phase2(request, eap_session, tls_session, fake);
	}

	talloc_free(fake);
	return code;
}


static void print_tunneled_data(uint8_t const *data, size_t data_len)
{
	size_t i;

	DEBUG2("  TEAP tunnel data total %zu", data_len);

	if ((rad_debug_lvl > 2) && fr_log_fp) {
		for (i = 0; i < data_len; i++) {
		  if ((i & 0x0f) == 0) fprintf(fr_log_fp, "  TEAP tunnel data in %02x: ", (int) i);

			fprintf(fr_log_fp, "%02x ", data[i]);

			if ((i & 0x0f) == 0x0f) fprintf(fr_log_fp, "\n");
		}
		if ((data_len & 0x0f) != 0) fprintf(fr_log_fp, "\n");
	}
}


/*
 * Process the inner tunnel data
 */
PW_CODE eap_teap_process(eap_handler_t *eap_session, tls_session_t *tls_session)
{
	PW_CODE			code;
	int			verify;
	VALUE_PAIR		*teap_vps = NULL, *vp;
	uint8_t			const *data;
	size_t			data_len;
	teap_tunnel_t		*t;
	REQUEST			*request = eap_session->request;

	/*
	 * Just look at the buffer directly, without doing
	 * record_to_buff.
	 */
	data_len = tls_session->clean_out.used;
	tls_session->clean_out.used = 0;
	data = tls_session->clean_out.data;

	t = (teap_tunnel_t *) tls_session->opaque;

	/*
	 * When the inner EAP-Request/Identity cannt be coalesed with the TLS
	 * Server Finished record we hit this section with no payload as we
	 * see the supplicant ACK before we get the payload in the next round-trip
	 * and we use the t->stage conditional to prevent any silly busy.
	 *
	 * TODO for TLS 1.3 do this coalesing (looks to EAP-TLS session resumption
	 * for inspiration) , and for 1.2 something like False Start could be used
	 * which of course OpenSSL does not support so a non-starter... :-/
	 */
	if (t->stage == TLS_SESSION_HANDSHAKE && data_len == 0) goto noappdata;

	if (rad_debug_lvl > 2) print_tunneled_data(data, data_len);

	/*
	 * See if the tunneled data is well formed.
         *  - RLM_MODULE_INVALID means the TLVs are bad so do not decode them and immediately bail
	 */
	verify = eap_teap_verify(request, tls_session, data, data_len);
	if (verify == RLM_MODULE_INVALID) return PW_CODE_ACCESS_REJECT;

	teap_vps = eap_teap_teap2vp(request, tls_session->ssl, data, data_len, NULL, NULL);
	if (!teap_vps) {
		RDEBUG("Phase 2: Tunneled TEAP data is malformed.");
		return PW_CODE_ACCESS_REJECT;
	}

	RDEBUG("Phase 2: Got Tunneled TEAP TLVs");
	rdebug_pair_list(L_DBG_LVL_1, request, teap_vps, NULL);

	if (verify != RLM_MODULE_OK) return PW_CODE_ACCESS_REJECT;

noappdata:
	if (t->stage == TLS_SESSION_HANDSHAKE) {
		char buf[256];

		rad_assert(t->mode == EAP_TEAP_UNKNOWN);

		if (strstr(SSL_CIPHER_description(SSL_get_current_cipher(tls_session->ssl),
						  buf, sizeof(buf)), "Au=None")) {
			RDEBUG2("Phase 2: Using anonymous provisioning");
			t->mode = EAP_TEAP_PROVISIONING_ANON;

			/*
			 *	RFC 7170, Section 3.2.1 - anonymous provisioning
			 *	MUST use EAP-MSCHAPv2 as the inner method.
			 */
			if (t->default_method && (t->default_method != PW_EAP_MSCHAPV2)) {
				REDEBUG("Phase 2: Anonymous provisioning requires EAP-MSCHAPv2, but default_eap_type is %s",
					eap_type2name(t->default_method));
				return PW_CODE_ACCESS_REJECT;
			}
		} else {
			if (SSL_session_reused(tls_session->ssl)) {
				RDEBUG("Phase 2: Outer session was resumed");
				t->mode = EAP_TEAP_NORMAL_AUTH;
			} else {
				RDEBUG2("Phase 2: Using authenticated provisioning");
				t->mode = EAP_TEAP_PROVISIONING_AUTH;
			}
		}

		eap_teap_init_keys(request, tls_session);

		/* RFC7170, Appendix C.6 */
		vp = fr_pair_find_by_num(request->state, PW_EAP_TEAP_TLV_IDENTITY_TYPE, VENDORPEC_FREERADIUS, TAG_ANY);
		if (vp) {
			RDEBUG("Phase 2: Sending Identity-Type = %s", (vp->vp_short == EAP_TEAP_IDENTITY_TYPE_USER) ? "User" : "Machine");
			eap_teap_append_identity_type(request, tls_session, vp->vp_short);

			/*
			 *	We always start off with an EAP-Identity-Request.
			 */
			if (t->default_method || ((vp->vp_short == EAP_TEAP_IDENTITY_TYPE_USER || vp->vp_short == EAP_TEAP_IDENTITY_TYPE_MACHINE) && t->eap_method[vp->vp_short])) {
				eap_teap_append_eap_identity_request(request, tls_session, eap_session);
			} else {
				RDEBUG("Phase 2: No %sEAP method configured - sending Basic-Password-Auth-Req = \"\"",
				       vp->vp_short == EAP_TEAP_IDENTITY_TYPE_USER ? "User " : (vp->vp_short == EAP_TEAP_IDENTITY_TYPE_MACHINE ? "Machine " : "UNKNOWN "));
				eap_teap_tlv_append(request, tls_session, EAP_TEAP_TLV_BASIC_PASSWORD_AUTH_REQ, true, 0, "");

				/*
				 *	A password round counts as "started authentication" once the inner
				 *	server accepts it.
				 */
				t->sent_basic_password = true;
			}
		} else if (t->default_method) {
			eap_teap_append_eap_identity_request(request, tls_session, eap_session);
		} else {
			REDEBUG("Phase 2: No Identity-Type in session-state and no default EAP method configured");
			return PW_CODE_ACCESS_REJECT;
		}

		t->stage = AUTHENTICATION;

		tls_handshake_send(request, tls_session);

		return PW_CODE_ACCESS_CHALLENGE;
	}

	code = eap_teap_process_tlvs(request, eap_session, tls_session, teap_vps);

	fr_pair_list_free(&teap_vps);

	if (code == PW_CODE_ACCESS_REJECT) return PW_CODE_ACCESS_REJECT;

	switch (t->stage) {
	case AUTHENTICATION:
		code = PW_CODE_ACCESS_CHALLENGE;
		break;

	case PROVISIONING:
		if (!t->result_final) {
			t->result_final = true;
			eap_teap_append_result(request, tls_session, code);
		}
		/* FALL-THROUGH */

	case COMPLETE:
		/*
		 * TEAP wants to use it's own MSK, so boo to eap_tls_gen_mppe_keys()
		 */
		eap_add_reply(request, "MS-MPPE-Recv-Key", t->msk, EAPTLS_MPPE_KEY_LEN);
		eap_add_reply(request, "MS-MPPE-Send-Key", &t->msk[EAPTLS_MPPE_KEY_LEN], EAPTLS_MPPE_KEY_LEN);
		eap_add_reply(request, "EAP-MSK", t->msk, sizeof(t->msk));
		eap_add_reply(request, "EAP-EMSK", t->emsk, sizeof(t->emsk));

		break;

	default:
		RERROR("Internal sanity check failed in EAP-TEAP at %d", t->stage);
		code = PW_CODE_ACCESS_REJECT;
	}

	tls_handshake_send(request, tls_session);

	return code;
}
