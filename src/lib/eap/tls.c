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
 * @file lib/eap/tls.c
 * @brief Implements the EAP part of EAP-TLS
 *
 * RFC 2716 Section 4.2.  PPP EAP TLS Request Packet
 @verbatim
    0		   1		   2		   3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |     Code      |   Identifier  |	    Length	     |
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |     Type      |     Flags     |      TLS Message Length
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |     TLS Message Length	|       TLS Data...
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 @endverbatim
 *
 *  Structure of an EAP-TLS packet
 *
 @verbatim
   code    = EAP-code
   id      = EAP-id
   length  = code + id + length + flags + tlsdata
  	   =  1   +  1 +   2    +  1    +  X
   length  = EAP-length - 1(EAP-Type = 1 octet)
   flags   = EAP-typedata[0] (1 octet)
   data_len    = EAP-typedata[1-4] (4 octets), if L flag set
  	   = length - 5(code+id+length+flags), otherwise
   data    = EAP-typedata[5-n], if L flag set
  	   = EAP-typedata[1-n], otherwise
   packet  = EAP-typedata (complete typedata)
 @endverbatim
 *
 * The S flag is set only within the EAP-TLS start message sent from the EAP
 * server to the peer.
 *
 * Similarly, when the EAP server receives an EAP-Response with the M bit set,
 * it MUST respond with an EAP-Request with EAP-Type = EAP-TLS and no data.
 * This serves as a fragment ACK. The EAP peer MUST wait.
 *
 * The Length field is two octets and indicates the length of the EAP
 * packet including the Code, Identifier, Length, Type, and TLS data
 * fields.
 *
 * The TLS Message Length field is four octets and indicates the
 * complete reassembled length of the TLS record fragment.
 *
 * @copyright 2001 hereUare Communications, Inc. (raghud@hereuare.com)
 * @copyright 2003 Alan DeKok (aland@freeradius.org)
 * @copyright 2006,2015 The FreeRADIUS server project
 * @copyright 2015 Arran Cudbard-Bell (a.cudbardb@freeradius.org)
 */

RCSID("$Id$")
USES_APPLE_DEPRECATED_API	/* OpenSSL API has been deprecated by Apple */

#include <freeradius-devel/unlang/action.h>
#include <freeradius-devel/unlang/function.h>
#include <freeradius-devel/server/pair.h>
#include "tls.h"
#include "attrs.h"

#include <openssl/x509v3.h>

fr_table_num_ordered_t const eap_tls_status_table[] = {
	{ L("invalid"),			EAP_TLS_INVALID			},
	{ L("established"),		EAP_TLS_ESTABLISHED		},
	{ L("fail"),			EAP_TLS_FAIL			},
	{ L("handled"),			EAP_TLS_HANDLED			},

	{ L("start"),			EAP_TLS_START_SEND		},
	{ L("request"),			EAP_TLS_RECORD_SEND		},
	{ L("ack"),			EAP_TLS_ACK_SEND		},

	{ L("first"),			EAP_TLS_RECORD_RECV_FIRST	},
	{ L("more"),			EAP_TLS_RECORD_RECV_MORE	},
	{ L("complete"),		EAP_TLS_RECORD_RECV_COMPLETE	}
};
size_t eap_tls_status_table_len = NUM_ELEMENTS(eap_tls_status_table);

/** Return `true` for EAP TLS ACK packets/
 *
 * An ACK packet contains the flags field, but no data, and both Length (L) and More (M) are clear.
 *
 * @param[in] packet	an EAP-TLS packet from the peer.
 * @return true if the packet is an ACK.
 */
static inline bool eap_tls_packet_is_ack(eap_packet_t const *packet)
{
	return packet && packet->type.data && (packet->length == EAP_HEADER_LEN + 2) &&
	       ((packet->type.data[0] & 0xc0) == 0x00);
}

/** Convert the EAP-TLS reply packet into an EAP packet
 *
 * The EAP packet will be written to eap_round->request, with the original reply
 * being untouched.
 *
 * @param[in] request		The current subrequest.
 * @param[in] eap_session	to continue.
 * @param[in] status		What type of packet we're sending.
 * @param[in] flags		to set.  This is checked to determine if
 *				we need to include a length field.
 * @param[in] record 		The record buffer to read from.  This
 *				most only be set for EAP_TLS_RECORD_SEND packets.
 * @param[in] record_len 	the length of the record we're sending.
 * @param[in] frag_len		the length of the fragment we're sending.
 * @return
 *	- 0 on success.
 *	- -1 on failure.
 */
int eap_tls_compose(request_t *request, eap_session_t *eap_session, eap_tls_status_t status, uint8_t flags,
		    fr_dbuff_t *record, size_t record_len, size_t frag_len)
{
	eap_round_t		*eap_round = eap_session->this_round;
	eap_tls_session_t	*eap_tls_session = talloc_get_type_abort(eap_session->opaque, eap_tls_session_t);
	uint8_t			*p;
	size_t			len = 1;	/* Flags */

	fr_assert(request->parent);	/* must be a subrequest */

	/*
	 *	First output the flags (for debugging)
	 */
	RDEBUG3("Setting flags %c%c%c%c%c%c%c%c",
		TLS_START(flags) ? 'S' : '-',
		TLS_MORE_FRAGMENTS(flags) ? 'M' : '-',
		TLS_LENGTH_INCLUDED(flags) ? 'L' : '-',
		TLS_RESERVED0(flags) ? 'R' : '-',
		TLS_RESERVED1(flags) ? 'R' : '-',
		TLS_RESERVED2(flags) ? 'R' : '-',
		TLS_RESERVED3(flags) ? 'R' : '-',
		TLS_RESERVED4(flags) ? 'R' : '-');

	/*
	 *	Determine the length (sans header) of our EAP-TLS
	 *	packet.  The reason for not including the length is
	 *	that the fields are the same as normal EAP messages.
	 */
	switch (status) {
	case EAP_TLS_RECORD_SEND:
		if (TLS_LENGTH_INCLUDED(flags)) len += TLS_HEADER_LENGTH_FIELD_LEN;	/* TLS record length field */
		if (record) len += frag_len;
		break;

	case EAP_TLS_START_SEND:
		if (record_len != 0) len += frag_len;
		break;

	default:
		break;
	}

	/*
	 * 	When the EAP server receives an EAP-Response with the
	 * 	M bit set, it MUST respond with an EAP-Request with
	 * 	EAP-Type = EAP-TLS and no data. This serves as a
	 * 	fragment ACK. The EAP peer MUST wait until it receives
	 * 	the EAP-Request before sending another fragment.
	 *
	 *	In order to prevent errors in the processing of
	 *	fragments, the EAP server MUST use increment the
	 *	Identifier value for each fragment ACK contained
	 *	within an EAP-Request, and the peer MUST include this
	 *	Identifier value in the subsequent fragment contained
	 *	within an EAP-Response.
	 */
	eap_round->request->type.data = p = talloc_array(eap_round->request, uint8_t, len);
	if (!p) return -1;
	eap_round->request->type.length = len;

	*p++ = flags;

	if (TLS_LENGTH_INCLUDED(flags)) {
		uint32_t net_record_len;

		/*
		 *	If we need to add the length field,
		 *	convert the total record length to
		 *	network byte order and copy it in at the
		 *	start of the packet.
		 */
		net_record_len = htonl(record_len);
		memcpy(p, &net_record_len, sizeof(net_record_len));
		p += sizeof(net_record_len);
	}

	/*
	 *	Limit the dbuff call to "frag_len".  If we ask for
	 *	more, then the dbuff code will try to extend the
	 *	buffer, and we don't want that.
	 */
	if (record) (void) fr_dbuff_out_memcpy(p, record, frag_len);

	/*
	 *	Remember whether we sent an ACK, so that eap_tls_verify() can detect an ACK loop.
	 */
	eap_tls_session->ack = (status == EAP_TLS_ACK_SEND) || ((status == EAP_TLS_RECORD_SEND) && (frag_len == 0));

	/*
	 *	If we're replying to an ACK with an ACK, that indicates an error on our end.  We continue the
	 *	session just to be safe.  If the peer response with an ACK, then that will trigger the ACK
	 *	check on receive, and the session will be rejected.
	 */
	if (eap_tls_session->ack && eap_tls_packet_is_ack(eap_round->response)) {
		RWARN("We are sending an ACK in reply to the peer's ACK.  This likely indicates a bug in the server.");
	}

	switch (status) {
	case EAP_TLS_ACK_SEND:
	case EAP_TLS_START_SEND:
	case EAP_TLS_RECORD_SEND:
		eap_round->request->code = FR_EAP_CODE_REQUEST;
		break;

	case EAP_TLS_ESTABLISHED:
		eap_round->request->code = FR_EAP_CODE_SUCCESS;
		break;

	case EAP_TLS_FAIL:
		eap_round->request->code = FR_EAP_CODE_FAILURE;
		break;

	default:
		/* Should never enter here */
		fr_assert(0);
		break;
	}

	return 0;
}

/** Send an initial EAP-TLS request to the peer.
 *
 * Once having received the peer's Identity, the EAP server MUST respond with an
 * EAP-TLS/Start packet, which is an EAP-Request packet with EAP-Type = EAP-TLS,
 * the Start (S) bit set, and no data.
 *
 * The EAP-TLS conversation will then begin, with the peer sending an EAP-Response
 * packet with EAP-Type = EAP-TLS.  The data field of that packet will be the TLS data.
 *
 * The S flag is set only within the EAP-TLS start message sent from the EAP server to the peer.
 *
 * - len = header + type + tls_typedata
 * - tls_typedata = flags(Start (S) bit set, and no data)
 *
 * Fragment length is Framed-MTU - 4.
 *
 * @param[in] request			The current subrequest.
 * @param[in] eap_session		to initiate.
 * @return
 *	- 0 on success.
 *	- -1 on failure.
 */
int eap_tls_start(request_t *request, eap_session_t *eap_session)
{
	eap_tls_session_t	*eap_tls_session = talloc_get_type_abort(eap_session->opaque, eap_tls_session_t);

	fr_assert(request->parent);	/* must be a subrequest */

	return eap_tls_compose(request, eap_session, EAP_TLS_START_SEND,
			       SET_START(eap_tls_session->base_flags), NULL, 0, 0);
}

/** Send an EAP-TLS success
 *
 * Composes an EAP-TLS-Success.  This is a message with code EAP_TLS_ESTABLISHED.
 * It contains no cryptographic material, and is not protected.
 *
 * We add the MPPE keys here.  These are used by the NAS.  The supplicant
 * will derive the same keys separately.
 *
 * If we're using session tickets, then we call `store session` or
 * `encode session` to save the session ticket.  This is done by the
 * application (EAP) instead TLS, because the user isn't authenticated
 * until the inner-tunnel data says so.
 *
 * @note The caller MUST set the caller's own unlang result before calling
 *	 eap_tls_success().  A pushed child returns to the caller's caller
 *	 with that result already in place.  The result is normally
 *	 RLM_MODULE_OK, even if we fail to persist the session data.
 *
 * @param[in] request			The current subrequest.
 * @param[in] eap_session		that completed successfully.
 * @param[in] prf_label			PRF label struct, or NULL to skip key generation.
 * @return
 *	- UNLANG_ACTION_PUSHED_CHILD	- cache sections are running.
 *	- UNLANG_ACTION_CALCULATE_RESULT - there was nothing more to do.
 *	- UNLANG_ACTION_FAIL		- the success packet or the keys could not be created.
 */
unlang_action_t eap_tls_success(request_t *request, eap_session_t *eap_session, eap_tls_prf_label_t *prf_label)
{
	eap_tls_session_t	*eap_tls_session = talloc_get_type_abort(eap_session->opaque, eap_tls_session_t);
	fr_tls_session_t	*tls_session = eap_tls_session->tls_session;
	uint8_t			*session_id;
	fr_pair_t		*vp;

	fr_assert(request->parent);	/* must be a subrequest */

	eap_session->finished = true;

	/*
	 *	Build the success packet
	 */
	if (eap_tls_compose(request, eap_session, EAP_TLS_ESTABLISHED,
			    eap_tls_session->base_flags, NULL, 0, 0) < 0) return UNLANG_ACTION_FAIL;

	/*
	 *	EAP-FAST does it's own thing here.  <sigh>
	 */
	if (!prf_label) return fr_tls_ticket_issue(request, tls_session);

	/*
	 *	Automatically generate MPPE keying material.
	 */
	if (eap_crypto_mppe_keys(request->parent, tls_session->ssl, prf_label) < 0) return UNLANG_ACTION_FAIL;

	/*
	 *	Add the EAP session ID to the request
	 */
	MEM(pair_append_reply(&vp, attr_eap_session_id) >= 0);
	if (eap_crypto_tls_session_id(vp, request, tls_session->ssl, prf_label,
				      &session_id, eap_session->type) < 0) {
		pair_delete_reply(vp);
		return UNLANG_ACTION_FAIL;
	}
	fr_pair_value_memdup_buffer_shallow(vp, session_id, false);

	RINDENT();
	RDEBUG2("reply.%pP", vp);
	REXDENT();

	return fr_tls_ticket_issue(request, tls_session);
}

/** Send an EAP-TLS failure
 *
 * Composes an EAP-TLS-Failure.  This is a message with code EAP_TLS_FAILURE.
 * It contains no cryptographic material, and is not protected.
 *
 * In addition to sending the failure, will destroy any cached session data.
 *
 * The caller MUST set the caller's own p_result->rcode before calling this function.
 *
 * @param[in] request		The current subrequest.
 * @param[in] eap_session	that failed.
 * @return
 *	- UNLANG_ACTION_PUSHED_CHILD	- cache sections are running.
 *	- UNLANG_ACTION_CALCULATE_RESULT - there was no cache work to do.
 *	- UNLANG_ACTION_FAIL		- the frame could not be pushed.
 */
unlang_action_t eap_tls_fail(request_t *request, eap_session_t *eap_session)
{
	eap_tls_session_t	*eap_tls_session = talloc_get_type_abort(eap_session->opaque, eap_tls_session_t);
	fr_tls_session_t	*tls_session = eap_tls_session->tls_session;

	fr_assert(request->parent);	/* must be a subrequest */

	eap_session->finished = true;

	if (eap_tls_compose(request, eap_session, EAP_TLS_FAIL,
			    eap_tls_session->base_flags, NULL, 0, 0) < 0) {
		REDEBUG("Failed composing EAP-Failure");
	}

	/*
	 *	Authentication failed.  Run "fail session", cancel
	 *	any queued "store session", and then run "clear
	 *	session".
	 */
	return fr_tls_session_fail_session(request, tls_session, true);
}

/** Frames the OpenSSL data that needs to be sent to the client in an EAP-Request
 *
 * A single TLS record may be up to 16384 octets in length, but a TLS message
 * may span multiple TLS records, and a TLS certificate message may theoretically,
 * be as big as 16MB.
 *
 * In EAP-TLS with no inner method, this is used primarily to send our certificate
 * chain to the peer.
 *
 * In other methods this function is also called to package up application data
 * for the inner tunnel method.
 *
 * The eap_tls_session->length_included flag determines whether we include the extra
 * four byte length field in the request and set the L flag.
 *
 * If present, the tls_length field indicates the total length of the reassembled
 * TLS record.
 *
 * If eap_tls_session->length_included this means we include L flag and the tls_length
 * field in EVERY packet we send out.
 *
 * If !eap_tls_session->length_included this means we include L flag and tls_length
 * field **ONLY** in First packet of a fragment series. We do not use it anywhere
 * else.
 *
 * @param request	the request
 * @param eap_session	that's continuing.
 * @return
 *	- 0 on success.
 *	- -1 on failure.
 */
int eap_tls_request(request_t *request, eap_session_t *eap_session)
{
	eap_tls_session_t	*eap_tls_session = talloc_get_type_abort(eap_session->opaque, eap_tls_session_t);
	fr_tls_session_t	*tls_session = eap_tls_session->tls_session;
	uint8_t			flags = eap_tls_session->base_flags;
	size_t			frag_len;
	bool			length_included;

	/*
	 *	We don't need to always include the length
	 *	(just in the first fragment) but it is
	 *	configurable for compatibility.
	 */
	length_included = eap_tls_session->include_length;

	/*
	 *	If this is the first fragment, record the complete
	 *	TLS record length.
	 */
	if (eap_tls_session->record_out_started  == false) {
		eap_tls_session->record_out_total_len = fr_dbuff_remaining(tls_session->dirty_out);

		/*
		 *	With TLS 1.3, the L bit MUST NOT be set in an
		 *	unfragmented message (RFC 9190 Section 2.1.9,
		 *	and RFC 9427 Section 2 for the other TLS-based
		 *	methods).  A TLS record which fits into one
		 *	EAP packet without the length field can omit
		 *	the length.
		 */
		if ((SSL_version(tls_session->ssl) == TLS1_3_VERSION) &&
		    (fr_dbuff_remaining(tls_session->dirty_out) <= tls_session->mtu)) length_included = false;
	}

	/*
	 *	If the data we're sending is greater than the MTU
	 *	then we need to fragment it.
	 */
	if ((fr_dbuff_remaining(tls_session->dirty_out) +
	    (length_included ? TLS_HEADER_LENGTH_FIELD_LEN : 0)) > tls_session->mtu) {
		if (eap_tls_session->record_out_started == false) length_included = true;

		frag_len = length_included ? tls_session->mtu - TLS_HEADER_LENGTH_FIELD_LEN:
					     tls_session->mtu;

		flags = SET_MORE_FRAGMENTS(flags);

		/*
		 *	Length MUST be included if we're record_out_started
		 *	and this is the first fragment.
		 */
		if (eap_tls_session->record_out_started == false) {
			RDEBUG2("Complete TLS record (%zu bytes) larger than MTU (%zu bytes), will fragment",
				eap_tls_session->record_out_total_len, frag_len);	/* frag_len is correct here */
			RDEBUG2("Sending first TLS record fragment (%zu bytes), %zu bytes remaining",
				frag_len, fr_dbuff_remaining(tls_session->dirty_out) - frag_len);
		} else {
			RDEBUG2("Sending additional TLS record fragment (%zu bytes), %zu bytes remaining",
				frag_len, fr_dbuff_remaining(tls_session->dirty_out) - frag_len);
		}
		eap_tls_session->record_out_started  = true;	/* Start a new series of fragments */
	/*
	 *	Otherwise, we're either sending a record smaller
	 *	than the MTU or this is the final fragment.
	 */
	} else {
		frag_len = fr_dbuff_remaining(tls_session->dirty_out);	/* Remaining data to drain */

		if (eap_tls_session->record_out_started  == false) {
			RDEBUG2("Sending complete TLS record (%zu bytes)", frag_len);
		} else {
			RDEBUG2("Sending final TLS record fragment (%zu bytes)", frag_len);
		}
		eap_tls_session->record_out_started  = false;
	}

	/*
	 *	Update the flags to say we're including the
	 *	TLS record length.
	 */
	if (length_included) flags = SET_LENGTH_INCLUDED(flags);

	return eap_tls_compose(request, eap_session, EAP_TLS_RECORD_SEND, flags,
			       tls_session->dirty_out, eap_tls_session->record_out_total_len, frag_len);
}

/** ACK a fragment of the TLS record from the peer
 *
 * EAP server sends an ACK when it determines there are More fragments to
 * receive to make the complete TLS-record.
 *
 * When the EAP server receives an EAP-Response with the M bit set, it MUST
 * respond with an EAP-Request with EAP-Type = EAP-TLS and no data. This serves
 * as a fragment ACK.
 *
 * In order to prevent errors in the processing of fragments, the EAP server
 * MUST use increment the Identifier value for each fragment ACK contained
 * within an EAP-Request, and the peer MUST include this Identifier value in
 * the subsequent fragment contained within an EAP-Response.
 *
 * @param[in] request		The current subrequest.
 * @param[in] eap_session	that we're acking the fragment for.
 */
static int eap_tls_ack(request_t *request, eap_session_t *eap_session)
{
	eap_tls_session_t	*eap_tls_session = talloc_get_type_abort(eap_session->opaque, eap_tls_session_t);

	fr_assert(request->parent);	/* must be a subrequest */

	RDEBUG2("ACKing Peer's TLS record fragment");
	return eap_tls_compose(request, eap_session, EAP_TLS_ACK_SEND,
			       eap_tls_session->base_flags, NULL, 0, 0);
}

/** Track the difference between TLS records and EAP fragments.
 *
 * A TLS record can span several EAP fragments, while OpenSSL can only process a complete record.
 *
 * This function checks the record headers for each fragment, so that the caller knows when at least one
 * record is complete.  Since the `dirty_in` buffer has it's own independent size / fragmentation, we can't
 * just look at the received data.
 *
 * @param[in] eap_tls_session	which holds the state of the current record.
 * @param[in] data		the TLS data in one EAP-TLS fragment.
 * @param[in] data_len		the length of the TLS data.
 * @return
 *	- true if the data completes at least one TLS record.
 *	- false if the data does not complete a TLS record.
 */
static bool eap_tls_record_scan(eap_tls_session_t *eap_tls_session, uint8_t const *data, size_t data_len)
{
	bool	complete = false;

	while (data_len > 0) {
		size_t	n;

		if (eap_tls_session->tls_record_hdr_len < sizeof(eap_tls_session->tls_record_hdr)) {
			n = sizeof(eap_tls_session->tls_record_hdr) - eap_tls_session->tls_record_hdr_len;
			if (n > data_len) n = data_len;

			memcpy(eap_tls_session->tls_record_hdr + eap_tls_session->tls_record_hdr_len, data, n);
			eap_tls_session->tls_record_hdr_len += n;
			data += n;
			data_len -= n;

			if (eap_tls_session->tls_record_hdr_len < sizeof(eap_tls_session->tls_record_hdr)) break;

			/*
			 *	The last two octets of the header are the length of the record body.
			 */
			eap_tls_session->tls_record_body_left = (eap_tls_session->tls_record_hdr[3] << 8) |
								eap_tls_session->tls_record_hdr[4];
		} else {
			n = eap_tls_session->tls_record_body_left;
			if (n > data_len) n = data_len;

			eap_tls_session->tls_record_body_left -= n;
			data += n;
			data_len -= n;
		}

		if (eap_tls_session->tls_record_body_left == 0) {
			complete = true;
			eap_tls_session->tls_record_hdr_len = 0;
		}
	}

	return complete;
}

/** Reduce session states down into an easy to use status
 *
 * @param[in] request		The current subrequest.
 * @param[in] eap_session	that we're acking the fragment for.
 * @return
 *	- EAP_TLS_ESTABLISHED - Handshake completed.
 *	- EAP_TLS_FAIL - Fatal alert from the client.
 *	- EAP_TLS_RECORD_SEND - Need more data, or previous fragment was acked.
 */
static eap_tls_status_t eap_tls_session_status(request_t *request, eap_session_t *eap_session)
{
	eap_tls_session_t	*eap_tls_session = talloc_get_type_abort(eap_session->opaque, eap_tls_session_t);
	fr_tls_session_t	*tls_session = eap_tls_session->tls_session;

	if (tls_session == NULL){
		REDEBUG("Unexpected ACK received:  No ongoing SSL tls_session");
		return EAP_TLS_INVALID;
	}
	if (!tls_session->info.initialized) {
		RDEBUG2("No SSL info available.  Waiting for more SSL data");
		return EAP_TLS_RECORD_SEND;
	}

	if ((tls_session->info.content_type == SSL3_RT_HANDSHAKE) &&
	    (tls_session->info.origin == TLS_INFO_ORIGIN_RECORD_RECEIVED)) {
		REDEBUG("Unexpected ACK received:  We sent no previous messages");
		return EAP_TLS_INVALID;
	}

	switch (tls_session->info.content_type) {
	case SSL3_RT_ALERT:
		RDEBUG2("Peer ACKed our alert");
		return EAP_TLS_FAIL;

	case SSL3_RT_HANDSHAKE:
		if (fr_tls_session_is_init_finished(tls_session) && (fr_dbuff_remaining(tls_session->dirty_out) == 0)) {
			RDEBUG2("Peer ACKed our handshake fragment.  handshake is finished");

			/*
			 *	From now on all the content is
			 *	application data set it here as nobody else
			 *	sets it.
			 */
			tls_session->info.content_type = SSL3_RT_APPLICATION_DATA;
			return EAP_TLS_ESTABLISHED;
		} /* else more data to send */

		RDEBUG2("Peer ACKed our handshake fragment");
		/* Fragmentation handler, send next fragment */
		return EAP_TLS_RECORD_SEND;

	case SSL3_RT_APPLICATION_DATA:
		RDEBUG2("Peer ACKed our application data fragment");
		return EAP_TLS_RECORD_SEND;

		/*
		 *	For the rest of the conditions, switch over
		 *	to the default section below.
		 */
	default:
		/*
		 *	If the last message was from us, then the session is established or we're still
		 *	sending the session ticket.
		 */
		if (tls_session->info.origin == TLS_INFO_ORIGIN_RECORD_SENT) {
			if (fr_dbuff_remaining(tls_session->dirty_out) == 0) return EAP_TLS_ESTABLISHED;
			return EAP_TLS_RECORD_SEND;
		}
		REDEBUG("Invalid ACK received: %d", tls_session->info.content_type);
		return EAP_TLS_INVALID;
	}
}

/** Check that this EAP-TLS packet is correct and the progression of EAP-TLS packets is sane
 *
 * @note In the received packet, No data will be present in case of ACK or NAK
 *	in this case the packet->data pointer will be NULL.
 *
 * @param[in] request		the current subrequest.
 * @param[in] eap_session	the current EAP session state.
 * @return
 *	- EAP_TLS_INVALID if the TLS record or progression is invalid.
 *	- EAP_TLS_FAIL handshake failed.
 *	- EAP_TLS_RECORD_RECV_FIRST this is the start of a new sequence of record fragments.
 *	- EAP_TLS_RECORD_RECV_MORE this is a continuation of a sequence of fragments.
 *	- EAP_TLS_RECORD_RECV_COMPLETE we received a completed record.
 *	- EAP_TLS_RECORD_SEND send more data to peer.
 *	- EAP_TLS_ESTABLISHED handshake is complete, TLS session has been established.
 */
static eap_tls_status_t eap_tls_verify(request_t *request, eap_session_t *eap_session)
{
	eap_round_t		*this_round = eap_session->this_round;
	eap_round_t		*prev_round = eap_session->prev_round;
	eap_tls_session_t	*eap_tls_session = talloc_get_type_abort(eap_session->opaque, eap_tls_session_t);

	eap_tls_data_t		*eap_tls_data;
	size_t			frag_len, header_len;

	fr_assert(request->parent);	/* must be a subrequest */

	/*
	 *	All EAP-TLS packets must contain type and flags fields.
	 */
	if (this_round->response->length < (EAP_HEADER_LEN + 2)) {
		REDEBUG("Invalid EAP-TLS packet: Expected at least %zu bytes got %zu bytes",
			(size_t)EAP_HEADER_LEN + 2, this_round->response->length);
		return EAP_TLS_INVALID;
	}

	/*
	 *	We don't check ANY of the input parameters.  It's all
	 *	code which works together, so if something is wrong,
	 *	we SHOULD core dump.
	 *
	 *	e.g. if this_round is NULL, or if this_round->response is
	 *	NULL, or if it's NOT an EAP-Response, or if the packet
	 *	is too short.  See eap_validate()., in ../../eap.c
	 */
	eap_tls_data = (eap_tls_data_t *)this_round->response->type.data;
	if (!eap_tls_data) {
		REDEBUG("Invalid EAP-TLS packet; no data");
		return EAP_TLS_INVALID;
	}

	/*
	 *	First output the flags (for debugging)
	 */
	RDEBUG3("Peer sent flags %c%c%c%c%c%c%c%c",
		TLS_START(eap_tls_data->flags) ? 'S' : '-',
		TLS_MORE_FRAGMENTS(eap_tls_data->flags) ? 'M' : '-',
		TLS_LENGTH_INCLUDED(eap_tls_data->flags) ? 'L' : '-',
		TLS_RESERVED0(eap_tls_data->flags) ? 'R' : '-',
		TLS_RESERVED1(eap_tls_data->flags) ? 'R' : '-',
		TLS_RESERVED2(eap_tls_data->flags) ? 'R' : '-',
		TLS_RESERVED3(eap_tls_data->flags) ? 'R' : '-',
		TLS_RESERVED4(eap_tls_data->flags) ? 'R' : '-');

	/*
	 *	This length includes the type and flags field and
	 *	the message length field if the flags indicate it's present.
	 */
	header_len = EAP_HEADER_LEN + (TLS_LENGTH_INCLUDED(eap_tls_data->flags) ? 6 : 2);
	if (this_round->response->length < header_len) {
		REDEBUG("Invalid EAP-TLS packet: Expected at least %zu bytes got %zu bytes",
			header_len, this_round->response->length);
		return EAP_TLS_INVALID;
	}

	/*
	 *	We send TLS_START, but do not receive it.  Check this before anything else, so that
	 *	eap_tls_packet_is_ack() needs only to look at "L" and "M" bits.
	 */
	if (TLS_START(eap_tls_data->flags)) {
		REDEBUG("Peer sent EAP-TLS Start message (only the server is allowed to do this)");
		return EAP_TLS_INVALID;
	}

	/*
	 *	check for ACK
	 *
	 *	If there's no TLS data, or there's 1 byte of TLS data,
	 *	with the flags set to zero, then it's an ACK.
	 *
	 *	Find if this is a reply to the previous request sent
	 */
	if (eap_tls_packet_is_ack(this_round->response)) {
		if (!prev_round || (prev_round->request->id != this_round->response->id)) {
			REDEBUG("Received Invalid TLS ACK");
			return EAP_TLS_INVALID;
		}

		/*
		 *	We sent an ACK, which asks for more data.  Instead of sending more data, the peer
		 *	replied with an ACK asking us for more data.  We can't make progress, and we don't
		 *	want to have an infinite ACK loop.  Reject the session.
		 */
		if (eap_tls_session->ack) {
			REDEBUG("Peer sent an ACK in reply to our ACK - rejecting the session");
			return EAP_TLS_INVALID;
		}

		return eap_tls_session_status(request, eap_session);
	}

	/*
	 *	Calculate this fragment's length
	 */
	frag_len = this_round->response->length - header_len;

	/*
	 *	This fragment has no data, but the header says that there is more data!
	 */
	if (!frag_len && TLS_MORE_FRAGMENTS(eap_tls_data->flags)) {
		REDEBUG("Peer sent EAP-TLS with zero-length fragment and 'more' bit set - if there is no data, there should not be more!");
		return EAP_TLS_INVALID;
	}

	/*
	 *	There is More data after this fragment.  Which means that this packet has to be a full fragment.
	 */
	if (TLS_MORE_FRAGMENTS(eap_tls_data->flags) &&
	    (this_round->response->length < eap_tls_session->tls_session->conf->min_fragment_size)) {
		REDEBUG("Peer sent EAP packet with the More (M) flag of length %zu, which is smaller than "
			"min_fragment_size %u - rejecting it.",
			(size_t) this_round->response->length, eap_tls_session->tls_session->conf->min_fragment_size);
		return EAP_TLS_INVALID;
	}

	/*
	 *	The L bit (length included) is set to indicate the
	 *	presence of the four octet TLS Message Length field,
	 *	and MUST be set for the first fragment of a fragmented
	 *	TLS message or set of messages.
	 *
	 *	The M bit (more fragments) is set on all but the last
	 *	fragment.
	 *
	 *	The S bit (EAP-TLS start) is set in an EAP-TLS Start
	 *	message. This differentiates the EAP-TLS Start message
	 *	from a fragment acknowledgement.
	 */
	if (TLS_LENGTH_INCLUDED(eap_tls_data->flags)) {
		size_t total_len;

		total_len = ((size_t) eap_tls_data->data[0] << 24) | ((size_t) eap_tls_data->data[1] << 16) |
			    ((size_t) eap_tls_data->data[2] << 8) | eap_tls_data->data[3];
		if (frag_len > total_len) {
			REDEBUG("TLS fragment length (%zu bytes) greater than TLS record length (%zu bytes)",
				frag_len, total_len);
			return EAP_TLS_INVALID;
		}

		/*
		 *	Because `dirty_in` can hold the whole reassembled message, and `dirty_in` grows to at most
		 *	`FR_TLS_EAP_MESSAGE_LENGTH_MAX`, reject a larger message.
		 */
		if (total_len > FR_TLS_EAP_MESSAGE_LENGTH_MAX(eap_tls_session->tls_session->conf)) {
			REDEBUG("Reassembled TLS record will be %zu bytes, "
				"greater than our maximum record size (%zu bytes)",
				total_len, FR_TLS_EAP_MESSAGE_LENGTH_MAX(eap_tls_session->tls_session->conf));
			return EAP_TLS_INVALID;
		}

		/*
		 *	wpa_supplicant's implementation of PEAPv0, and likely other
		 *	implementations of PEAPv0 will always include a Length flag
		 *	for every record fragment if performing mutual TLS auth.
		 *
		 *	If the eap_session says this is not the first fragment, then
		 *	don't count this as a new record, and continue as if we
		 *	hadn't seen the length flag.
		 */
		if (eap_tls_session->record_in_started) goto ignore_length;

		/*
		 *	This is the first fragment of a fragmented TLS record transfer.
		 */
		RDEBUG2("Peer indicated complete TLS record size will be %zu bytes", total_len);
		if (TLS_MORE_FRAGMENTS(eap_tls_data->flags)) {
			/*
			 *	Setting "M"ore fragments is not allowed if there are no fragments.
			 */
			if (frag_len == total_len) {
				REDEBUG("Peer set the More (M) flag, but the first TLS fragment (%zu bytes) "
					"already holds the whole TLS record", frag_len);
				return EAP_TLS_INVALID;
			}

			/*
			 *	The peer is free to send fragments of wildly varying
			 *	lengths, but the vast majority won't.
			 *
			 *	In this calculation we take into account the fact that the future
			 *	fragments are likely to be 4 bytes larger than the initial one
			 *	as they won't contain the length field.
			 */
			if (frag_len + 4) {	/* check for wrap, else clang scan gets excited */
				RDEBUG2("Expecting %i TLS record fragments",
					(int)((((total_len - frag_len) + ((frag_len + 4) - 1)) / (frag_len + 4)) + 1));
			}

			/*
			 *	First fragment. record_in_started bool was false,
			 *	and we received a length included + more fragments packet.
			 */
			RDEBUG2("Got first TLS record fragment (%zu bytes).  Peer indicated more fragments "
				"to follow", frag_len);
			eap_tls_session->record_in_total_len = total_len;
			eap_tls_session->record_in_recvd_len = frag_len;
			eap_tls_session->record_in_started = true;

			return EAP_TLS_RECORD_RECV_FIRST;
		}

		/*
		 *	Else this is the complete TLS record.
		 */
		if (total_len != frag_len) {
			REDEBUG("Peer indicated no more fragments, but TLS record length (%zu bytes) "
				"does not match EAP-TLS data length (%zu bytes)", total_len, frag_len);
			return EAP_TLS_INVALID;
		}

		/*
		 *	RFC5216 doesn't specify explicitly whether a non-fragmented
		 *	packet should include the length or not.
		 *
		 *	We support both options for maximum compatibility.
		 */
		RDEBUG2("Got complete TLS record, with length field (%zu bytes)", frag_len);
		return EAP_TLS_RECORD_RECV_COMPLETE;
	}

ignore_length:
	if (TLS_MORE_FRAGMENTS(eap_tls_data->flags)) {
		/*
		 *	If this is not an ongoing transfer, and we have the M flag
		 *	then this record transfer is invalid.
		 */
		if (!eap_tls_session->record_in_started) {
			REDEBUG("TLS More (M) flag set, but no fragmented record transfer was in progress");
			return EAP_TLS_INVALID;
		}

		/*
		 *	If this is an ongoing transfer, and we have the M flag,
		 *	then this is just an additional fragment.
		 */
		RDEBUG2("Got additional TLS record fragment (%zu bytes).  Peer indicated more fragments to follow",
			frag_len);
		eap_tls_session->record_in_recvd_len += frag_len;
		if (eap_tls_session->record_in_recvd_len > eap_tls_session->record_in_total_len) {
			REDEBUG("Total received TLS record fragments (%zu bytes), exceeds "
				"indicated TLS record length (%zu bytes)",
				eap_tls_session->record_in_recvd_len, eap_tls_session->record_in_total_len);
			return EAP_TLS_INVALID;
		}

		return EAP_TLS_RECORD_RECV_MORE;
	}

	/*
	 *	No L flag and no M flag. This is either the final fragment,
	 *	or a new transfer that was not started with a L flag, which
	 *	RFC5216 hints, may be acceptable.
	 *
	 *	If it's an in-progress record transfer, check we now have
	 *	the complete record.
	 */
	if (eap_tls_session->record_in_started) {
		eap_tls_session->record_in_started = false;

		RDEBUG2("Got final TLS record fragment (%zu bytes)", frag_len);
		eap_tls_session->record_in_recvd_len += frag_len;
		if (eap_tls_session->record_in_recvd_len != eap_tls_session->record_in_total_len) {
			REDEBUG("Total received TLS record fragments (%zu bytes), does not equal indicated "
				"TLS record length (%zu bytes)",
				eap_tls_session->record_in_recvd_len, eap_tls_session->record_in_total_len);
			return EAP_TLS_INVALID;
		}
		return EAP_TLS_RECORD_RECV_COMPLETE;
	}

	/*
	 *	None of the flags are set, it wasn't an in progress transfer,
	 *	but it's still a valid EAP-TLS packet.
	 */
	RDEBUG2("Got complete TLS record (%zu bytes)", frag_len);

	return EAP_TLS_RECORD_RECV_COMPLETE;
}

/** Process the result from the last TLS handshake round
 *
 * @return
 *	- eap_tls_session->state == EAP_TLS_FAIL if the message is invalid.
 *	- eap_tls_session->state == EAP_TLS_HANDLED if we need to send an
 *	  additional request to the peer.
 *	- eap_tls_session->state == EAP_TLS_ESTABLISHED if the handshake
 *	  completed successfully, and there's no more data to send.
 */
static unlang_action_t eap_tls_handshake_resume(request_t *request, void *uctx)
{
	eap_session_t		*eap_session = talloc_get_type_abort(uctx, eap_session_t);
	eap_tls_session_t	*eap_tls_session = talloc_get_type_abort(eap_session->opaque, eap_tls_session_t);
	fr_tls_session_t	*tls_session = talloc_get_type_abort(eap_tls_session->tls_session, fr_tls_session_t);
	unlang_action_t		ret = UNLANG_ACTION_CALCULATE_RESULT;

	switch (tls_session->result) {
	case FR_TLS_RESULT_IN_PROGRESS:
	default:
		fr_assert(0);	/* Shouldn't have been called */
		goto fail;

	case FR_TLS_RESULT_ERROR:
		REDEBUG("TLS receive handshake failed during operation");
		goto fail;

	case FR_TLS_RESULT_SUCCESS:
		break;
	}

	/*
	 *	We have an intermediate fragment, the peer is still sending more data.  The server can only
	 *	send an ACK while the peer is still sending, any data from OpenSSL stays in `dirty_out` until
	 *	the peer has sent the whole message.
	 *
	 *	The remainder of `eap_tls_handshake_resume()` must not run until the whole message has arrived.
	 *	For example, `peer_cert_ok` can be set once the Certificate message has arrived, before the peer
	 *	has sent CertificateVerify.  CertificateVerify proves that the peer holds the private key.
	 */
	if ((eap_tls_session->state == EAP_TLS_RECORD_RECV_FIRST) ||
	    (eap_tls_session->state == EAP_TLS_RECORD_RECV_MORE)) {
		if (eap_tls_ack(request, eap_session) < 0) goto fail;

		eap_tls_session->state = EAP_TLS_HANDLED;
		return UNLANG_ACTION_CALCULATE_RESULT;
	}

	/*
	 *	RFC 9190 Section 2.5
	 *
	 *	We need to signal the other end that TLS negotiation
	 *	is done.  We can't send a zero-length application data
	 *	message, so we send application data which is one byte
	 *	of zero.  This also pushes out any stateless session
	 *	tickets to the peer.
	 *
	 *	Note this is only done for when there is no application
	 *	data to be sent. So this is done always for EAP-TLS but
	 *	notably not for PEAP even on resumption.
	 *
	 *	We only want to send this application data IF:
	 *
	 *      * EAP-TLS / TTLS / PEAP - session was resumed
	 *	* EAP-TLS
	 *		* SSL init is finished (presumed to be checked elsewhere)
	 *		* we saw the client cert
	 *		* OR we're using unauthenticated EAP-TLS where
	 *		  the administrator has decided to not ask for
	 *		  the client cert
	 */
	if ((tls_session->info.version == TLS1_3_VERSION) &&
	    (tls_session->peer_cert_ok || eap_tls_session->authentication_success || SSL_session_reused(tls_session->ssl))) {
		if ((eap_session->type == FR_EAP_METHOD_TLS) || SSL_session_reused(tls_session->ssl)) {
			eap_tls_session->authentication_success = true;

			/*
			 *	Ensure only a single instance of the application data is added.
			 *	Some handshakes result in multiple passes through this path.
			 */
			if (!tls_session->sent_commitment) {
				RDEBUG2("(TLS) EAP Sending final Commitment Message.");
				(void) fr_dbuff_in_bytes(&tls_session->clean_in, (uint8_t) 0x00);
				tls_session->sent_commitment = true;
			}

			/*
			 *	Write out the application data if the session is ready for it.
			 */
			if (SSL_is_init_finished(tls_session->ssl)) fr_tls_session_send(request, tls_session);
		} else {

			/*
			 *	Returns UNLANG_ACTION_PUSHED_CHILD unless something has failed
			 */
			ret = fr_tls_session_async_handshake_push(request, tls_session);
			if (ret != UNLANG_ACTION_FAIL) return ret;

			REDEBUG("TLS receive handshake failed during operation");
			goto fail;
		}
	}

	/*
	 *	FIXME: return success/fail.
	 *
	 *	TLS proper can decide what to do, then.
	 */
	if (fr_dbuff_remaining(tls_session->dirty_out) > 0) {
		/*
		 *	If the handshake is finished and we have application data
		 *	then move to phase2.
		 *	This happens when a client sends application data in the
		 *	same packet as the handshake finished record, but OpenSSL
		 *	has decided to send a NewSessionTicket.
		 *	The client isn't expecting a ticket at this point.
		 */
		if (tls_session->seen_application_data && fr_dbuff_used(&tls_session->clean_out) > 0) goto phase2;

		if (eap_tls_request(request, eap_session) < 0) {
			REDEBUG("TLS failed composing a response");
			goto fail;
		}
		eap_tls_session->state = EAP_TLS_HANDLED;
		return UNLANG_ACTION_CALCULATE_RESULT;
	}

	/*
	 *	If there is no data to send, and
	 *	if the SSL handshake is finished, then return
	 *	EAP_TLS_ESTABLISHED.
	 *
	 *	For EAP-TLS this translates to an EAP-Success, for others
	 *	this begins phase2.
	 */
	if (eap_tls_session->phase2 || fr_tls_session_is_init_finished(tls_session)) {
	phase2:
		eap_tls_session->phase2 = true;

		/*
		 *	Init is finished.  The rest is
		 *	application data.
		 */
		tls_session->info.content_type = SSL3_RT_APPLICATION_DATA;
		eap_tls_session->state = EAP_TLS_ESTABLISHED;
		return UNLANG_ACTION_CALCULATE_RESULT;
	}

	/*
	 *	Who knows what happened...
	 */
	REDEBUG("TLS failed during operation");
fail:
	eap_tls_session->state = EAP_TLS_FAIL;

	/*
	 *	Record that the handshake failed, and let the caller deal
	 *	with it.
	 *
	 *	Every caller reaches eap_tls_fail(), which runs
	 *	"fail session" and discards the session.  Doing either of
	 *	those here as well would run the policy twice for one
	 *	failure.
	 */
	return UNLANG_ACTION_CALCULATE_RESULT;
}

/** Push functions to continue the handshake asynchronously
 *
 * @param[in] request		the current subrequest.
 * @param[in] eap_session	to continue.
 * @return
 *	- UNLANG_ACTION_PUSHED_CHILD
 */
static inline CC_HINT(always_inline) unlang_action_t eap_tls_handshake_push(request_t *request, eap_session_t *eap_session)
{
	eap_tls_session_t	*eap_tls_session = talloc_get_type_abort(eap_session->opaque, eap_tls_session_t);
	fr_tls_session_t	*tls_session = talloc_get_type_abort(eap_tls_session->tls_session, fr_tls_session_t);
	unlang_action_t		ua;

	/*
	 *	Will run after the handshake round completes
	 */
	if (unlang_function_push(request,
				 NULL,
				 eap_tls_handshake_resume,
				 NULL,
				 FR_SIGNAL_NONE, UNLANG_SUB_FRAME,
				 eap_session) < 0) return UNLANG_ACTION_FAIL;

	if (!fr_cond_assert((ua = fr_tls_session_async_handshake_push(request, tls_session)) == UNLANG_ACTION_PUSHED_CHILD)) {
		unlang_interpret_frame_discard(request);	/* Pop the resume function */
		return UNLANG_ACTION_FAIL;
	}

	return ua;
}

/** Process an EAP TLS request
 *
 * Here we implement a basic state machine.  The state machine is implicit and
 * is driven by the state of the TLS session and the flags sent.
 * INCOMING DATA:
 *   1. EAP-TLS receives TLS data from the peer.  During the handshake, EAP-TLS runs a handshake
 *      round whenever a fragment completes a TLS record.  After the handshake, EAP-TLS reassembles
 *      the whole message before OpenSSL reads the message.
 *   2. Store that data in a data structure with any other required info
 *   3. Hand this data structure to the TLS module.
 *   4. TLS module will perform its operations on the data and hands back to EAP-TLS
 * OUTGOING DATA:
 *   1. EAP-TLS if necessary will fragment it and send it to the destination.
 *
 * During EAP-TLS initialization, TLS Context object will be initialised and stored.
 * For every new authentication request, TLS will open a new session object and that
 * session object SHOULD be maintained even after the session is completed, for session
 * resumption.
 *
 * Note that we never return FAIL to the interpreter.  Instead, we
 * send the EAP failure back to the supplicant.
 *
 * @param request	the request
 * @param eap_session	to continue.
 * @return
 *	- UNLANG_ACTION_CALCULATE_RESULT
 */
unlang_action_t eap_tls_process(request_t *request, eap_session_t *eap_session)
{
	eap_tls_session_t	*eap_tls_session = talloc_get_type_abort(eap_session->opaque, eap_tls_session_t);
	fr_tls_session_t	*tls_session = eap_tls_session->tls_session;

	eap_round_t		*this_round = eap_session->this_round;

	eap_tls_data_t		*eap_tls_data;
	uint8_t			*data;
	size_t			data_len;

	fr_assert(request->parent);	/* must be a subrequest */

	RDEBUG2("Continuing EAP-TLS");

	/*
	 *	Call eap_tls_verify to sanity check the incoming EAP data.
	 */
	eap_tls_session->state = eap_tls_verify(request, eap_session);
	switch (eap_tls_session->state) {
	case EAP_TLS_INVALID:
	case EAP_TLS_FAIL:
		REDEBUG("[eap-tls verify] = %s", fr_table_str_by_value(eap_tls_status_table, eap_tls_session->state, "<INVALID>"));
		break;

	default:
		RDEBUG2("[eap-tls verify] = %s", fr_table_str_by_value(eap_tls_status_table, eap_tls_session->state, "<INVALID>"));
		break;
	}

	/*
	 *	Status in this here means 'state'.  Our state is determined passively
	 *	for EAP-TLS, based on what state OpenSSL reported the TLS session
	 *	to be in, and what flags were last received from the peer.
	 */
	switch (eap_tls_session->state) {
	/*
	 *	We've received a complete TLS record, this is the same as receiving a
	 *	fragment, except we also process the complete record.
	 */
	case EAP_TLS_RECORD_RECV_COMPLETE:
	/*
	 *	We've received a fragment of a TLS record
	 *
	 *	Determine where the TLS record starts.
	 *
	 *	If the length included flag is set, we need to skip over the 4 byte
	 *	message length field.
	 *
	 *	Next - Copy the fragment data into OpenSSL's dirty in buffer so that it
	 *	can process it in a later call.
	 */
	case EAP_TLS_RECORD_RECV_FIRST:
	case EAP_TLS_RECORD_RECV_MORE:
		eap_tls_data = (eap_tls_data_t *)this_round->response->type.data;
		if (TLS_LENGTH_INCLUDED(eap_tls_data->flags)) {
			data = (this_round->response->type.data + 5);		/* flags + TLS-Length */
			data_len = this_round->response->type.length - 5;	/* flags + TLS-Length */
		} else {
			data = this_round->response->type.data + 1;		/* flags */
			data_len = this_round->response->type.length - 1;	/* flags */
		}

		/*
		 *	Update the dirty_in buffer (data for reading by OpenSSL)
		 *
		 *	OpenSSL reads this, and writes clean data out.
		 *	The dirty_in buffer may contain partial TLS
		 *	records on exit.
		 */
		if (fr_dbuff_in_memcpy_partial(tls_session->dirty_in, data, data_len) != data_len) {
			REDEBUG("Exceeded maximum record size");
			eap_tls_session->state = EAP_TLS_FAIL;
			goto done;
		}

		/*
		 *	More fragments of the current TLS message will follow.
		 */
		if (eap_tls_session->state != EAP_TLS_RECORD_RECV_COMPLETE) {
			/*
			 *	We're still doing handshakes.  Run a handshake round whenever the fragment
			 *	completes at least one TLS record.  OpenSSL reads the records out of
			 *	`dirty_in`, which means that it holds only a one partial record.
			 *
			 *	The `verify certificate { ... }` section runs after every record of the message
			 *	has arrived.  i.e. after the peer has sent an entire Certificate message.
			 */
			if (!eap_tls_session->phase2 && !fr_tls_session_is_init_finished(tls_session) &&
			    eap_tls_record_scan(eap_tls_session, data, data_len)) {
				return eap_tls_handshake_push(request, eap_session);
			}

			/*
			 *	ACK the fragment, and wait for the next fragment, in either case:
			 *	  1. The fragment does not complete a TLS record.
			 *	  2. The handshake has finished.
			 */
			if (eap_tls_ack(request, eap_session) < 0) {
				eap_tls_session->state = EAP_TLS_FAIL;
			} else {
				eap_tls_session->state = EAP_TLS_HANDLED;
			}
			goto done;
		}

		/*
		 *	The current fragment ends the TLS message, re-initialize the fields.
		 */
		eap_tls_session->tls_record_hdr_len = 0;
		eap_tls_session->tls_record_body_left = 0;

		/*
		 *	We have a complete record.  If the handshake is finished
		 *	process it as application data, otherwise continue
		 *	the handshake.
		 */
		if (eap_tls_session->phase2 || fr_tls_session_is_init_finished(tls_session)) {
			int ret;

			eap_tls_session->phase2 = true;

			ret = fr_tls_session_recv(request, tls_session);
			switch (ret) {
			case 0:
				eap_tls_session->state = EAP_TLS_RECORD_RECV_COMPLETE;
				break;

			case 1:
				eap_tls_session->state = EAP_TLS_RECORD_RECV_MORE;
				break;

			default:
				eap_tls_session->state = EAP_TLS_FAIL;
				break;
			}
		} else {
			/*
			 *	Asynchronously process more handshake data
			 */
			return eap_tls_handshake_push(request, eap_session);
		}
		break;
	/*
	 *	We have fragments or records to send to the peer
	 */
	case EAP_TLS_RECORD_SEND:
		/*
		 *	Return a "yes we're done" if there's no more data to send,
		 *	and we've just managed to finish the SSL session initialization.
		 */
		if (!eap_tls_session->phase2 && (fr_dbuff_remaining(tls_session->dirty_out) == 0) &&
		    fr_tls_session_is_init_finished(tls_session)) {
			eap_tls_session->phase2 = true;
			eap_tls_session->state = EAP_TLS_ESTABLISHED;
			goto done;
		}

		if (eap_tls_request(request, eap_session) < 0) {
			eap_tls_session->state = EAP_TLS_FAIL;
		} else {
			eap_tls_session->state = EAP_TLS_HANDLED;
		}
		goto done;

	/*
	 *	Bad things happened and we're unable to continue.
	 */
	case EAP_TLS_INVALID:
	case EAP_TLS_FAIL:
	/*
	 *	Established means that we're done the initial handshake.
	 *
	 *	For TTLS and PEAP that means begin phase2
	 */
	case EAP_TLS_ESTABLISHED:
	default:
		goto done;
	}

 done:

	return UNLANG_ACTION_CALCULATE_RESULT;
}

/** Create a new fr_tls_session_t associated with an #eap_session_t
 *
 * Creates a new server fr_tls_session_t and associates it with an #eap_session_t
 * adding EAP specific opaque data to the SSL session created during fr_tls_session_t
 * initialisation.
 *
 * @param[in] request		The current subrequest.
 * @param[in] eap_session	to use as a context for the eap_tls_session_t
 * @param[in] ssl_ctx		to use to configure the fr_tls_session_t.
 * @param[in] client_cert	Whether we require the peer to prevent a certificate.
 * @return
 *	- A new eap_tls_session on success.
 *	- NULL on error.
 */
eap_tls_session_t *eap_tls_session_init(request_t *request, eap_session_t *eap_session,
					SSL_CTX *ssl_ctx, bool client_cert)
{
	eap_tls_session_t	*eap_tls_session;
	fr_tls_session_t	*tls_session;
	fr_tls_conf_t		*conf = fr_tls_ctx_conf(ssl_ctx);
	fr_pair_t		*vp;
	fr_pair_t		*tls_max, *tls_min;

	fr_assert(request->parent);	/* must be a subrequest */

	/*
	 *	This EAP session is associated with a TLS session
	 */
	eap_session->tls = true;
	MEM(eap_tls_session = talloc_zero(eap_session, eap_tls_session_t));

	/*
	 *	Initial state.
	 */
	eap_tls_session->state = EAP_TLS_START_SEND;

	/*
	 *	As per the RFC...
	 *
	 *	Broken protocols like PEAPv0 need this set to false.
	 */
	eap_tls_session->include_length = true;

	/*
	 *	We use default fragment size, unless the Framed-MTU
	 *	tells us it's too big.  Note that we do NOT account
	 *	for the EAP-TLS headers if conf->fragment_size is
	 *	large, because that config item looks to be confusing.
	 *
	 *	i.e. it should REALLY be called MTU, and the code here
	 *	should figure out what that means for TLS fragment size.
	 *	asking the administrator to know the internal details
	 *	of EAP-TLS in order to calculate fragment sizes is
	 *	just too much.
	 */
	vp = fr_pair_find_by_da(&request->request_pairs, NULL, attr_framed_mtu);

	/*
	 *	TLS 1.3 introduces the concept of early data (also known as zero
	 *	round trip data or 0-RTT data). Early data allows a client to send
	 *	data to a server in the first round trip of a connection, without
	 *	waiting for the TLS handshake to complete if the client has spoken
	 *	to the same server recently. This doesn't work for EAP, so we
	 *	disable early data.
	 */
	SSL_CTX_set_max_early_data(ssl_ctx, 0);

	/*
	 *	Every new session is started only from EAP-TLS-START.
	 *	Before Sending our initial EAP-TLS start open a new
	 *	SSL session.
	 *	Create all the required data structures & store them
	 *	in the SSL session's opaque data so that we can use
	 *	these data structures when we get the response.
	 */
	eap_tls_session->tls_session = tls_session = fr_tls_session_alloc_server(eap_tls_session, ssl_ctx,
										 request, client_cert);
	if (unlikely(!tls_session)) return NULL;

	/*
	 *	A TLS message from the peer can span multiple TLS records.  Because the server reassembles the
	 *	whole message in `dirty_in` after the handshake, `dirty_in` must be able to grow to
	 *	`FR_TLS_EAP_MESSAGE_LENGTH_MAX`.
	 */
	if (FR_TLS_EAP_MESSAGE_LENGTH_MAX(conf) > tls_session->dirty_size) {
		fr_tls_bio_dbuff_max_set(tls_session->into_ssl, FR_TLS_EAP_MESSAGE_LENGTH_MAX(conf));
	}

	/*
	 *	TLS-based methods need more rounds than other methods, so we bump it up here.
	 */
	eap_session->max_rounds = FR_TLS_EAP_MAX_ROUNDS(conf);

	/*
	 *	EAP-TTLS cannot reliably use stateless session tickets with TLS 1.3.
	 *
	 *	See src/lib/tls/session.c for explanations.
	 */
	switch (eap_session->type) {
	case FR_EAP_METHOD_TTLS:
		tls_session->disallow_stateless_tickets = true;
		break;

	default:
		break;
	}

	/*
	 *	Set our MTU, and enforce dynamic MTU
	 *
	 *	Account for the EAP header (4), and the EAP-TLS header
	 *	(6), as per Section 4.2 of RFC 2716.  What's left is
	 *	the maximum amount of data we read from a TLS buffer.
	 */
	tls_session->mtu = conf->fragment_size - 10;
	if (vp && (vp->vp_uint32 > 100) && (vp->vp_uint32 < tls_session->mtu)) {
		RDEBUG2("Setting fragment_len from %pP", vp);
		tls_session->mtu = vp->vp_uint32;
	}

	/*
	 *	Track EAP-TLS inside of a tunneled method.  The outer TLS session encrypts each inner packet,
	 *	which adds a record header, plus the IV, MAC or tag, and padding.  The inner MTU therefore
	 *	needs to be smaller than the outer one, so that the inner TLS fragments fit within the outer
	 *	TLS fragments.
	 */
	if (eap_session_in_tunnel(eap_session->request) && (tls_session->mtu > (EAP_TLS_NESTED_OVERHEAD + 100))) {
		tls_session->mtu -= EAP_TLS_NESTED_OVERHEAD;
		RDEBUG2("Nested inside another EAP method, lowering fragment_len to %zu", tls_session->mtu);
	}

	/*
	 *	Add the EAP-Identity value to the TLS session so
	 *	it's available in all the TLS callbacks.
	 */
	{
		fr_pair_t	*identity;

		MEM(identity = fr_pair_afrom_da(tls_session, attr_eap_identity));
		fr_pair_value_bstrdup_buffer(identity, eap_session->identity, true);
		fr_tls_session_extra_pair_add_shallow(tls_session, identity);
	}

	/*
	 *	Add the EAP-Type we're running to the subrequest.
	 */
	{
		fr_pair_t	*type_vp;

		MEM(type_vp = fr_pair_afrom_da(tls_session, attr_eap_type));
		type_vp->vp_uint32 = eap_session->type;
		fr_tls_session_extra_pair_add_shallow(tls_session, type_vp);
	}

	/*
	 *	Associate various bits of opaque data with the session.
	 */
	SSL_set_ex_data(tls_session->ssl, FR_TLS_EX_INDEX_EAP_SESSION, (void *)eap_session);
	SSL_set_ex_data(tls_session->ssl, FR_TLS_EX_INDEX_TLS_SESSION, (void *)tls_session);
	SSL_set_ex_data(tls_session->ssl, FR_TLS_EX_INDEX_CONF, (void *)conf);
	SSL_set_ex_data(tls_session->ssl, FR_TLS_EX_INDEX_IDENTITY, (void *)&(eap_session->identity));

	tls_max = fr_pair_find_by_da(&request->control_pairs, NULL, attr_tls_max_version);
	tls_min = fr_pair_find_by_da(&request->control_pairs, NULL, attr_tls_min_version);
	if (tls_max && tls_min && (tls_min->vp_float32 > tls_max->vp_float32)) {
		RERROR("Can't set TLS min version greater than max version");
		goto skip_tls_version;
	}

#define SET_TLS_VERSION(_type) \
	if (tls_ ## _type) { \
		int tls_version = 0; \
		if (tls_ ## _type->vp_float32 >= (float) 1.3) { \
			tls_version = TLS1_3_VERSION; \
		} else if (tls_ ## _type->vp_float32 >= (float) 1.2) { \
			tls_version = TLS1_2_VERSION; \
		} else if (tls_ ## _type->vp_float32 >= (float) 1.1) { \
			tls_version = TLS1_1_VERSION; \
		} \
		if (tls_version) { \
			if (SSL_set_ ## _type ## _proto_version(tls_session->ssl, tls_version) != 1) {\
				RERROR("Failed to set %pP", tls_ ## _type); \
			} else { \
				RDEBUG2("Setting TLS " #_type " version to %0.1f", (double) tls_ ## _type->vp_float32); \
			} \
		} else { \
			RWARN("Invalid value %pP", tls_ ## _type); \
		} \
	}

	SET_TLS_VERSION(max)
	SET_TLS_VERSION(min)
skip_tls_version:

	return eap_tls_session;
}

/** Estimate the maximum size of the Certificate message sent by the server
 *
 * The estimate assumes TLS 1.3 framing, because only TLS 1.3 adds the extensions length and the request
 * context.  Each certificate takes a 3-octet length, the Distinguished Encoding Rules (DER) encoding, and a
 * 2-octet extensions length.  The message adds a 4-octet handshake header, a 3-octet list length, and a
 * 1-octet request context.
 *
 * When `include_root_ca = no`, OpenSSL removes the self-signed root certificate from the chain that the
 * server sends.  The estimate then skips every self-signed certificate other than the leaf.
 *
 * @param[in] chain	parsed from a `chain { ... }` subsection.
 * @return the estimated size of the Certificate message.
 */
static size_t eap_tls_chain_len(fr_tls_chain_conf_t const *chain)
{
	size_t	len = 4 + 3 + 1;
	int	i;

DIAG_OFF_OPTIONAL(used-but-marked-unused)	/* fix spurious warnings for sk macros */
	for (i = -1; i < sk_X509_num(chain->extra); i++) {
		X509	*cert;
		int	der_len;

		cert = (i < 0) ? chain->leaf : sk_X509_value(chain->extra, i);

		if ((i >= 0) && !chain->include_root_ca && (X509_get_extension_flags(cert) & EXFLAG_SS)) continue;

		der_len = i2d_X509(cert, NULL);
		if (der_len < 0) continue;

		len += 3 + (size_t) der_len + 2;
	}
DIAG_ON_OPTIONAL(used-but-marked-unused)

	return len;
}

/** Apply the limits that EAP puts on a parsed `tls { ... }` section
 *
 * The submodule's own rules parse the section, through the
 * `FR_CONF_SUBSECTION_ALLOC` row that names `fr_tls_server_config`.
 *
 * @param[in] cs		the submodule's section.
 * @param[in,out] tls_conf	parsed from the `tls { ... }` subsection.
 * @param[in] delayed_tickets	Does this EAP type need delayed session tickets.
 */
void eap_tls_conf_check(CONF_SECTION *cs, fr_tls_conf_t *tls_conf, bool delayed_tickets)
{
	/*
	 *	There isn't any point to having EAP sessions cache
	 *	lifetimes which are very low.  Arguably, the minimum
	 *	lifetime should be a few hours.  We only limit it here
	 *	to 15min, because anything lower is pretty much
	 *	ridiculous.
	 *
	 *	If the administrator also sets it too low, then we
	 *	raise it.
	 */
	if (!tls_conf->cache.min_lifetime_is_set ||
	    fr_time_delta_lt(tls_conf->cache.min_lifetime, fr_time_delta_from_sec(15 * 60))) {
		tls_conf->cache.min_lifetime = fr_time_delta_from_sec(15 * 60);
		cf_log_warn_by_child(cs, "tls", "Raising EAP session.min_lifetime to %pV",
				     fr_box_time_delta(tls_conf->cache.min_lifetime));
	}

	/*
	 *	Most EAP methods send the ticket after the authentication has succeeded, not in the TLS handshake.
	 */
	tls_conf->delayed_tickets = delayed_tickets;

	if (tls_conf->buffer_size < FR_TLS_EAP_BUFFER_SIZE_MIN) {
		if (tls_conf->buffer_size) {
			cf_log_warn_by_child(cs, "tls", "Raising EAP buffer_size from %u to %u",
					     tls_conf->buffer_size, (unsigned int) FR_TLS_EAP_BUFFER_SIZE_MIN);
		}
		tls_conf->buffer_size = FR_TLS_EAP_BUFFER_SIZE_MIN;
	}

	if (tls_conf->buffer_size > FR_TLS_EAP_BUFFER_SIZE_MAX) {
		cf_log_warn_by_child(cs, "tls", "Lowering EAP buffer_size from %u to %u",
				     tls_conf->buffer_size, (unsigned int) FR_TLS_EAP_BUFFER_SIZE_MAX);
		tls_conf->buffer_size = FR_TLS_EAP_BUFFER_SIZE_MAX;
	}

	/*
	 *	If `min_fragment_size` is too small, then we would allow way too many rounds.
	 *
	 *	If `min_fragment_size` is larger than the RFC required `EAP_MIN_FRAGMENT_LEN`, we would reject
	 *	every fragment which is RFC compliant.
	 */
	if (tls_conf->min_fragment_size < FR_TLS_EAP_MIN_FRAGMENT_SIZE_MIN) {
		cf_log_warn_by_child(cs, "tls", "Raising EAP min_fragment_size from %u to %d",
				     tls_conf->min_fragment_size, FR_TLS_EAP_MIN_FRAGMENT_SIZE_MIN);
		tls_conf->min_fragment_size = FR_TLS_EAP_MIN_FRAGMENT_SIZE_MIN;
	}

	if (tls_conf->min_fragment_size > EAP_MIN_FRAGMENT_LEN) {
		cf_log_warn_by_child(cs, "tls", "Lowering EAP min_fragment_size from %u to %u",
				     tls_conf->min_fragment_size, (unsigned int) EAP_MIN_FRAGMENT_LEN);
		tls_conf->min_fragment_size = EAP_MIN_FRAGMENT_LEN;
	}

	/*
	 *	OpenSSL rejects a client certificate chain larger than `max_cert_list`.  Because the same
	 *	Certificate Authority (CA) usually signs the client certificate and the server certificate,
	 *	the client chain is usually about the same size as the server chain.
	 *
	 *	We estimate the lower bound for `max_cert_list` by using the size pf the largest server chain.
	 *	This estimate doesn't include the 
	 */
	if (tls_conf->chains) {
		size_t	i, chain_len = 0;

		for (i = 0; i < talloc_array_length(tls_conf->chains); i++) {
			size_t len = eap_tls_chain_len(tls_conf->chains[i]);

			if (len > chain_len) chain_len = len;
		}

		if (chain_len > tls_conf->max_cert_list) {
			cf_log_warn_by_child(cs, "tls", "Setting EAP 'max_cert_list = %zu' (from %u) "
					     "to fit the largest server certificate chain",
					     chain_len, tls_conf->max_cert_list);
			tls_conf->max_cert_list = chain_len;
		}
	}
}

/** Check that the TLS configuration does not need stateless session tickets
 *
 * EAP-TTLS does not use stateless session tickets with TLS 1.3.  TTLS sessions set
 * `disallow_stateless_tickets`, and the ticket code creates no stateless ticket.
 *
 * - `session.mode = "stateless"` needs stateless tickets, so with TLS 1.3 allowed the method
 *   cannot work as configured.  That is an error.
 * - `session.mode = "auto"` allows stateless tickets, but does not need them.  That is a warning.
 *
 * @param[in] cs		the submodule's section.
 * @param[in] tls_conf		parsed from the `tls { ... }` subsection.
 *	- 0 on success.
 *	- -1 if the configuration requires stateless session tickets.
 */
int eap_tls_check_stateless(CONF_SECTION *cs, fr_tls_conf_t const *tls_conf)
{
	/*
	 *	No TLS 1.3 means no stateless tickets, which TLS 1.2 and earlier do not use.
	 */
	if ((tls_conf->tls_max_version > 0) && (tls_conf->tls_max_version < (float)1.3)) return 0;

	if (!(tls_conf->cache.mode & FR_TLS_TICKET_STATELESS)) return 0;

	if (tls_conf->cache.mode == FR_TLS_TICKET_AUTO) {
		cf_log_warn_by_child(cs, "tls", "Stateless session tickets do not work with this EAP method, "
				     "and are not used with TLS 1.3");
		return 0;
	}

	cf_log_err_by_child(cs, "tls", "session.mode = \"stateless\" does not work with this EAP method, "
			    "which does not use stateless session tickets with TLS 1.3.");

	/*
	 *	`auto` is rewritten to `stateless` when there is no stateful cache.  The administrator
	 *	still asked for `auto`.
	 */
	if (tls_conf->cache.mode_is_auto) {
		cf_log_warn_by_child(cs, "tls", "Add a 'store session { ... }' section to save stateful tickets, or");
		cf_log_warn_by_child(cs, "tls", "use session.mode = \"disabled\",");
	} else {
		cf_log_warn_by_child(cs, "tls", "Use session.mode = \"auto\" or \"disabled\",");
	}
	cf_log_warn_by_child(cs, "tls", "or set tls_max_version = 1.2");

	return -1;
}
