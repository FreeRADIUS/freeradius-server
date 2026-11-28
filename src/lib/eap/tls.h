#pragma once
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
 * @file lib/eap/tls.h
 * @brief Generic EAP over TLS API
 *
 * @copyright 2001 hereUare Communications, Inc. (raghud@hereuare.com)
 * @copyright 2003 Alan DeKok (aland@freeradius.org)
 * @copyright 2006 The FreeRADIUS server project
 */

RCSIDH(lib_eap_tls_h, "$Id$")
USES_APPLE_DEPRECATED_API	/* OpenSSL API has been deprecated by Apple */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <netdb.h>
#include <fcntl.h>
#include <signal.h>

#include <ctype.h>
#include <sys/time.h>
#include <arpa/inet.h>

#ifdef HAVE_UNISTD_H
#  include <unistd.h>
#endif

#include <freeradius-devel/server/base.h>
#include <freeradius-devel/tls/base.h>
#include <freeradius-devel/eap/base.h>

#define TLS_HEADER_LEN 4
#define TLS_HEADER_LENGTH_FIELD_LEN 4

/** Overhead subtracted from the MTU of an EAP-TLS session which is nested inside a tunneled method.
 *
 * The outer TLS session adds a 5 octet record header, plus the IV, MAC or tag, and padding of the cipher
 * suite, to every inner EAP packet.  This value is a conservative allowance and is not an exact figure.
 */
#define EAP_TLS_NESTED_OVERHEAD 100

/*
 *	RFC 2716, Section 4.2:
 *
 *	   Flags
 *
 *      0 1 2 3 4 5 6 7 8
 *      +-+-+-+-+-+-+-+-+
 *      |L M S R R R R R|
 *      +-+-+-+-+-+-+-+-+
 *
 *      L = Length included
 *      M = More fragments
 *      S = EAP-TLS start
 *      R = Reserved
 */
#define TLS_RESERVED4(x) 	(((x) & 0x01) != 0)
#define TLS_RESERVED3(x) 	(((x) & 0x02) != 0)
#define TLS_RESERVED2(x) 	(((x) & 0x04) != 0)
#define TLS_RESERVED1(x) 	(((x) & 0x08) != 0)
#define TLS_RESERVED0(x) 	(((x) & 0x10) != 0)
#define TLS_START(x) 		(((x) & 0x20) != 0)
#define TLS_MORE_FRAGMENTS(x) 	(((x) & 0x40) != 0)
#define TLS_LENGTH_INCLUDED(x) 	(((x) & 0x80) != 0)

#define SET_START(x) 		((x) | (0x20))
#define SET_MORE_FRAGMENTS(x) 	((x) | (0x40))
#define SET_LENGTH_INCLUDED(x) 	((x) | (0x80))

#define FR_TLS_EAP_BUFFER_SIZE_MIN	(2048)
#define FR_TLS_EAP_BUFFER_SIZE_MAX	(65536)

/** The largest TLS message which the peer can send in one set of EAP-TLS fragments
 *
 * After the handshake, the server reassembles the whole message in `dirty_in` before passing the message
 * to OpenSSL.  The limit bounds the memory which a peer can use in one session.
 */
#define FR_TLS_EAP_MESSAGE_LENGTH_MAX(_conf)	((size_t) (_conf)->max_cert_list)

#define FR_TLS_EAP_MIN_FRAGMENT_SIZE_MIN (500)

/** Maximum number of round trips for an EAP session which uses TLS
 *
 *  Because the peer may send a message of `FR_TLS_EAP_MESSAGE_LENGTH_MAX` octets in fragments of
 *  `conf->min_fragment_size` octets, the limit allows one round per fragment.  The limit then adds
 *  `EAP_SESSION_MAX_ROUNDS` rounds for the other packets of the session.
 *
 *  @todo - We arguably want to have a different number of rounds if a client certificate is sent, as that
 *  adds more data.  We also want to bump up the rounds when EAP-TLS is done inside of another EAP method.
 *
 *  @todo - EAP_SESSION_MAX_ROUNDS is arguably wrong here.  We want to allocate a round or two for the
 *  EAP-Request/Identity, ClientHello, and some inner-tunnel data.  That's likely less than 50.
 */
#define FR_TLS_EAP_MAX_ROUNDS(_conf) \
	((int) (FR_TLS_EAP_MESSAGE_LENGTH_MAX(_conf) / (_conf)->min_fragment_size) + EAP_SESSION_MAX_ROUNDS)

typedef enum : uint8_t {
	EAP_TLS_INVALID = 0,	  			//!< Invalid, don't reply.
	EAP_TLS_ESTABLISHED,       			//!< Session established, send success (or start phase2).
	EAP_TLS_FAIL,       				//!< Fail, send fail.
	EAP_TLS_HANDLED,	  			//!< TLS code has handled it.

	/*
	 *	Composition states, we need to
	 *	compose a request of this type.
	 */
	EAP_TLS_START_SEND,       			//!< We're starting a new TLS session.
	EAP_TLS_RECORD_SEND,       			//!< We're sending a record.
	EAP_TLS_ACK_SEND,       			//!< Acknowledge receipt of a record or record fragment.

	/*
	 *	Receive states, we received a
	 *	response containing a fragment of a
	 *	record.
	 */
	EAP_TLS_RECORD_RECV_FIRST,    			//!< Received first fragment of a record.
	EAP_TLS_RECORD_RECV_MORE,    			//!< Received additional fragment of a record.
	EAP_TLS_RECORD_RECV_COMPLETE 			//!< Received final fragment of a record.
} eap_tls_status_t;

typedef struct {
	uint8_t		flags;
	uint8_t		data[];
} eap_tls_data_t;

/** Tracks the state of an EAP-TLS session
 *
 * Contains any EAP-TLS specific state information, such as whether we're
 * sending/receiving fragments, and the progress of those operations.
 *
 * TLS session state is stored in a fr_tls_session_t accessed via the tls_session field.
 */
typedef struct {
	eap_tls_status_t	state;			//!< The state of the EAP-TLS session.

	fr_tls_session_t	*tls_session;		//!< TLS session used to authenticate peer
							//!< or tunnel sensitive data.

	int			base_flags;		//!< Some protocols use the reserved bits of the EAP-TLS
							//!< flags (such as PEAP).  This allows the base flags to
							//!< be set.

	bool			phase2;			//!< Whether we're in phase 2

	bool			include_length;		//!< A flag to include length in every TLS Data/Alert packet.
							//!< If set to no then only the first fragment contains length.

	bool			authentication_success;	//! for methods with inner auth, if the inner auth succeeded.

	bool			ack;			//!< Whether the last EAP-TLS packet that we sent was an ACK.

	bool			record_out_started;	//!< Whether a record transfer to the peer is currently
							//!< in progress.
	size_t			record_out_total_len;	//!< Actual/Total TLS message length we're sending.

	bool			record_in_started;	//!< Whether a record transfer from the peer is currently
							//!< in progress.
	size_t			record_in_total_len;	//!< How long the peer indicated the complete tls record
							//!< would be.
	size_t			record_in_recvd_len;	//!< How much of the record we've received so far.

	uint8_t			tls_record_hdr[5];	//!< Header of the TLS record which the peer is sending.
	size_t			tls_record_hdr_len;	//!< Number of octets of `tls_record_hdr` which have
							///< arrived.
	size_t			tls_record_body_left;	//!< Octets of the TLS record body which have not yet
							///< arrived.
} eap_tls_session_t;

typedef struct {
	char const		*keying_prf_label;	//!< PRF label to use for generating keying material.
							//!< If NULL, no MPPE keys will be generated.
	size_t			keying_prf_label_len;	//!< length of the keying PRF label.

	char const		*sessid_prf_label;	//!< PRF label to use when generating the session ID.
							//!< If NULL, session ID will be based on client/server randoms.
	size_t			sessid_prf_label_len;	//!< Length of the session ID PRF label.

	uint8_t			context[1];		//!< for TLS 1.3 context, is the EAP Type code
	size_t			context_len;		//!< length of the context

	int			use_context;		//!< for SSL_export_keying_material().
} eap_tls_prf_label_t;

extern fr_table_num_ordered_t const eap_tls_status_table[];
extern size_t eap_tls_status_table_len;

/*
 *	Externally exported TLS functions.
 */
unlang_action_t		eap_tls_process(request_t *request, eap_session_t *eap_session) CC_HINT(nonnull);

int			eap_tls_start(request_t *request, eap_session_t *eap_session) CC_HINT(nonnull);

unlang_action_t		eap_tls_success(request_t *request, eap_session_t *eap_session, eap_tls_prf_label_t *prf_label) CC_HINT(nonnull(1,2));

unlang_action_t		eap_tls_fail(request_t *request, eap_session_t *eap_session) CC_HINT(nonnull);
			/*!< The caller must set its result before calling this,
			     because the return value may be UNLANG_ACTION_PUSHED_CHILD. */

int			eap_tls_request(request_t *request, eap_session_t *eap_session) CC_HINT(nonnull);

int			eap_tls_compose(request_t *request, eap_session_t *eap_session,
					eap_tls_status_t status, uint8_t flags,
					fr_dbuff_t *record, size_t record_len, size_t frag_len);

/* MPPE key generation */
void			eap_crypto_prf_label_init(eap_tls_prf_label_t *prf_label, eap_session_t *eap_session,
						  char const *keying_prf_label, size_t keying_prf_label_len);

int			eap_crypto_mppe_keys(request_t *request, SSL *ssl, eap_tls_prf_label_t *prf_label) CC_HINT(nonnull);

int			eap_crypto_tls_session_id(TALLOC_CTX *ctx, request_t *request,
						  SSL *ssl, eap_tls_prf_label_t *prf_label, uint8_t **out,
						  uint8_t eap_type);

/* EAP-TLS framework */
eap_tls_session_t	*eap_tls_session_init(request_t *request, eap_session_t *eap_session,
					      SSL_CTX *ssl_ctx, bool client_cert) CC_HINT(nonnull);


void			eap_tls_conf_check(CONF_SECTION *cs, fr_tls_conf_t *tls_conf, bool delayed_tickets) CC_HINT(nonnull);

int			eap_tls_check_stateless(CONF_SECTION *cs, fr_tls_conf_t const *tls_conf) CC_HINT(nonnull);
