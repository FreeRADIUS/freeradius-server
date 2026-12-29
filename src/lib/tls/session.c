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
 *
 * @file tls/session.c
 * @brief Initialise OpenSSL sessions, and read/write data to/from them.
 *
 * @copyright 2026 Network RADIUS SAS (legal@networkradius.com)
 */
#ifdef WITH_TLS
#define LOG_PREFIX "tls"
#define _TLS_PRIVATE 1

#include <freeradius-devel/server/pair.h>
#include <freeradius-devel/server/log.h>

#include <freeradius-devel/util/debug.h>
#include <freeradius-devel/util/math.h>
#include <freeradius-devel/util/base16.h>
#include <freeradius-devel/util/skip.h>
#include <freeradius-devel/util/pair_legacy.h>

#include <freeradius-devel/protocol/freeradius/freeradius.internal.h>

#include <freeradius-devel/unlang/action.h>
#include <freeradius-devel/unlang/call.h>
#include <freeradius-devel/unlang/interpret.h>
#include <freeradius-devel/unlang/subrequest.h>

#include <sys/stat.h>
#include <fcntl.h>

#include <freeradius-devel/protocol/tls/freeradius.h>

#include "attrs.h"
#include "base.h"
#include "dtls.h"
#include "log.h"

#include <openssl/x509v3.h>
#include <openssl/ssl.h>

static char const *tls_content_type_str[] = {
	[SSL3_RT_CHANGE_CIPHER_SPEC]		= "change_cipher_spec",
	[SSL3_RT_ALERT]				= "alert",
	[SSL3_RT_HANDSHAKE]			= "handshake",
	[SSL3_RT_APPLICATION_DATA]		= "application_data",
#ifdef SSL3_RT_HEADER
	[SSL3_RT_HEADER]			= "header",
#endif
#ifdef SSL3_RT_INNER_CONTENT_TYPE
	[SSL3_RT_INNER_CONTENT_TYPE]		= "inner_content_type",
#endif
};

static char const *tls_alert_description_str[] = {
	[SSL3_AD_CLOSE_NOTIFY]			= "close_notify",
	[SSL3_AD_UNEXPECTED_MESSAGE]		= "unexpected_message",
	[SSL3_AD_BAD_RECORD_MAC]		= "bad_record_mac",
	[TLS1_AD_DECRYPTION_FAILED]		= "decryption_failed",
	[TLS1_AD_RECORD_OVERFLOW]		= "record_overflow",
	[SSL3_AD_DECOMPRESSION_FAILURE]		= "decompression_failure",
	[SSL3_AD_HANDSHAKE_FAILURE]		= "handshake_failure",
	[SSL3_AD_BAD_CERTIFICATE]		= "bad_certificate",
	[SSL3_AD_UNSUPPORTED_CERTIFICATE]	= "unsupported_certificate",
	[SSL3_AD_CERTIFICATE_REVOKED]		= "certificate_revoked",
	[SSL3_AD_CERTIFICATE_EXPIRED]		= "certificate_expired",
	[SSL3_AD_CERTIFICATE_UNKNOWN]		= "certificate_unknown",
	[SSL3_AD_ILLEGAL_PARAMETER]		= "illegal_parameter",
	[TLS1_AD_UNKNOWN_CA]			= "unknown_ca",
	[TLS1_AD_ACCESS_DENIED]			= "access_denied",
	[TLS1_AD_DECODE_ERROR]			= "decode_error",
	[TLS1_AD_DECRYPT_ERROR]			= "decrypt_error",
	[TLS1_AD_EXPORT_RESTRICTION]		= "export_restriction",
	[TLS1_AD_PROTOCOL_VERSION]		= "protocol_version",
	[TLS1_AD_INSUFFICIENT_SECURITY]		= "insufficient_security",
	[TLS1_AD_INTERNAL_ERROR]		= "internal_error",
	[TLS1_AD_USER_CANCELLED]		= "user_cancelled",
	[TLS1_AD_NO_RENEGOTIATION]		= "no_renegotiation",
#ifdef TLS13_AD_MISSING_EXTENSION
	[TLS13_AD_MISSING_EXTENSION]		= "missing_extension",
#endif
#ifdef TLS13_AD_CERTIFICATE_REQUIRED
	[TLS13_AD_CERTIFICATE_REQUIRED]		= "certificate_required",
#endif
#ifdef TLS1_AD_UNSUPPORTED_EXTENSION
	[TLS1_AD_UNSUPPORTED_EXTENSION]		= "unsupported_extension",
#endif
#ifdef TLS1_AD_CERTIFICATE_UNOBTAINABLE
	[TLS1_AD_CERTIFICATE_UNOBTAINABLE]	= "certificate_unobtainable",
#endif
#ifdef  TLS1_AD_UNRECOGNIZED_NAME
	[TLS1_AD_UNRECOGNIZED_NAME]		= "unrecognised_name",
#endif
#ifdef TLS1_AD_BAD_CERTIFICATE_STATUS_RESPONSE
	[TLS1_AD_BAD_CERTIFICATE_STATUS_RESPONSE] = "bad_certificate_status_response",
#endif
#ifdef TLS1_AD_BAD_CERTIFICATE_HASH_VALUE
	[TLS1_AD_BAD_CERTIFICATE_HASH_VALUE]	= "bad_certificate_hash_value",
#endif
#ifdef TLS1_AD_UNKNOWN_PSK_IDENTITY
	[TLS1_AD_UNKNOWN_PSK_IDENTITY]		= "unknown_psk_identity",
#endif
#ifdef TLS1_AD_NO_APPLICATION_PROTOCOL
	[TLS1_AD_NO_APPLICATION_PROTOCOL]	= "no_application_protocol",
#endif
};

static char const *tls_handshake_type_str[] = {
	[SSL3_MT_HELLO_REQUEST]			= "hello_request",
	[SSL3_MT_CLIENT_HELLO]			= "client_hello",
	[SSL3_MT_SERVER_HELLO]			= "server_hello",
#ifdef SSL3_MT_NEWSESSION_TICKET
	[SSL3_MT_NEWSESSION_TICKET]		= "new_session_ticket",
#endif
#ifdef SSL3_MT_END_OF_EARLY_DATA
	[SSL3_MT_END_OF_EARLY_DATA]		= "end_of_early_data",
#endif
#ifdef SSL3_MT_ENCRYPTED_EXTENSIONS
	[SSL3_MT_ENCRYPTED_EXTENSIONS]		= "encrypted_extensions",
#endif
	[SSL3_MT_CERTIFICATE]			= "certificate",
	[SSL3_MT_SERVER_KEY_EXCHANGE]		= "server_key_exchange",
	[SSL3_MT_CERTIFICATE_REQUEST]		= "certificate_request",
	[SSL3_MT_SERVER_DONE]			= "server_hello_done",
	[SSL3_MT_CERTIFICATE_VERIFY]		= "certificate_verify",
	[SSL3_MT_CLIENT_KEY_EXCHANGE]		= "client_key_exchange",
	[SSL3_MT_FINISHED]			= "finished",
#ifdef SSL3_MT_CERTIFICATE_URL
	[SSL3_MT_CERTIFICATE_URL]		= "certificate_url",
#endif
#ifdef SSL3_MT_CERTIFICATE_STATUS
	[SSL3_MT_CERTIFICATE_STATUS]		= "certificate_status",
#endif
#ifdef SSL3_MT_SUPPLEMENTAL_DATA
	[SSL3_MT_SUPPLEMENTAL_DATA]		= "supplemental_data",
#endif
#ifdef SSL3_MT_KEY_UPDATE
	[SSL3_MT_KEY_UPDATE]			= "key_update",
#endif
#ifdef SSL3_MT_COMPRESSED_CERTIFICATE
	[SSL3_MT_COMPRESSED_CERTIFICATE]	= "compressed_certificate",
#endif
#ifdef SSL3_MT_NEXT_PROTO
	[SSL3_MT_NEXT_PROTO]			= "next_proto",
#endif
#ifdef SSL3_MT_MESSAGE_HASH
	[SSL3_MT_MESSAGE_HASH]			= "message_hash",
#endif
#ifdef DTLS1_MT_HELLO_VERIFY_REQUEST
	[DTLS1_MT_HELLO_VERIFY_REQUEST]		= "hello_verify_request",
#endif
#ifdef SSL3_MT_CHANGE_CIPHER_SPEC
	[SSL3_MT_CHANGE_CIPHER_SPEC]		= "change_cipher_spec",
#endif
};

/** Return the static private key password we have configured
 *
 * @param[out] buf	Where to write the password to.
 * @param[in] size	The length of buf.
 * @param[in] rwflag
 *			- 0 if password used for decryption.
 *			- 1 if password used for encryption.
 * @param[in] u	The static password.
 * @return
 *	- 0 on error.
 *	- >0 on success (the length of the password).
 */
int fr_tls_session_password_cb(char *buf, int size, int rwflag UNUSED, void *u)
{
	size_t len;

	/*
	 *	We do this instead of not registering the callback
	 *	to ensure OpenSSL doesn't try and read a password
	 *	from stdin (causes server to block).
	 */
	if (!u) {
		ERROR("Private key encrypted but no private_key_password configured");
		return 0;
	}

	len = strlcpy(buf, (char *)u, size);
	if (len >= (size_t)size) {
		ERROR("Password too long.  Maximum length is %i bytes", size - 1);
		return 0;
	}

	return (int)len;
}

#ifdef PSK_MAX_IDENTITY_LEN
/** Verify the PSK identity contains no reserved chars
 *
 * @param identity to check.
 * @return
 *	- true identity does not contain reserved chars.
 *	- false identity contains reserved chars.
 */
static bool session_psk_identity_is_safe(const char *identity)
{
	char c;

	if (!identity) return true;

	while ((c = *(identity++)) != '\0') {
		if (isalpha((uint8_t) c) || isdigit((uint8_t) c) || isspace((uint8_t) c) ||
		    (c == '@') || (c == '-') || (c == '_') || (c == '.')) {
			continue;
		}

		return false;
	}

	return true;
}

/** Determine the PSK to use for an outgoing connection
 *
 * @param[in] ssl		session.
 * @param[in] identity		The identity of the PSK to search for.
 * @param[out] psk		Where to write the PSK we found (if any).
 * @param[in] max_psk_len	The length of the buffer provided for PSK.
 * @return
 *	- 0 if no PSK matching identity was found.
 *	- >0 if a PSK matching identity was found (the length of bytes written to psk).
 */
unsigned int fr_tls_session_psk_client_cb(SSL *ssl, UNUSED char const *hint,
					  char *identity, unsigned int max_identity_len,
					  unsigned char *psk, unsigned int max_psk_len)
{
	unsigned int psk_len;
	fr_tls_conf_t *conf;

	conf = (fr_tls_conf_t *)SSL_get_ex_data(ssl, FR_TLS_EX_INDEX_CONF);
	if (!conf) return 0;

	psk_len = talloc_array_length(conf->psk.key);
	if (psk_len > max_psk_len) return 0;

	strlcpy(identity, conf->psk.identity, max_identity_len);
	memcpy(psk, conf->psk.key, psk_len);

	return psk_len;
}

/** Forget the result of `load psk`, so that the next handshake starts with no pending call
 *
 * @param[in] tls_session	The TLS session that the section ran for.
 */
static void tls_session_psk_reset(fr_tls_session_t *tls_session)
{
	TALLOC_FREE(tls_session->psk.key);
	tls_session->psk.key_len = 0;
	tls_session->psk.state = FR_TLS_PSK_INIT;
}

/** Determine the PSK to use for an incoming connection
 *
 * When the virtual server has a `load psk` section, the callback pauses
 * the handshake.  tls_session_async_handshake_cont() then pushes the
 * section with fr_tls_session_psk_pending_push().  Once the section has
 * finished, the callback returns the key that the section placed in
 * `reply.TLS-PSK-Key`.
 *
 * @param[in] ssl		session.
 * @param[in] identity		The identity of the PSK to search for.
 * @param[out] psk		Where to write the PSK we found (if any).
 * @param[in] max_psk_len	The length of the buffer provided for PSK.
 * @return
 *	- 0 if no PSK matching identity was found.
 *	- >0 if a PSK matching identity was found (the length of bytes written to psk).
 */
unsigned int fr_tls_session_psk_server_cb(SSL *ssl, const char *identity,
					  unsigned char *psk, unsigned int max_psk_len)
{
	size_t		psk_len = 0;
	fr_tls_conf_t	*conf;
	request_t	*request;

	if (!identity) return 0;

	conf = (fr_tls_conf_t *)SSL_get_ex_data(ssl, FR_TLS_EX_INDEX_CONF);
	if (!conf) return 0;

	/*
	 *	TLS_SESSION_ID_MARKER indicates that the identity is a stateful ticket which we issued, so we
	 *	return "no, it's not a configured PSK identity".  OpenSSL then checks if the PSK is a session
	 *	ticket.
	 *
	 *	Since a session ticket is not an invalid identity, we don't log an error, and we don't add
	 *	PSK-Identity-Invalid to the request.
	 */
	if ((uint8_t) identity[0] == TLS_SESSION_ID_MARKER) return 0;

	request = fr_tls_session_request(ssl);
	if (request && conf->load_psk) {
		fr_tls_session_t	*tls_session = fr_tls_session(ssl);
		fr_pair_t		*vp;

		/*
		 *	The passed identity is weird.  Deny it.
		 */
		if (!session_psk_identity_is_safe(identity)) {
			RWDEBUG("(TLS) Invalid characters in PSK identity %s", identity);
			fr_tls_session_error_add(request, FR_ERROR_VALUE_PSK_IDENTITY_INVALID);
			return 0;
		}

		/*
		 *	The `TLS-PSK-Identity` pair stays in the request after the handshake,
		 *	so that policies can read the identity.  fr_tls_session_psk_pending_push()
		 *	copies the pair into the `load psk` subrequest.
		 */
		MEM(pair_update_request(&vp, attr_tls_psk_identity) >= 0);
		if (fr_pair_value_from_str(vp, identity, strlen(identity), NULL, true) < 0) {
			RPWDEBUG2("Failed parsing TLS PSK Identity");
			talloc_free(vp);
			return 0;
		}

		/*
		 *	OpenSSL runs the handshake, including the PSK callback, on a fibre whose
		 *	stack OpenSSL sizes.  The unlang interpreter never runs on that stack, so
		 *	the section runs on the request's own stack:
		 *
		 *	1. The callback records that `load psk` needs to run, and pauses the
		 *	   handshake.
		 *	2. Control returns to tls_session_async_handshake_cont(), which pushes the
		 *	   section with fr_tls_session_psk_pending_push().
		 *	3. Once the section has finished, tls_session_async_handshake_cont() resumes
		 *	   the handshake.
		 *	4. Execution continues after the ASYNC_pause_job() call below.
		 *
		 *	The `verify certificate` and session cache sections pause the handshake the
		 *	same way.
		 */
		if (!fr_cond_assert_msg(tls_session->can_pause,
					"Unexpected call to %s. tls_session_async_handshake_cont must be in call stack",
					__FUNCTION__)) return 0;

		fr_assert(tls_session->psk.state == FR_TLS_PSK_INIT);
		tls_session->psk.state = FR_TLS_PSK_REQUESTED;
		TLS_PENDING_SET(tls_session, FR_TLS_PENDING_PSK);
		tls_session->psk.max_psk_len = max_psk_len;

		ASYNC_pause_job();

		/*
		 *	If the request was cancelled while the handshake was paused,
		 *	the section may not have run.
		 */
		if (unlang_request_is_cancelled(request)) {
			tls_session_psk_reset(tls_session);
			return 0;
		}

		switch (tls_session->psk.state) {
		case FR_TLS_PSK_SUCCESS:
			break;

		case FR_TLS_PSK_FAILED:
			tls_session_psk_reset(tls_session);
			return 0;

		case FR_TLS_PSK_INIT:
		case FR_TLS_PSK_REQUESTED:
			fr_assert_msg(0, "Handshake resumed with `load psk` in state %u",
				      tls_session->psk.state);
			tls_session_psk_reset(tls_session);
			return 0;
		}

		/*
		 *	_tls_session_psk_load_resume() checked the key, so the
		 *	callback only copies the key into the `psk` buffer that
		 *	OpenSSL passed.
		 */
		psk_len = tls_session->psk.key_len;
		memcpy(psk, tls_session->psk.key, psk_len);
		tls_session_psk_reset(tls_session);

		return (unsigned int)psk_len;
	}

	if (!conf->psk.identity) {
		DEBUG("Rejecting the client, no fixed psk.identity set");
		return 0;
	}

	/*
	 *	Compare the identity against the fixed `psk.identity`, then
	 *	copy the fixed `psk.key` into the `psk` buffer that OpenSSL
	 *	passed.
	 */
	if (strcmp(identity, conf->psk.identity) != 0) {
		fr_tls_log_error("Supplied PSK identity %s does not match configuration.  Rejecting.",
				 identity);
		fr_tls_session_error_add(request, FR_ERROR_VALUE_PSK_IDENTITY_UNKNOWN);
		return 0;
	}

	psk_len = talloc_array_length(conf->psk.key);
	if (psk_len > max_psk_len) return 0;

	memcpy(psk, conf->psk.key, psk_len);

	return (unsigned int)psk_len;
}

/** Process the result of `load psk`
 *
 * The function runs in the subrequest, once the section has finished.
 * The interpreter frees the subrequest when the function returns, so the
 * function copies the key out of the reply and into the session.  The
 * function logs every error, because the function runs on the request's
 * own stack rather than on the OpenSSL fibre.  fr_tls_session_psk_server_cb()
 * then only copies the key into the `psk` buffer that OpenSSL passed.
 *
 * @param[in] request		The subrequest that ran the section.
 * @param[in] uctx		The #fr_tls_session_t that the section ran for.
 * @return UNLANG_ACTION_CALCULATE_RESULT
 */
static unlang_action_t _tls_session_psk_load_resume(request_t *request, void *uctx)
{
	fr_tls_session_t	*tls_session = talloc_get_type_abort(uctx, fr_tls_session_t);
	fr_pair_t		*vp;

	fr_assert(tls_session->psk.state == FR_TLS_PSK_REQUESTED);

	vp = fr_pair_find_by_da(&request->reply_pairs, NULL, attr_tls_packet_type);
	if (!vp || (vp->vp_uint32 != enum_tls_packet_type_success->vb_uint32)) {
		RWDEBUG("(TLS) Failed loading the pre-shared key, `load psk` did not return success");

		/*
		 *	`notfound` says that the policy does not know the
		 *	identity, and an unknown identity is the peer's error.
		 *	Any other failure is the policy's error.
		 */
		fr_tls_session_error_add(request->parent,
					 (vp && (vp->vp_uint32 == enum_tls_packet_type_notfound->vb_uint32)) ?
					 FR_ERROR_VALUE_PSK_IDENTITY_UNKNOWN :
					 FR_ERROR_VALUE_LOAD_PSK_FAILED);
	failed:
		tls_session->psk.state = FR_TLS_PSK_FAILED;
		return UNLANG_ACTION_CALCULATE_RESULT;
	}

	vp = fr_pair_find_by_da(&request->reply_pairs, NULL, attr_tls_psk_key);
	if (!vp || (vp->vp_length == 0)) {
		RWDEBUG("(TLS) `load psk` returned success, but reply.TLS-PSK-Key is missing or empty");
		fr_tls_session_error_add(request->parent, FR_ERROR_VALUE_PSK_EMPTY);
		goto failed;
	}

	if (vp->vp_length > tls_session->psk.max_psk_len) {
		RWDEBUG("(TLS) Rejecting reply.TLS-PSK-Key of %zu bytes, OpenSSL accepts at most %u bytes", vp->vp_length,
			tls_session->psk.max_psk_len);
		fr_tls_session_error_add(request->parent, FR_ERROR_VALUE_PSK_TOO_LONG);
		goto failed;
	}

	MEM(tls_session->psk.key = talloc_memdup(tls_session, vp->vp_octets, vp->vp_length));
	tls_session->psk.key_len = vp->vp_length;
	tls_session->psk.state = FR_TLS_PSK_SUCCESS;

	RDEBUG2("(TLS) Loaded a %zu-byte pre-shared key", vp->vp_length);

	return UNLANG_ACTION_CALCULATE_RESULT;
}

/** Push a `load psk` call into the current request, using a subrequest
 *
 * tls_session_async_handshake_cont() calls the function once the
 * handshake has paused, after the pushes for pending session cache
 * sections and before the push for a pending `verify certificate`
 * section.
 *
 * @param[in] request		The current request.
 * @param[in] tls_session	The current TLS session.
 * @return
 *	- UNLANG_ACTION_CALCULATE_RESULT on noop.
 *	- UNLANG_ACTION_PUSHED_CHILD on success.
 *	- UNLANG_ACTION_FAIL on failure.
 */
unlang_action_t fr_tls_session_psk_pending_push(request_t *request, fr_tls_session_t *tls_session)
{
	fr_tls_conf_t		*conf = tls_session->conf;
	request_t		*child;
	fr_pair_t		*identity;
	unlang_action_t		ua;

	if (tls_session->psk.state != FR_TLS_PSK_REQUESTED) return UNLANG_ACTION_CALCULATE_RESULT;

	fr_assert(conf->virtual_server);

	/*
	 *	fr_tls_session_psk_server_cb() added the `TLS-PSK-Identity` pair to
	 *	the request before pausing the handshake.
	 */
	identity = fr_pair_find_by_da(&request->request_pairs, NULL, attr_tls_psk_identity);
	fr_assert(identity);

	RDEBUG2("(TLS) Loading the pre-shared key for identity \"%pV\"", &identity->data);

	MEM(child = tls_subrequest_alloc(request, enum_tls_packet_type_load_psk->vb_uint32,
					 &tls_session->session_id));

	/*
	 *	Add extra pairs to the subrequest
	 */
	fr_tls_session_extra_pairs_copy_to_child(child, tls_session);

	fr_pair_append(&child->request_pairs, fr_pair_copy(child->request_ctx, identity));

	/*
	 *	Push the call to the TLS virtual server into the child.
	 */
	ua = fr_tls_call_push(child, _tls_session_psk_load_resume, conf, tls_session, false);
	if (ua == UNLANG_ACTION_FAIL) {
		REDEBUG("(TLS) Failed calling TLS virtual server");
		talloc_free(child);
		fr_tls_session_error_add(request, FR_ERROR_VALUE_LOAD_PSK_FAILED);
		tls_session->psk.state = FR_TLS_PSK_FAILED;
		return UNLANG_ACTION_FAIL;
	}

	return ua;
}
#endif /* PSK_MAX_IDENTITY_LEN */

/** Record a TLS alert in a pair list
 *
 * A TLS Alert says why the handshake ended, so we only keep the last one.
 *
 * A peer can send multiple alerts, and if we left earlier `Alert` in
 * the list, the policies would be looking at the wrong one.
 *
 * When we receive a TLS Alert, it gets copied into the `request`
 * list.  When we send a TLS Alert, it gets copied into the `reply`
 * list.
 *
 * We also update `session-state.Error` to describe the TLS Alert.
 * See fr_tls_session_error_add().
 *
 * @param[in] request		to log through.  A NULL request is ignored,
 *				because several OpenSSL callbacks run without one.
 * @param[in] list_ctx		the pair which holds the list, either
 *				`request->request_ctx` or `request->reply_ctx`.
 * @param[in] prefix		names the list in the log line.
 * @param[in] level		of the alert, warning or fatal.
 * @param[in] description	of the alert.
 */
static void tls_session_alert_pair_add(request_t *request, fr_pair_t *list_ctx, char const *prefix,
				       uint8_t level, uint8_t description)
{
	fr_pair_t *alert, *vp;

	if (!request) return;

	fr_pair_delete_by_da(&list_ctx->vp_group, attr_tls_alert);

	MEM(fr_pair_append_by_da(list_ctx, &alert, &list_ctx->vp_group, attr_tls_alert) >= 0);

	MEM(fr_pair_append_by_da(alert, &vp, &alert->vp_group, attr_tls_alert_level) >= 0);
	vp->vp_uint8 = level;

	MEM(fr_pair_append_by_da(alert, &vp, &alert->vp_group, attr_tls_alert_description) >= 0);
	vp->vp_uint8 = description;

	RDEBUG2("(TLS) Adding %s%pP", prefix, alert);
}


DIAG_OFF_OPTIONAL(used-but-marked-unused)	/* Fix spurious warnings for sk_ macros */
/** Record session state changes
 *
 * Called by OpenSSL whenever the session state changes, an alert is received or an error occurs.
 *
 * @param[in] ssl	session.
 * @param[in] where	Which context the callback is being called in.
 *			See https://www.openssl.org/docs/manmaster/man3/SSL_CTX_set_info_callback.html
 *			for additional info.
 * @param[in] ret	0 if an error occurred, or the alert type if an alert was received.
 */
void fr_tls_session_info_cb(SSL const *ssl, int where, int ret)
{
	char const	*role, *state;
	request_t	*request = SSL_get_ex_data(ssl, FR_TLS_EX_INDEX_REQUEST);

	/*
	 *	OpenSSL runs the info callback from inside a handshake round,
	 *	and the library binds the request across a round.
	 */
	fr_assert(request != NULL);

	if ((where & ~SSL_ST_MASK) & SSL_ST_CONNECT) {
		role = "Client ";
	} else if (((where & ~SSL_ST_MASK)) & SSL_ST_ACCEPT) {
		role = "Server ";
	} else {
		role = "";
	}

	state = SSL_state_string_long(ssl);
	state = state ? state : "<INVALID>";

	if ((where & SSL_CB_LOOP) || (where & SSL_CB_HANDSHAKE_START) || (where & SSL_CB_HANDSHAKE_DONE)) {
		if (RDEBUG_ENABLED3) {
			char const *abbrv = SSL_state_string(ssl);
			size_t len;

			/*
			 *	Trim crappy OpenSSL state strings...
			 */
			len = strlen(abbrv);
			if ((len > 1) && (abbrv[len - 1] == ' ')) len--;

			RDEBUG3("(TLS) Handshake state [%.*s] - %s%s", (int)len, abbrv, role, state);

#ifdef OPENSSL_NO_SSL_TRACE
	        	{
				STACK_OF(SSL_CIPHER) *server_ciphers;
				STACK_OF(SSL_CIPHER) *client_ciphers;

				/*
				 *	After a ClientHello, list all the proposed ciphers
				 *	from the client.
				 *
				 *	Only do this if we don't have SSL_trace() as
				 *	SSL_trace() prints this information and we don't
				 *      want to duplicate it.
				 */
				if (SSL_get_state(ssl) == TLS_ST_SR_CLNT_HELLO &&
				    (client_ciphers = SSL_get_client_ciphers(ssl))) {
					int i;
					int num_ciphers;
					const SSL_CIPHER *this_cipher;

					server_ciphers = SSL_get_ciphers(ssl);
					/*
					 *	These are printed on startup, so not usually
					 *      required.
					 */
					RDEBUG4("(TLS) Our preferred ciphers (by priority)");
					if (RDEBUG_ENABLED4) {
						RINDENT();
						num_ciphers = sk_SSL_CIPHER_num(server_ciphers);
						for (i = 0; i < num_ciphers; i++) {
							this_cipher = sk_SSL_CIPHER_value(server_ciphers, i);
							RDEBUG4("(TLS) [%i] %s", i, SSL_CIPHER_get_name(this_cipher));
						}
						REXDENT();
					}

					/*
					 *	Print information about the client's
					 *      handshake message.
					 */
					if (RDEBUG_ENABLED3) {
						RDEBUG3("(TLS) Client's preferred ciphers (by priority)");
						RINDENT();
						num_ciphers = sk_SSL_CIPHER_num(client_ciphers);
						for (i = 0; i < num_ciphers; i++) {
							this_cipher = sk_SSL_CIPHER_value(client_ciphers, i);
							RDEBUG3("(TLS) [%i] %s", i, SSL_CIPHER_get_name(this_cipher));
						}
						REXDENT();
					}
				}
			}
#  endif
		} else {
			RDEBUG2("(TLS) Handshake state - %s%s (%u)", role, state, SSL_get_state(ssl));
		}
		return;
	}

	if (where & SSL_CB_ALERT) {
		if ((ret & 0xff) == SSL_AD_CLOSE_NOTIFY) return;

		/*
		 *	We got an alert...
		 */
		if (where & SSL_CB_READ) {
			REDEBUG("(TLS) Client sent %s TLS alert (%i) - %s", SSL_alert_type_string_long(ret),
				ret & 0xff, SSL_alert_desc_string_long(ret));

			/*
			 *	Offer helpful advice... Should be expanded.
			 */
			switch (ret & 0xff) {
			case TLS1_AD_UNKNOWN_CA:
				REDEBUG("(TLS) Verify the client has a copy of the server's Certificate "
					"Authority (CA) installed, and trusts that CA");
				break;

			default:
				break;
			}

			/*
			 *      The alert level is packed into the high octet of `ret`.  The alert
			 *      description is packed into the low octet.
			 *
			 *      A peer can send alerts are multiple points in the handshake, so
			 *      earlier alerts are removed before the latest one is added.
			 *
			 *      We could just find an earlier alert and update its members, but that's
			 *      more code.
			 */
			tls_session_alert_pair_add(request, request->request_ctx, "",
						   (ret >> 8) & 0xff, ret & 0xff);
			fr_tls_session_error_add(request, FR_ERROR_VALUE_RECEIVED_ALERT);
		/*
		 *	We're sending the client an alert.
		 */
		} else {
			fr_tls_session_t *tls_session = talloc_get_type_abort(SSL_get_ex_data(ssl, FR_TLS_EX_INDEX_TLS_SESSION),
									      fr_tls_session_t);

			REDEBUG("(TLS) Sending client %s TLS alert (%i) - %s",
				SSL_alert_type_string_long(ret), ret & 0xff, SSL_alert_desc_string_long(ret));

			/*
			 *	Offer helpful advice... Should be expanded.
			 */
			switch (ret & 0xff) {
			case TLS1_AD_PROTOCOL_VERSION:
				REDEBUG("(TLS) Client requested a TLS protocol version that is not "
					"enabled or not supported. Upgrade FreeRADIUS + OpenSSL to their latest "
					"versions and/or adjust 'tls_max_version'/'tls_min_version' if you want "
					"authentication to succeed");
				break;

			default:
				break;
			}

			/*
			 *	A sent alert goes in the reply list, where a received one
			 *	goes in the request list.  `ret` packs the two octets the
			 *	same way in both directions.
			 */
			tls_session_alert_pair_add(request, request->reply_ctx, "reply.",
						   (ret >> 8) & 0xff, ret & 0xff);
			fr_tls_session_error_add(request, FR_ERROR_VALUE_SENT_ALERT);

			/*
			 *	Remember that OpenSSL sent an alert, so a later fr_tls_session_alert_send()
			 *	won't clear `from_ssl` before writing our own alert.
			 */
			tls_session->openssl_alert_sent = true;
		}
		return;
	}

	if (where & SSL_CB_EXIT) {
		if (ret == 0) {
			REDEBUG("(TLS) Handshake exit state %s%s", role, state);
			return;
		}

		if (ret < 0) {
			if (SSL_want_read(ssl)) {
				RDEBUG2("(TLS) Need more data from client"); /* State same as previous call, don't print */
				return;
			}
			REDEBUG("(TLS) Handshake exit state %s%s", role, state);
		}
	}
}
DIAG_ON_OPTIONAL(used-but-marked-unused)

/** Print a message to the request or global log detailing handshake state
 *
 * @param[in] request	The current #request_t.
 * @param[in] tls_session	The current TLS session.
 */
static void session_msg_log(request_t *request, fr_tls_session_t *tls_session, uint8_t const *data, size_t data_len)
{
	char const	*version, *content_type;
	char const	*str_details1 = NULL;
	char const	*str_details2 = NULL;
	char		unknown_version[32];
	char		unknown_content_type[32];
	char		unknown_alert_level[32];
	char		unknown_alert_description[32];
	char		unknown_handshake_type[32];

	/*
	 *	Both callers hold a request: fr_tls_session_msg_cb() takes it
	 *	off the SSL *, and fr_tls_session_alert_send() is handed one.
	 */
	fr_assert(request != NULL);

	/*
	 *	Don't print this out in the normal course of
	 *	operations.
	 */
	if (!RDEBUG_ENABLED2) return;

	/*
	 *	The dictionary holds the names of the versions, as VALUEs of TLS-Session-Version.
	 */
	version = fr_dict_enum_name_by_value(attr_tls_session_version,
					     fr_box_uint16((uint16_t) tls_session->info.version));
	if (!version) {
		snprintf(unknown_version, sizeof(unknown_version), "unknown_tls_version_0x%04x",
			 (unsigned int) tls_session->info.version);
		version = unknown_version;
	}

	/*
	 *	TLS 1.0, 1.1, 1.2 content types are the same as SSLv3
	 */
	if (((size_t)tls_session->info.content_type >= NUM_ELEMENTS(tls_content_type_str)) ||
	    !tls_content_type_str[tls_session->info.content_type]) {
		snprintf(unknown_content_type, sizeof(unknown_content_type),
			 "unknown_content_type_0x%04x", (unsigned int) tls_session->info.content_type);
		content_type = unknown_content_type;
	} else {
		content_type = tls_content_type_str[tls_session->info.content_type];
	}

	if (tls_session->info.content_type == SSL3_RT_ALERT) {
		if (tls_session->info.record_len == 2) {
			switch (tls_session->info.alert_level) {
			case SSL3_AL_WARNING:
				str_details1 = "warning";
				break;
			case SSL3_AL_FATAL:
				str_details1 = "fatal";
				break;

			default:
				snprintf(unknown_alert_level, sizeof(unknown_alert_level),
					 "unknown_alert_level_0x%04x", tls_session->info.alert_level);
				str_details1 = unknown_alert_level;
				break;
			}

			if (((size_t)tls_session->info.alert_description >= NUM_ELEMENTS(tls_alert_description_str)) ||
			    !tls_alert_description_str[tls_session->info.alert_description]) {
				snprintf(unknown_alert_description, sizeof(unknown_alert_description),
					 "unknown_alert_0x%04x", tls_session->info.alert_description);
				str_details2 = unknown_alert_description;
			} else {
				str_details2 = tls_alert_description_str[tls_session->info.alert_description];
			}
		} else {
			str_details1 = "unknown_alert_level";
			str_details2 = "unknown_alert";
		}
	}

	if ((size_t)tls_session->info.content_type == SSL3_RT_HANDSHAKE) {
		if (tls_session->info.record_len > 0) {
			/*
			 *	Range guard not needed due to size of array
			 *	and underlying type.
			 */
			if (!tls_handshake_type_str[tls_session->info.handshake_type]) {
				snprintf(unknown_handshake_type, sizeof(unknown_handshake_type),
					 "unknown_handshake_type_0x%02x", tls_session->info.handshake_type);
				str_details1 = unknown_handshake_type;
			} else {
				str_details1 = tls_handshake_type_str[tls_session->info.handshake_type];
			}
		}
	}

	snprintf(tls_session->info.info_description, sizeof(tls_session->info.info_description),
		 "%s %s, %s[length %lu]%s%s%s%s",
		 tls_session->info.origin ? ">>> send" : "<<< recv",
		 version,
		 content_type,
		 (unsigned long)tls_session->info.record_len,
		 str_details1 ? ", " : "",
		 str_details1 ? str_details1 : "",
		 str_details2 ? ", " : "",
		 str_details2 ? str_details2 : "");

	/*
	 *	Print out information about the record and print the
	 *	data at higher debug levels.
	 */
	if (RDEBUG_ENABLED4) {
		RHEXDUMP4(data, data_len, "(TLS) %s", tls_session->info.info_description);
	} else {
		RDEBUG2("(TLS) %s", tls_session->info.info_description);
	}
}

/** Record the progression of the TLS handshake
 *
 * This callback is called by OpenSSL whenever a protocol message relating to a handshake is sent
 * or received.
 *
 * This function copies state information from the various arguments into the state->info
 * structure of the #fr_tls_session_t, to allow us to track the progression of the handshake.
 *
 * @param[in] write_p
 *				- 0 when a message has been received.
 *				- 1 when a message has been sent.
 *
 * @param[in] msg_version	The TLS version negotiated, should be one of:
 *				- TLS1_VERSION
 *				- TLS1_1_VERSION
 *				- TLS1_2_VERSION
 *				- TLS1_3_VERSION
 *
 * @param[in] content_type	One of the contentType values defined for TLS:
 *				- SSL3_RT_CHANGE_CIPHER_SPEC (20)
 *				- SSL3_RT_ALERT (21)
 *				- SSL3_RT_HANDSHAKE (22)
 *				- TLS1_RT_HEARTBEAT (24)
 *
 * @param[in] inbuf		The raw protocol message.
 * @param[in] len		Length of the raw protocol message.
 * @param[in] ssl		The SSL session.
 * @param[in] arg		The #fr_tls_session_t holding the SSL session.
 */
void fr_tls_session_msg_cb(int write_p, int msg_version, int content_type,
			   void const *inbuf, size_t len,
			   SSL *ssl, void *arg)
{
	uint8_t const		*buf = inbuf;
	fr_tls_session_t	*tls_session = talloc_get_type_abort(arg, fr_tls_session_t);
	request_t		*request = fr_tls_session_request(tls_session->ssl);

	/*
	 *	OpenSSL runs the message callback for every record it reads
	 *	or writes, and every one of those happens while the library
	 *	has the request bound.  _fr_dtls_timer_expired() binds across
	 *	DTLSv1_handle_timeout() for exactly this reason.
	 */
	fr_assert(request != NULL);

	/*
	 *	Mostly to check for memory corruption...
	 */
	if (!fr_cond_assert(tls_session->ssl == ssl)) {
		REDEBUG("(TLS) fr_tls_session_t and ssl arg do not match in fr_tls_session_msg_cb");
		fr_tls_session_error_alert(request, tls_session,
					   FR_ERROR_VALUE_SESSION_MISMATCH, SSL_AD_INTERNAL_ERROR);
		tls_session->invalid = true;
		return;
	}

	/*
	 *	As per https://tools.ietf.org/html/rfc7568
	 *
	 *	We explicitly disable SSLv2/v3, hence the asserts.
	 */
#ifdef SSL2_VERSION
	if (!fr_cond_assert(msg_version != SSL2_VERSION)) {
		REDEBUG("(TLS) Invalid version (SSLv2) in handshake");
		fr_tls_session_error_alert(request, tls_session,
					   FR_ERROR_VALUE_INVALID_VERSION_SSLV2, SSL_AD_PROTOCOL_VERSION);
		tls_session->invalid = true;
		return;
	}
#endif

#ifdef SSL3_VERSION
	if (!fr_cond_assert(msg_version != SSL3_VERSION)) {
		REDEBUG("(TLS) Invalid version (SSLv3) in handshake");
		fr_tls_session_error_alert(request, tls_session,
					   FR_ERROR_VALUE_INVALID_VERSION_SSLV3, SSL_AD_PROTOCOL_VERSION);
		tls_session->invalid = true;
		return;
	}
#endif

	/*
	 *	OpenSSL >= 1.0.2 calls this function with 'pseudo'
	 *	content types.  Which breaks our tracking of
	 *	the SSL Session state.
	 */
	if ((msg_version == 0) && (content_type > UINT8_MAX)) {
		REDEBUG4("(TLS) Ignoring fr_tls_session_msg_cb call with pseudo content type %i, version %i",
			 content_type, msg_version);
		return;
	}

	if ((write_p != 0) && (write_p != 1)) {
		REDEBUG4("(TLS) Ignoring fr_tls_session_msg_cb call with invalid write_p %d", write_p);
		return;
	}

	/*
	 *	0 - received (from peer)
	 *	1 - sending (to peer)
	 */
	tls_session->info.origin = write_p;
	tls_session->info.content_type = content_type;
	tls_session->info.record_len = len;
	tls_session->info.version = msg_version;
	tls_session->info.initialized = true;

	switch (content_type) {
	case SSL3_RT_ALERT:
		if (len < 2) {
		invalid_alert:
			REDEBUG("(TLS) Invalid TLS Alert.  Closing connection");
			fr_tls_session_error_alert(request, tls_session,
						   FR_ERROR_VALUE_INVALID_RECORD_LENGTH, SSL_AD_DECODE_ERROR);
			tls_session->invalid = true;
			return;
		}

		tls_session->info.alert_level = buf[0];
		tls_session->info.alert_description = buf[1];
		tls_session->info.handshake_type = 0x00;
		break;

	case SSL3_RT_HANDSHAKE:
		if (!len) goto invalid_alert;

		tls_session->info.handshake_type = buf[0];
		tls_session->info.alert_level = 0x00;
		tls_session->info.alert_description = 0x00;
		break;

#ifdef SSL3_RT_HEARTBEAT
	case TLS1_RT_HEARTBEAT:
		uint8_t *p = buf;

		if ((len >= 3) && (p[0] == 1)) {
			size_t payload_len;

			payload_len = fr_nbo_to_uint16(p + 1);
			if ((payload_len + 3) > len) {
				tls_session->invalid = true;
				REDEBUG("(TLS) OpenSSL Heartbeat attack detected.  Closing connection");
				fr_tls_session_error_alert(request, tls_session,
							   FR_ERROR_VALUE_HEARTBEAT_OVERFLOW, SSL_AD_DECODE_ERROR);
				return;
			}
		}
		break;
#endif
	default:
		break;
	}

	/*
	 *	Manually track when records are encrypted.  Once records are encrypted, we can't manually
	 *	create a TLS alert.  OpenSSL doesn't have an API to send alerts.  And it doesn't have an API
	 *	to tell us when the records are encrypted.
	 */
	switch (content_type) {
	/*
	 *	Everything after ChangeCipherSpec is encrypted.
	 */
	case SSL3_RT_CHANGE_CIPHER_SPEC:
		if (write_p != TLS_INFO_ORIGIN_RECORD_SENT) break;
		if (tls_session->write_encrypted) break;

		tls_session->write_encrypted = true;
		RDEBUG3("(TLS) The records we write are encrypted, from the ChangeCipherSpec onwards");
		break;

	/*
	 *	For TLS 1.3, everything after ServerHello is encrypted.  After ServerHello, SSL_version()
	 *	finally returns the correct TLS version number which was negotiated.  Before ServerHello,
	 *	SSL_version() returns the highest allowed TLS version.
	 */
	case SSL3_RT_HANDSHAKE:
		if (tls_session->info.handshake_type != SSL3_MT_SERVER_HELLO) break;

		/*
		 *	DTLS version numbers count down from 0xfeff, DTLS 1.2 (0xfefd) compares as
		 *	greater than TLS 1.3 (0x0304).  Versions from 0x8000 upwards are DTLS.
		 */
		if ((SSL_version(ssl) >= 0x8000) || (SSL_version(ssl) < TLS1_3_VERSION)) break;

		/*
		 *	We allow one session ticket, which is fine for TLS 1.2.  The tickets are sent in the
		 *	header.  For TLS 1.3 and stateful session tickets, the server also sends the ticket
		 *	immediately.  For EAP, the `store session` code is delayed until after the inner
		 *	methods succeed.  So it doesn't matter if the peer has a ticket.
		 */
		if (tls_session->conf->delayed_tickets && (tls_session->conf->cache.mode & FR_TLS_TICKET_STATELESS) &&
		    SSL_is_server(ssl)) {
			RDEBUG3("(TLS) TLS 1.3 session ticket is delayed until inner tunnel indicates success");
			SSL_set_num_tickets(ssl, 0);
		}

		if (tls_session->write_encrypted) break;

		tls_session->write_encrypted = true;
		RDEBUG3("(TLS) The records we write are encrypted, from the ServerHello onwards");
		break;

	default:
		break;
	}

	session_msg_log(request, tls_session, (uint8_t const *)inbuf, len);

#ifndef OPENSSL_NO_SSL_TRACE
	if (RDEBUG_ENABLED3) {
		SSL_trace(tls_session->info.origin,
			  tls_session->info.version,
			  tls_session->info.content_type,
			  inbuf, len,
			  ssl,
			  request ?
			  	fr_tls_request_log_bio(request, L_DBG, L_DBG_LVL_3) :
				fr_tls_global_log_bio(L_DBG, L_DBG_LVL_3));
	}
#endif
}

/*
 *  By setting the environment variable SSLKEYLOGFILE to a filename keying
 *  material will be exported that you may use with Wireshark to decode any
 *  TLS flows. Please see the following for more details:
 *
 *	https://gitlab.com/wireshark/wireshark/-/wikis/TLS#tls-decryption
 *
 *  An example logging session is (you should delete the file on each run):
 *
 *	rm -f /tmp/sslkey.log; env SSLKEYLOGFILE=/tmp/sslkey.log freeradius -X | tee /tmp/debug
 *
 *  Note that we rely on the OS to check file permissions.  If the
 *  caller can run radiusd, then they can only write to files which
 *  they own.  If radiusd is running as root, then only root can
 *  change the environment variables for radiusd.
 */
void fr_tls_session_keylog_cb(const SSL *ssl, const char *line)
{
	int fd;
	size_t len;
	const char *filename;
	char buffer[64 + 2*SSL3_RANDOM_SIZE + 2*SSL_MAX_MASTER_KEY_LENGTH];

	/*
	 *	Prefer the environment variable definition to the
	 *	configuration file.  This allows for "one-shot"
	 *	dumping of EAP keys when you know you're not using
	 *	RadSec, and you don't want to edit the configuration.
	 */
	filename = getenv("SSLKEYLOGFILE");
	if (!filename) {
		fr_tls_conf_t *conf;

		conf = (fr_tls_conf_t *)SSL_get_ex_data(ssl, FR_TLS_EX_INDEX_CONF);
		if (!conf || !conf->keylog_file || !*conf->keylog_file) return;

		filename = conf->keylog_file;
	}

	/*
	 *	We write all of the data at once.  This is *generally*
	 *	atomic on most systems.
	 */
	len = strlen(line);
	if ((len + 1) > sizeof(buffer)) {
		DEBUG("SSLKEYLOGFILE buffer not large enough, max %lu, required %lu", sizeof(buffer), len + 1);
		return;
	}

	/*
	 *	Add a \n, which means that in order to write() the
	 *	buffer AND the trailing \n, we have to place both
	 *	strings into the same buffer.
	 */
	memcpy(buffer, line, len);
	buffer[len] = '\n';

	fd = open(filename, O_WRONLY | O_CREAT | O_APPEND, S_IRUSR | S_IWUSR);
	if (fd < 0) {
		DEBUG("Failed to open file %s: %s", filename, strerror(errno));
		return;
	}

	/*
	 *	This should work in most situations.
	 */
	if (write(fd, buffer, len + 1) < 0) {
		DEBUG("Failed to write to file %s: %s", filename, strerror(errno));
	}

	close(fd);
}

/** Check if all TLS initialization has finished.
 *
 * SSL_is_init_finished() tells us if the TLS handshake has finished,
 * which is enough for TLS 1.2, or TLS 1.3 without session tickets, or
 * TLS 1.3 with stateful session tickets.
 *
 * For TLS 1.3 with stateless session tickets, the ticket is sent
 * after the handshake has completed.  The application gets to
 * send/recv its application data only after the handshake has
 * finished, the stateless session ticket has been received, and after
 * the `load session` has been run.
 *
 * Callers outside this library MUST use this function rather than
 * SSL_is_init_finished().
 *
 * @param[in] tls_session	to check.
 * @return
 *	- true if every part of the setup has finished.
 *	- false if OpenSSL is still handshaking, or a `load session` which
 *	  the caller has to wait for has not run yet.
 */
bool fr_tls_session_is_init_finished(fr_tls_session_t *tls_session)
{
	fr_tls_conf_t *conf;

	if (!SSL_is_init_finished(tls_session->ssl)) return false;

	/*
	 *	TLS 1.3 servers send the session ticket (stateless or stateful) after the handshake has
	 *	finished.  That adds a step after the TLS handshake is done.  If we're not doing TLS 1.3, or
	 *	we're not using tickets, then we're done all negotiation, and application data can flow.
	 */
	if (tls_session->info.version != TLS1_3_VERSION) return true;

	if (!tls_session->cache) return true;

	/*
	 *	If we're not a server, then we're a client, and we need to receive a ticket.  For TLS 1.3, the
	 *	TLS handshake is finished, and then we might fet a ticket (stateless or stateful).
	 *
	 *	We can either wait for a ticket (with timeout), or notice that receiption of application data
	 *	means that the ticket was sent (or not).
	 */
	if (!SSL_is_server(tls_session->ssl)) {
		return tls_session->session_ticket_received || tls_session->seen_application_data;
	}

	/*
	 *	A server which keeps its sessions in a cache has no
	 *	`load session` to wait for after the handshake.
	 */
	conf = tls_session->conf;
	if (!(conf->cache.mode & FR_TLS_TICKET_STATELESS)) return true;

	/*
	 *	Something has requested `load session`, but it hasn't
	 *	yet been run.  Once that section completes, its state
	 *	returns to INIT.  A session which never sends a ticket
	 *	is therefore also marked as finished.
	 */
	return (tls_session->cache->load.state != FR_TLS_TICKET_STATEFUL_REQUESTED);
}

/** Decrypt application data
 *
 * @note Handshake must have completed before this function may be called.
 *
 * Feed data from dirty_in to OpenSSL, and read the clean data into clean_out.
 *
 * @param[in] request		The current #request_t.
 * @param[in] tls_session	The current TLS session.
 * @return
 *	- -1 on error.
 *	- 1 if more fragments are required to fully reassemble the record for decryption.
 *	- 0 if we decrypted a complete record.
 */
int fr_tls_session_recv(request_t *request, fr_tls_session_t *tls_session)
{
	int ret;

	if (!tls_session->seen_application_data) {
		if (!SSL_is_init_finished(tls_session->ssl)) {
			REDEBUG("(TLS) Attempted to read application data before handshake completed");
			fr_tls_session_error_add(request, FR_ERROR_VALUE_APPLICATION_DATA_TOO_EARLY);
			return -1;
		}

		/*
		 *	The handshake is over and we are about to move application
		 *	data, so we are past the point where a session ticket is
		 *	wanted.  tls_ticket_stateful_store_cb() refuses any which arrive from
		 *	here on.
		 */
		tls_session->seen_application_data = true;
	}

	fr_tls_session_request_bind(tls_session->ssl, request);

	/*
	 *	Nothing is copied here.  The caller filled dirty_in, which
	 *	is into_ssl's producer cursor, so OpenSSL can already see
	 *	the record, and the BIO read callback reclaims the space as
	 *	OpenSSL consumes it.
	 *
	 *	Init the clean_out buffer to store the decrypted data.
	 */
	fr_tls_record_init(&tls_session->clean_out);

	/*
	 *	Prevent spurious errors on the thread local error
	 *	stack causing SSL_get_error() to return SSL_ERROR_SSL
	 *	instead of what of the SSL_ERROR_WANT_* values.
	 */
	ERR_clear_error();

	/*
	 *      Read (and decrypt) the tunneled data from the
	 *      SSL session, and put it into the decrypted
	 *      data buffer.
	 */
	ret = SSL_read(tls_session->ssl, fr_dbuff_current(&tls_session->clean_out),
		       (int)fr_dbuff_remaining(&tls_session->clean_out));
	if (ret < 0) {
		int code;

		code = SSL_get_error(tls_session->ssl, ret);
		switch (code) {
		case SSL_ERROR_WANT_READ:
			RWDEBUG("(TLS) Peer indicated record was complete, but OpenSSL returned SSL_WANT_READ. "
				"Attempting to continue");
			ret = 1;
			goto finish;

		case SSL_ERROR_WANT_WRITE:
			REDEBUG("(TLS) Error in fragmentation logic: SSL_WANT_WRITE");
		error:
			ret = -1;
			goto finish;

		case SSL_ERROR_NONE:
			RDEBUG2("(TLS) No application data received.  Assuming handshake is continuing...");
			ret = 0;
			break;

		default:
			REDEBUG("(TLS) Error in fragmentation logic");
			fr_tls_log_io_error(request, code, "SSL_read (%s)", __FUNCTION__);
			goto error;
		}
	}

	/*
	 *	Passed all checks, successfully decrypted data
	 */
	fr_dbuff_advance(&tls_session->clean_out, (size_t) ret);
	ret = 0;

	if (RDEBUG_ENABLED3) {
		RHEXDUMP3(fr_dbuff_start(&tls_session->clean_out), fr_dbuff_used(&tls_session->clean_out),
			 "(TLS) Decrypted TLS application data (%zu bytes)", fr_dbuff_used(&tls_session->clean_out));
	} else {
		RDEBUG2("(TLS) Decrypted TLS application data (%zu bytes)", fr_dbuff_used(&tls_session->clean_out));
	}
finish:
	fr_tls_session_request_unbind(tls_session->ssl);

	return ret;
}

/** Encrypt application data
 *
 * @note Handshake must have completed before this function may be called.
 *
 * Take cleartext data from clean_in, and feed it to OpenSSL, reading
 * the encrypted data into dirty_out.
 *
 * @param[in] request The current request.
 * @param[in] tls_session The current TLS session.
 * @return
 *	- -1 on failure.
 *	- 0 on success.
 */
int fr_tls_session_send(request_t *request, fr_tls_session_t *tls_session)
{
	int ret = 0;

	if (!tls_session->seen_application_data) {
		if (!SSL_is_init_finished(tls_session->ssl)) {
			REDEBUG("(TLS) Attempted to write application data before handshake completed");
			fr_tls_session_error_add(request, FR_ERROR_VALUE_APPLICATION_DATA_TOO_EARLY);
			return -1;
		}

		tls_session->seen_application_data = true;
	}

	fr_tls_session_request_bind(tls_session->ssl, request);

	/*
	 *	If there's un-encrypted data in 'clean_in', then write
	 *	that data to the SSL session, and then call the BIO function
	 *	to get that encrypted data from the SSL session, into
	 *	a buffer which we can then package into an EAP packet.
	 *
	 *	Based on Server's logic this clean_in is expected to
	 *	contain the data to send to the client.
	 */
	if (fr_dbuff_used(&tls_session->clean_in) > 0) {
		size_t used = fr_dbuff_used(&tls_session->clean_in);

		/*
		 *	Ensure spurious errors aren't printed
		 */
		ERR_clear_error();

		if (RDEBUG_ENABLED3) {
			RHEXDUMP3(fr_dbuff_start(&tls_session->clean_in), used,
				 "(TLS) TLS application data to encrypt (%zu bytes)", used);
		} else {
			RDEBUG2("(TLS) TLS application data to encrypt (%zu bytes)", used);
		}

		ret = SSL_write(tls_session->ssl, fr_dbuff_start(&tls_session->clean_in), (int)used);
		if (ret < 0) {
			/*
			 *	ret<0 means that we have a real error.
			 *
			 *	ret=0 means the "error" is SSL_WANT_READ, SSL_WANT_WRITE, etc.
			 */
			ret = fr_tls_log_io_error(request, SSL_get_error(tls_session->ssl, ret),
						  "SSL_write (%s)", __FUNCTION__);
			goto finish;
		}

		/*
		 *	SSL_MODE_ENABLE_PARTIAL_WRITE is not set, so SSL_write()
		 *	either takes everything or fails.  The whole buffer is
		 *	therefore consumed.
		 */
		fr_assert((size_t) ret == used);
		fr_tls_record_init(&tls_session->clean_in);

		/*
		 *	SSL_write() passes the encrypted record in
		 *	dirty_in to the BIO callback, which put the
		 *	output data into from_ssl.  We're therefore
		 *	done here.
		 */
		ret = 0;
	}

finish:
	fr_tls_session_request_unbind(tls_session->ssl);

	return ret;
}

/** Create a TLS 1.3 session ticket after the handshake, and queue the ticket for the peer
 *
 * SSL_new_session_ticket() queues a ticket, and we need to call SSL_do_handshake() to put the ticket into
 * dirty_out for writing.
 *
 * The ticket creation callback runs inside SSL_do_handshake().  It cannot pause the request, so the caller
 * MUST have run `encode session` already, and set tls_session->app_data_ready.
 *
 * @param[in] request		bound to the session for the duration of the call.
 * @param[in] tls_session	to create a ticket for.  Must be a server, and TLS 1.3.
 * @return
 *	- 0 on success.  tls_session->session_ticket_created says if OpenSSL made a ticket.
 *	- -1 on failure.
 */
int fr_tls_session_ticket_write(request_t *request, fr_tls_session_t *tls_session)
{
	int ret;

	fr_tls_session_request_bind(tls_session->ssl, request);

	ERR_clear_error();

	tls_session->session_ticket_created = false;

	if (SSL_new_session_ticket(tls_session->ssl) != 1) {
		fr_tls_log_perror(request, "SSL_new_session_ticket failed");
		tls_session->app_data_ready = false;
		fr_tls_session_request_unbind(tls_session->ssl);
		return -1;
	}

	ret = SSL_do_handshake(tls_session->ssl);
	if (ret <= 0) {
		ret = fr_tls_log_io_error(request, SSL_get_error(tls_session->ssl, ret),
					  "SSL_do_handshake (%s)", __FUNCTION__);
		if (ret < 0) {
			tls_session->app_data_ready = false;
			fr_tls_session_request_unbind(tls_session->ssl);
			return -1;
		}
	}

	/*
	 *	The app_data_set() callback clears the flag when the callback uses the data.  If the flag is
	 *	still set, then OpenSSL did not create a ticket.  Don't leave stale data for the next ticket.
	 */
	if (tls_session->app_data_ready) {
		RWDEBUG("(TLS) OpenSSL did not create a session ticket");
		tls_session->app_data_ready = false;
	}

	fr_tls_session_request_unbind(tls_session->ssl);
	return 0;
}

/** Record a failure which FreeRADIUS itself decided
 *
 * The `session-state` list is where these go, because the list is what
 * survives from one round of the handshake to the next, and because it is
 * the list which `fail session { ... }` is given.
 *
 * Errors append rather than replace.  A record which FreeRADIUS refuses
 * marks the session invalid, and the round after that reports
 * `Session-Invalid`.  Replacing would keep that second report and lose the
 * refusal which caused it, which is the part an administrator needs.
 *
 * @param[in] request	to add the error to.  A NULL request is ignored,
 *			because several OpenSSL callbacks run without one.
 * @param[in] error	an `FR_ERROR_VALUE_*` value from
 *			`protocol/tls/freeradius.h`, which is generated from
 *			`share/dictionary/tls/dictionary.freeradius`.
 */
void fr_tls_session_error_add(request_t *request, uint32_t error)
{
	fr_pair_t *vp;

	if (!request) return;

	MEM(pair_append_request(&vp, attr_tls_error) >= 0);
	vp->vp_uint32 = error;

	RDEBUG2("(TLS) request.%pP", vp);
}

/** Instruct fr_tls_session_async_handshake to create a synthesised TLS alert record and send it to the peer
 *
 */
int fr_tls_session_alert(request_t *request, fr_tls_session_t *session, uint8_t level, uint8_t description)
{
	fr_assert(request != NULL);

	if (session->alerts_sent > 3) return -1;		/* Some kind of state machine brokenness */

	/*
	 *	Ignore an alert which has lower severity than the one already queued.
	 *
	 *	Two alerts of the same severity means the first one is the cause, and the second one is a
	 *	later round noticing the damage.  fr_tls_session_msg_cb() refuses a record and marks the
	 *	session invalid, and the round after that reports FR_ERROR_VALUE_SESSION_INVALID.  The first
	 *	alert says what was wrong with the record, which is the part the peer can act on.
	 */
	if (session->pending_alert && (level <= session->pending_alert_level)) return 0;

	/*
	 *	We don't want to over-ride an existing OpenSSL alert.  If we fail for some other reason,
	 *	there's no OpenSSL API to send an alert after we start encrypting the data.
	 *
	 *	We still generate the alert internall, so ``fail session { ... }` can report on the error.
	 *	But we can't send the alert to the peer.
	 */
	if (session->openssl_alert_sent) {
		RDEBUG2("(TLS) Not sending TLS alert (%u), OpenSSL has already sent an alert", description);
		return -1;
	}

	if (session->write_encrypted) {
		RDEBUG2("(TLS) Not sending TLS alert (%u), the records we write are already encrypted",
			description);
		return -1;
	}

	session->pending_alert = true;
	session->pending_alert_level = level;
	session->pending_alert_description = description;

	return 0;
}

/** Record an application error, and queue a fatal TLS alert for sending to the peer.
 *
 * We can refuse handshakes for a number of policy or application-layer reasons.  RFC9846 Section 6.2 says
 * that we should send an alert to the peer, and then close the connection.
 *
 * This function should be used only when OpenSSL hasn't already sent an alert of its own.
 *
 * fr_tls_session_alert_send() builds the alert by hand, and overwrites whatever OpenSSL left in
 * the buffer.  The alert is dropped for DTLS, and once the records we write are encrypted.
 *
 * @param[in] request		to add the error to.
 * @param[in] session		to queue the alert on.
 * @param[in] error		an `FR_ERROR_VALUE_*` value, as for
 *				fr_tls_session_error_add().
 * @param[in] description	the TLS alert description to send.  Pass
 *				`SSL_AD_INTERNAL_ERROR` where no more specific
 *				description fits the rule which was broken.
 */
void fr_tls_session_error_alert(request_t *request, fr_tls_session_t *session,
				uint32_t error, uint8_t description)
{
	fr_tls_session_error_add(request, error);

	(void) fr_tls_session_alert(request, session, SSL3_AL_FATAL, description);
}

/** Manually create an alert record into `from_ssl`.
 *
 * The alert is a plaintext TLS record, which is built by hand.  The record can only be written when:
 *
 * - the session is TLS, not DTLS.  A DTLS record has a different header, so we can't just manually create one.
 *
 * - the session data write is not encrypted.  While fr_tls_session_alert() refuses an alert after encryption
 *   starts, an alert queued earlier in the round can still be pending when OpenSSL writes the
 *   ChangeCipherSpec, or the TLS 1.3 ServerHello.
 *
 * - OpenSSL has not sent an alert of its own.  Writing our alert clears `from_ssl`, which would discard an
 *   alert from OpenSSL that is still waiting to be sent.  The alert from OpenSSL is the one which says what
 *   was wrong with the handshake.
 *
 * When the alert cannot be written, the alert is dropped, and the peer gets no alert.  The caller has to
 * fail the session some other way.
 *
 * @param[in] request	to log against, and to record the alert in.
 * @param[in] session	which has a pending alert.
 * @return
 *	- true if the alert record was written into from_ssl.
 *	- false if the alert was dropped.
 */
static bool fr_tls_session_alert_send(request_t *request, fr_tls_session_t *session)
{
	ssize_t slen;

	if ((session->socket_type == SOCK_DGRAM) || session->write_encrypted || session->openssl_alert_sent) {
		RDEBUG2("(TLS) Not sending TLS alert (%u), %s", session->pending_alert_description,
			(session->socket_type == SOCK_DGRAM) ? "session is DTLS" :
			session->write_encrypted ? "the TLS session is encrypted" :
			"OpenSSL has already sent an alert");
		session->pending_alert = false;
		return false;
	}

	/*
	 *	Update our internal view of the session
	 */
	session->info.origin = TLS_INFO_ORIGIN_RECORD_SENT;
	session->info.content_type = SSL3_RT_ALERT;
	session->info.alert_level = session->pending_alert_level;
	session->info.alert_description = session->pending_alert_description;

	/*
	 *	session_msg_log() reads both of these, and decodes the
	 *	level and the description only when the length says two.
	 *	Without them the log line reports whatever record came
	 *	before this one, which is not the alert it claims to
	 *	describe.  They have to agree with the record written
	 *	below.
	 */
	session->info.version = TLS1_VERSION;
	session->info.record_len = 2;

	/*
	 *	Sending an alert over-rides whatever was in the
	 *	buffer, waiting to be sent.  But for nearly all cases,
	 *	the from_ssl buffer will already be empty.
	 *
	 *	The application then sees the data, and writes it to
	 *	the peer.
	 */
	fr_tls_bio_dbuff_clear(session->from_ssl);

	slen = fr_dbuff_in_bytes(fr_tls_bio_dbuff_in(session->from_ssl),
				 (uint8_t) session->info.content_type,
				 (uint8_t) 3, (uint8_t) 1, (uint8_t) 0, (uint8_t) 2,
				 session->pending_alert_level,
				 session->pending_alert_description);
	if (!fr_cond_assert(slen == 7)) return false;

	/*
	 *	We're building the TLS Alert manually, so we have to
	 *	manually record it here.
	 */
	tls_session_alert_pair_add(request, request->reply_ctx, "reply.",
				   session->pending_alert_level, session->pending_alert_description);
	fr_tls_session_error_add(request, FR_ERROR_VALUE_SENT_ALERT);

	session->pending_alert = false;
	session->alerts_sent++;

	SSL_clear(session->ssl);	/* Reset the SSL *, to allow the client to restart the session */

	session_msg_log(request, session, fr_dbuff_current(session->dirty_out),
			fr_dbuff_remaining(session->dirty_out));

	return true;
}

/** Tell the peer about any pending errors before we close the connection.
 *
 * A connection which is about to close sends a `close_notify`, as RFC 9846 Section 6.1 says "Each party MUST
 * send a 'close_notify' alert before closing its write side of the connection, unless it has already sent
 * some error alert."  If there's an error alert, then don't send that.
 *
 * - A queued fatal alert is an error, and we send that.  The end of a handshake round sends any queued alert.
 *   An error path does not reach the end of the round, so the "send alert" function has to be called
 *   explicitly.
 *
 * - if there's no queued alert, then we just send a close_notify alert.  OpenSSL doesn't provide any other
 *   way to send a TLS alert to the peer.
 *
 * - If the handshake doesn't finish, then we can't send anything.  The connection is likely not TLS, and
 *   sending a TLS alert won't help.
 *
 * The application should send the remaining data, and then close the socket.
 *
 * @param[in] request	to log against, and to bind while OpenSSL runs.
 * @param[in] session	which is closing.
 */
void fr_tls_session_close_send(request_t *request, fr_tls_session_t *session)
{
	bool	bound;
	int	ret;

	/*
	 *	If we can send an alert, then do so.
	 */
	if (session->pending_alert && fr_tls_session_alert_send(request, session)) return;

	/*
	 *	We've already sent an error alert, and RFC 9846 Section 6.1 says we don't need to follow that
	 *	with a close_notify.  OpenSSL alerts don't need to be counted, because they result in
	 *	handshake failures, and this function is never reached.
	 */
	if (session->alerts_sent > 0) return;

	if (!SSL_is_init_finished(session->ssl)) return;

	/*
	 *	Make this function idempotent.  The source of the fatal error calls us, and we might be called
	 *	again after `fail sessions { ... }` finishes.  The application doesn't know what's up, so it
	 *	calls us just to be safe.
	 */
	if (SSL_get_shutdown(session->ssl) & SSL_SENT_SHUTDOWN) return;

	/*
	 *	A failure inside of a handshake results in fr_tls_session_msg_cb() being called, and it needs
	 *	the request bound.  Do that here, if it wasn't already done/
	 */
	bound = (fr_tls_session_request(session->ssl) != NULL);
	if (!bound) fr_tls_session_request_bind(session->ssl, request);

	/*
	 *	Disable the OpenSSL quiet shutdown, so it sends close_notify.  We need to do that on our
	 *	timeframe, so the quiet shutdown is on by default.
	 *
	 *	OpenSSL drops a session from its internal cache (and maybe ours) when a connection closes
	 *	without seeing a `close_notify`.
	 */
	SSL_set_quiet_shutdown(session->ssl, 0);

	ret = SSL_shutdown(session->ssl);

	/*
	 *	We're non-blocking, so a zero return is "we sent it, but we didn't see a response from the
	 *	peer", which is expected.
	 */
	if (ret < 0) {
		RDEBUG2("(TLS) Failed sending close_notify");
		ERR_clear_error();
	} else {
		RDEBUG2("(TLS) Sending close_notify");
	}

	if (!bound) fr_tls_session_request_unbind(session->ssl);
}

/** Process the result of `establish session { ... }`
 *
 * The handshake has finished, and the records are now encrypted.  Because fr_tls_session_alert() cannot send
 * an error alert in an encrypted record, the peer gets a `close_notify` instead.
 */
static unlang_action_t tls_establish_session_result(request_t *request, void *uctx)
{
	fr_tls_session_t	*tls_session = talloc_get_type_abort(uctx, fr_tls_session_t);
	fr_pair_t		*vp;

	vp = fr_pair_find_by_da(&request->reply_pairs, NULL, attr_tls_packet_type);
	if (vp && (vp->vp_uint32 == enum_tls_packet_type_success->vb_uint32)) {
		tls_session->result = FR_TLS_RESULT_SUCCESS;
		return UNLANG_ACTION_CALCULATE_RESULT;
	}

	REDEBUG("(TLS) Closing the session, as 'establish session' failed");
	fr_tls_session_error_add(request->parent, FR_ERROR_VALUE_ESTABLISH_SESSION_FAILED);

	fr_tls_session_close_send(request->parent, tls_session);
	tls_session->result = FR_TLS_RESULT_ERROR;

	return UNLANG_ACTION_CALCULATE_RESULT;
}

/** Push an `establish session { ... }` call into the current request, using a subrequest
 *
 * tls_establish_session_result() sets `tls_session->result` once the section has finished.
 *
 * @param[in] request		The current request.
 * @param[in] conf		TLS configuration.
 * @param[in] tls_session	The current TLS session.
 * @return
 *	- UNLANG_ACTION_PUSHED_CHILD on success.
 *      - UNLANG_ACTION_FAIL on failure.
 */
static inline CC_HINT(always_inline)
unlang_action_t tls_establish_session_push(request_t *request, fr_tls_conf_t *conf, fr_tls_session_t *tls_session)
{
	request_t	*child;
	unlang_action_t	ua;

	fr_assert(conf->virtual_server);

	MEM(child = tls_subrequest_alloc(request, enum_tls_packet_type_establish_session->vb_uint32,
					 &tls_session->session_id));

	/*
	 *	The section can yield, and can still refuse the session.  Until the section returns,
	 *	tls_connection_check() must not tell the application that the connection is up.
	 */
	tls_session->result = FR_TLS_RESULT_IN_PROGRESS;

	/*
	 *	Allocate a child, and set it up to call
	 *      the TLS virtual server.
	 */
	ua = fr_tls_call_push(child, tls_establish_session_result, conf, tls_session, false);
	if (ua == UNLANG_ACTION_FAIL) {
		talloc_free(child);
		tls_session->result = FR_TLS_RESULT_ERROR;
		return UNLANG_ACTION_FAIL;
	}

	return ua;
}

/** Discard the session, once `fail session { ... }` has run
 *
 */
static unlang_action_t tls_session_fail_clear(request_t *request, void *uctx)
{
	fr_tls_session_t	*tls_session = talloc_get_type_abort(uctx, fr_tls_session_t);

	return fr_tls_ticket_stateful_clear_session(request, tls_session);
}

/** Discard the session without clearing the cached session, once `fail session { ... }` has run
 *
 */
static unlang_action_t tls_session_fail_discard(request_t *request, void *uctx)
{
	fr_tls_session_t	*tls_session = talloc_get_type_abort(uctx, fr_tls_session_t);

	return fr_tls_ticket_stateful_discard_session(request, tls_session);
}

/** The TLS session failed
 *
 * Runs `fail session { ... }`, so that the admin can run policies on
 * TLS connection failure.  When `fail session { ... }` has finished, the function runs
 * `clear session { ... }` to remove any cached session information, unless `clear` is false.
 *
 * Pass `clear` as false after a network failure.  A network failure is normal, and shouldn't invalidate the
 * session ticket.
 *
 * When `clear` is false, the function cancels any pending `store session { ... }`.  A `clear session { ... }`
 * that was already queued for the loaded session still runs to invalidate the previous ticket, and any other
 * queued clear is dropped.
 *
 * A session can fail without session tickets, and a session ticket can be removed without a TLS
 * negotiation failure.
 *
 * @note The caller MUST set the caller's own unlang result before calling
 *	 `fr_tls_session_fail_session()`.  A pushed child returns to the caller's
 *	 caller with that result already in place.
 *
 * @param[in] request		to run the sections in.
 * @param[in] tls_session	which failed.
 * @param[in] clear		true to run `clear session { ... }` for a loaded session, false to
 *				keep the cached session.
 * @return
 *	- UNLANG_ACTION_PUSHED_CHILD	- the sections are running.
 *	- UNLANG_ACTION_CALCULATE_RESULT - there is no `fail session { ... }` section, and no
 *	  `clear session { ... }` was pushed.
 *	- UNLANG_ACTION_FAIL		- a frame could not be pushed.
 */
unlang_action_t fr_tls_session_fail_session(request_t *request, fr_tls_session_t *tls_session, bool clear)
{
	fr_tls_conf_t		*conf = tls_session->conf;
	request_t		*child;
	unlang_action_t		ua;
	unlang_function_no_result_t	finish = clear ? tls_session_fail_clear : tls_session_fail_discard;

	if (!conf->fail_session) return finish(request, tls_session);

	if (unlang_function_push(request,
				 NULL,
				 finish,
				 NULL, FR_SIGNAL_NONE, UNLANG_SUB_FRAME, tls_session) == UNLANG_ACTION_FAIL) {
		return UNLANG_ACTION_FAIL;
	}

	/*
	 *	A session which failed before OpenSSL established one has
	 *	no ID to report, which tls_subrequest_alloc() handles.
	 */
	MEM(child = tls_subrequest_alloc(request, enum_tls_packet_type_fail_session->vb_uint32,
					 &tls_session->session_id));

	ua = fr_tls_call_push(child, NULL, conf, tls_session, false);
	if (!fr_cond_assert(ua == UNLANG_ACTION_PUSHED_CHILD)) {
		talloc_free(child);
		unlang_interpret_frame_discard(request);
		return UNLANG_ACTION_FAIL;
	}

	return ua;
}

static inline void tls_session_state_add(request_t *request, fr_dict_attr_t const *da, char const *str)
{
	fr_pair_t *vp;

	if (!str) return;

	MEM(pair_update_session_state(&vp, da) >= 0);
	fr_pair_value_strdup(vp, str, false);
	RDEBUG2("(TLS) session-state.%pP", vp);

}

/** Finish off a handshake round, possibly adding attributes to the request
 *
 */
static unlang_action_t tls_session_async_handshake_done_round(request_t *request, void *uctx)
{
	fr_tls_session_t	*tls_session = talloc_get_type_abort(uctx, fr_tls_session_t);
	bool			init_finished = false;

	RDEBUG3("(TLS) entered state %s", __FUNCTION__);

	/*
	 *	This only occurs once per session, where calling
	 *	SSL_read updates the state of the SSL session, setting
	 *	this flag to true.
	 *
	 *	Callbacks provide enough info so we don't need to
	 *	print debug statements when the handshake is in other
	 *	states.
	 *
	 *	This function is also called by the application when reading application data, because the
	 *	application shouldn't know about the internals of the TLS state machine.  The flag ensures
	 *	that we only run this block once.
	 */
	if (!tls_session->init_finished_processed && SSL_is_init_finished(tls_session->ssl)) {
		SSL_CIPHER const	*cipher;
		fr_pair_t		*vp;
		char cipher_desc[256], cipher_desc_clean[256];
		char *p = cipher_desc, *q = cipher_desc_clean;
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
		char const *str;
#endif

		tls_session->init_finished_processed = true;
		init_finished = true;

		/*
		 *	Check if ALPN was successfully negotiated.  We
		 *	can do this without caring about session
		 *	tickets.
		 */
		if (fr_tls_session_alpn_check(request, tls_session) < 0) {
			fr_tls_session_close_send(request, tls_session);
			tls_session->result = FR_TLS_RESULT_ERROR;
			fr_tls_session_request_unbind(tls_session->ssl);
			return UNLANG_ACTION_CALCULATE_RESULT;
		}

		cipher = SSL_get_current_cipher(tls_session->ssl);
		SSL_CIPHER_description(cipher, cipher_desc, sizeof(cipher_desc));

		/*
		 *	Cleanup the output from OpenSSL
		 *	Seems to print info in a tabular format.
		 */
		while (*p != '\0') {
			if (isspace((uint8_t) *p)) {
				p++;
				continue;
			}
			*q++ = *p++;
		}
		*q = '\0';

		RDEBUG2("(TLS) Cipher suite: %s", cipher_desc_clean);

		RDEBUG2("(TLS) Adding TLS session information to request");
		RINDENT();
		tls_session_state_add(request, attr_tls_session_cipher_suite, SSL_CIPHER_get_name(cipher));

		MEM(pair_update_session_state(&vp, attr_tls_session_version) >= 0);
		vp->vp_uint16 = (uint16_t) tls_session->info.version;
		RDEBUG2("(TLS) session-state.%pP", vp);

		/*
		 *	The name of a TLS 1.3 cipher suite doesn't include the key exchange or the signature,
		 *	so we need to record them separately.
		 */
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
		/*
		 *	RSA key exchange doesn't use a group.
		 */
		tls_session_state_add(request, attr_tls_session_key_exchange_group, SSL_get0_group_name(tls_session->ssl));
#endif

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
		/*
		 *	The peer doesn't sign the handshake if it has no certificate, or if the session was
		 *	resumed.
		 */
		if ((SSL_get0_peer_signature_name(tls_session->ssl, &str) == 1) && str) {
			tls_session_state_add(request, attr_tls_session_peer_signature_scheme, str);
		}
#endif
		REXDENT();

		/*
		 *	Cache the SSL_SESSION pointer.
		 *
		 *	Which contains all the data we need for session resumption.
		 */
		if (!tls_session->session) {
			tls_session->session = SSL_get_session(tls_session->ssl);
			if (tls_session->session) {
				tls_session_id_cache(tls_session, tls_session->session);
			}
			if (!tls_session->session) {
				REDEBUG("(TLS) Failed getting TLS session");
				fr_tls_session_error_alert(request, tls_session,
							   FR_ERROR_VALUE_SESSION_MISSING, SSL_AD_INTERNAL_ERROR);
				fr_tls_session_close_send(request, tls_session);
				tls_session->result = FR_TLS_RESULT_ERROR;
				fr_tls_session_request_unbind(tls_session->ssl);
				return UNLANG_ACTION_CALCULATE_RESULT;
			}
		}

		if (RDEBUG_ENABLED3) {
			if (SSL_SESSION_print(fr_tls_request_log_bio(request, L_DBG, L_DBG_LVL_3),
					      tls_session->session) != 1) {
				RDEBUG3("(TLS) Failed retrieving session data");
			}
		}

		/*
		 *	Session was resumed, add attribute to mark it as such.
		 */
		if (SSL_session_reused(tls_session->ssl)) {
			/*
			 *	Mark the request as resumed.
			 */
			MEM(pair_update_request(&vp, attr_session_resumed) >= 0);
			vp->vp_bool = true;
		}
	}

	/*
	 *	Get the data to send to the peer.  OpenSSL already did
	 *	it's magic, so we can just do ours here.
	 *
	 *	No encrypted data means that OpenSSL produced no TLS
	 *	content, so the output is likely application data.
	 */
	if ((tls_session->last_ret <= 0) && (fr_dbuff_remaining(tls_session->dirty_out) == 0)) {
		/* Its clean application data, do whatever we want */
		fr_tls_record_init(&tls_session->clean_out);
	}

	/*
	 *	Trash the current data in dirty_out, and synthesize a TLS error / alert record.
	 *
	 *	OpensSL annoyingly provides no mechanism for us to send alerts, and we need to send alerts as
	 *	part of RFC 5216, so this is our only option.  When we can't send the alert, we just close the
	 *	session manually.
	 */
	if (tls_session->pending_alert && !fr_tls_session_alert_send(request, tls_session)) {
		tls_session->result = FR_TLS_RESULT_ERROR;
		fr_tls_session_request_unbind(tls_session->ssl);
		return UNLANG_ACTION_CALCULATE_RESULT;
	}

	tls_session->result = FR_TLS_RESULT_SUCCESS;
	fr_tls_session_request_unbind(tls_session->ssl);
	if (init_finished) {
		fr_tls_conf_t	*conf = tls_session->conf;
		if (conf->establish_session) return tls_establish_session_push(request, conf, tls_session);
	}
	return UNLANG_ACTION_CALCULATE_RESULT;
}

/** Try very hard to get the SSL * into a consistent state where it's not yielded
 *
 * ...because if it's yielded, we'll probably leak thread contexts and all kinds of memory.
 *
 * @param[in] request	being cancelled.
 * @param[in] action	we're being signalled with.
 * @param[in] uctx	the SSL * to cancel.
 */
static void tls_session_async_handshake_signal(UNUSED request_t *request, UNUSED fr_signal_t action, void *uctx)
{
	fr_tls_session_t	*tls_session = talloc_get_type_abort(uctx, fr_tls_session_t);
	int			ret;

	/*
	 *	We might want to set can_pause = false here
	 *	but that would trigger asserts in the
	 *	cache code.
	 */

	/*
	 *	If SSL_get_error returns SSL_ERROR_WANT_ASYNC
	 *	it means we're yielded in the middle of a
	 *      callback.
	 *
	 *	Keep calling SSL_read() in a loop until we
	 *	no longer get SSL_ERROR_WANT_ASYNC, then
	 *	shut it down so it's in a consistent state.
	 *
	 *	It'll get freed later when the request is
	 *	freed.
	 */
	for (ret = tls_session->last_ret;
	     SSL_get_error(tls_session->ssl, ret) == SSL_ERROR_WANT_ASYNC;
	     ret = SSL_read(tls_session->ssl, fr_dbuff_current(&tls_session->clean_out),
			    (int)fr_dbuff_remaining(&tls_session->clean_out)));

	/*
	 *	Unbind the cancelled request from the SSL *
	 */
	fr_tls_session_request_unbind(tls_session->ssl);
}

/** Push the section for one bit of #fr_tls_pending_t
 *
 */
typedef unlang_action_t (*fr_tls_pending_push_t)(request_t *request, fr_tls_session_t *tls_session);

/** Push the section for every raised bit, then call SSL_read() to continue the TLS state machine
 *
 * This function may be called multiple times, once after every asynchronous request.
 *
 * A failed push doesn't end the round, instead it writes a failure to the state for that section.  The paused
 * callback then reads the failure when SSL_read() resumes the callback.
 *
 * @param[in] request		The current request.
 * @param[in] uctx		#fr_tls_session_t to continue.
 * @return
 *	- UNLANG_ACTION_CALCULATE_RESULT - We're done with this round.
 *	- UNLANG_ACTION_PUSHED_CHILD - Need to perform more asynchronous actions.
 */
static unlang_action_t tls_session_async_handshake_cont(request_t *request, void *uctx)
{
	/*
	 *	`push[idx]` is the push function for bit `1 << idx`.
	 */
	static fr_tls_pending_push_t const push[] = {
		[0] = fr_tls_ticket_stateful_pending_push,	/* FR_TLS_PENDING_STATEFUL_TICKET */
		[1] = fr_tls_ticket_stateless_pending_push,	/* FR_TLS_PENDING_STATELESS_TICKET */
#ifdef PSK_MAX_IDENTITY_LEN
		[2] = fr_tls_session_psk_pending_push,		/* FR_TLS_PENDING_PSK */
#endif
		[3] = fr_tls_verify_cert_pending_push,		/* FR_TLS_PENDING_VERIFY */
	};
	fr_tls_session_t	*tls_session = talloc_get_type_abort(uctx, fr_tls_session_t);
	int			err;

	RDEBUG3("(TLS) (re-)entered state %s", __FUNCTION__);

again:
	while (tls_session->pending) {
		unsigned int		idx = fr_low_bit_pos(tls_session->pending) - 1;
		fr_tls_pending_t	bit = (fr_tls_pending_t)(UINT64_C(1) << idx);
		unlang_action_t		ua;

		fr_assert(idx < NUM_ELEMENTS(push));
		fr_assert(push[idx]);

		/*
		 *	Each bit is one shot.  The push function is called once for
		 *	the bit, and raises the bit again if the callback asks again.
		 */
		TLS_PENDING_CLEAR(tls_session, bit);

		/*
		 *	Set this function as the repeat function before the push, so
		 *	the frame runs this function again once the section has finished.
		 */
		if (unlikely(unlang_function_repeat_set(request, tls_session_async_handshake_cont) < 0)) {
		error:
			tls_session->result = FR_TLS_RESULT_ERROR;
			goto finish;
		}

		ua = push[idx](request, tls_session);
		switch (ua) {
		case UNLANG_ACTION_PUSHED_CHILD:
			return ua;

		/*
		 *	The push function has written a failure to the state for the section.
		 *
		 *	The callback which pushed the section is still paused, we then resume the session,
		 *	which runs SSL_read(), which runs the callback, and that then reads the error.  The
		 *	callback then tells OpenSSL to either continue, or fail the handshake.
		 */
		case UNLANG_ACTION_FAIL:
			RWDEBUG("(TLS) Resuming the handshake, failed pushing a policy section");
			IGNORE(unlang_function_repeat_clear(request), int);
			break;

		default:
			/*
			 *	The push function found nothing to push for this bit, so the
			 *	repeat function never runs.  Clear the repeat function and
			 *	service the next raised bit.
			 */
			IGNORE(unlang_function_repeat_clear(request), int);
			break;
		}
	}

	/*
	 *	Clear OpenSSL's thread local error stack.
	 *
	 *	Why do we need to do this here?  Although SSL_get_error
	 *	takes an `SSL *`, which would make you _think_ it was
	 *	operating on the error stack for that SSL, it will also
	 *	return SSL_ERROR_SSL if there are any errors in the stack.
	 *
	 *	When operating normally SSL_read() can return < 0, to
	 *	indicate it wants more data, or that we need to perform
	 *	asynchronous processing.
	 *
	 *	If spurious errors have been left on the thread local
	 *	stack they MUST be cleared before we can call SSL_get_error
	 *	otherwise stale errors mask the async notifications
	 *	and cause random handshake failures.
	 */
	ERR_clear_error();

	/*
	 *	Magic/More magic? Although SSL_read is normally
	 *	used to read application data, it will also
	 *	continue the TLS handshake.  Removing this call will
	 *	cause the handshake to fail.
	 *
	 *	We don't ever expect to actually *receive* application
	 *	data here.
	 *
	 *	The reason why we call SSL_read instead of SSL_accept,
	 *	or SSL_connect, as it allows this function
	 *	to be used, irrespective or whether we're acting
	 *	as a client or a server.
	 *
	 *	If acting as a client SSL_set_connect_state must have
	 *	been called before this function.
	 *
	 *	If acting as a server SSL_set_accept_state must have
	 *	been called before this function.
	 */
	tls_session->can_pause = true;
	tls_session->last_ret = SSL_read(tls_session->ssl, fr_dbuff_current(&tls_session->clean_out),
					 (int)fr_dbuff_remaining(&tls_session->clean_out));
	tls_session->can_pause = false;
	if (tls_session->last_ret > 0) {
		fr_dbuff_advance(&tls_session->clean_out, (size_t) tls_session->last_ret);

		/*
		 *	We've received application data.  This is a positive
		 *	signal that all session tickets have been sent.
		 *	This flag informs fr_tls_session_is_init_finished().
		 */
		tls_session->seen_application_data = true;

		/*
		 *	The peer can send application data in the same read() as the end of the handshake.
		 *	Therefore once we've decided that we're done the handshake, we also check for
		 *	application data.
		 */
		return tls_session_async_handshake_done_round(request, uctx);

	finish:
		/*
		 *	Was bound by caller
		 */
		fr_tls_session_request_unbind(tls_session->ssl);
		return UNLANG_ACTION_CALCULATE_RESULT;
	}

	/*
	 *	Bug in OpenSSL 3.0 - Normal handshaking behaviour
	 *	results in spurious "BIO_R_UNSUPPORTED_METHOD"
	 *	errors.
	 *
	 *	SSL_get_error apparently returns SSL_ERROR_SSL if
	 *	there are any errors in the stack.  This masks
	 *	SSL_ERROR_WANT_ASYNC and causes the handshake to
	 *	fail.
	 *
	 *	Note: We may want some version of this code
	 *	included for all OpenSSL versions.
	 *
	 *	It would call ERR_GET_FATAL() on each of the errors
	 *	in the stack to drain non-fatal errors and prevent
	 *	the other (more useful) return codes of
	 *	SSL_get_error from being masked.  I guess we'll see
	 *	if this occurs in other scenarios.
	 */
	if (SSL_get_error(tls_session->ssl, tls_session->last_ret) == SSL_ERROR_SSL) {
		unsigned long ssl_err;

		/*
		 *	Some weird OpenSSL thing marking ERR_GET_REASON
		 *	as "unused".  Unclear why this is done as it's
		 *	not deprecated.
		 */
DIAG_OFF_OPTIONAL(used-but-marked-unused)
		while ((ssl_err = ERR_peek_error()) && (ERR_GET_REASON(ssl_err) == BIO_R_UNSUPPORTED_METHOD)) {
			(void) ERR_get_error();
		}
DIAG_ON_OPTIONAL(used-but-marked-unused)
	}

	/*
	 *	Deal with asynchronous requests from OpenSSL.
	 *      These aren't actually errors, they're the
	 *	result of one of our callbacks indicating that
	 *	it'd like to perform the operation
	 *	asynchronously.
	 */
	switch (err = SSL_get_error(tls_session->ssl, tls_session->last_ret)) {
	case SSL_ERROR_WANT_ASYNC:	/* Certification validation or cache loads */
		goto again;

	case SSL_ERROR_WANT_ASYNC_JOB:
		REDEBUG("(TLS) No async jobs available in pool, increase thread.openssl_async_pool_max");
		goto error;

	default:
		/*
		 *	Returns 0 if we can continue processing the handshake
		 *	Returns -1 if we encountered a fatal error.
		 */
		if (fr_tls_log_io_error(request,
					err, "SSL_read (%s)", __FUNCTION__) < 0) goto error;
		return tls_session_async_handshake_done_round(request, uctx);
	}
}

/** Ingest data for another handshake round
 *
 * Advance the TLS handshake by feeding OpenSSL data from dirty_in,
 * and reading data from OpenSSL into dirty_out.
 *
 * Calls #tls_session_async_handshake_read to perform the actual ingestion.
 * #tls_session_async_handshake_read is split out because we may need to call
 * it multiple times, once after every async action.
 *
 * @param[in] request		The current request.
 * @param[in] uctx		#fr_tls_session_t to continue.
 * @return
 *	- UNLANG_ACTION_CALCULATE_RESULT - We're done with this round.
 *	- UNLANG_ACTION_PUSHED_CHILD - Need to perform more asynchronous actions.
 */
static unlang_action_t tls_session_handshake_round(request_t *request, void *uctx)
{
	fr_tls_session_t *tls_session = talloc_get_type_abort(uctx, fr_tls_session_t);

	RDEBUG3("(TLS) entered state %s", __FUNCTION__);

	tls_session->result = FR_TLS_RESULT_IN_PROGRESS;

	fr_tls_session_request_bind(tls_session->ssl, request);		/* May be unbound in this function or asynchronously */

	/*
	 *	This is a logic error.
	 *	fr_tls_session_async_handshake() must not be called if
	 *	the handshake is complete.  fr_tls_session_recv() must
	 *	be called instead.
	 *
	 *	Check for full init finished, including TLS 1.3 for a
	 *	client with stateless session tickets.  Those arrive
	 *	after the TLS handshake has completed.
	 */
	if (fr_tls_session_is_init_finished(tls_session)) {
		REDEBUG("(TLS) Attempted to continue TLS handshake, but handshake has completed");
		fr_tls_session_error_alert(request, tls_session,
					   FR_ERROR_VALUE_HANDSHAKE_FINISHED, SSL_AD_INTERNAL_ERROR);
	error:
		/*
		 *	The end of the round is what normally sends a
		 *	queued alert, and this exit does not reach it.
		 *	EAP has no other chance: it pushes the handshake
		 *	itself and never touches fr_tls_connection_t.
		 */
		fr_tls_session_close_send(request, tls_session);
		tls_session->result = FR_TLS_RESULT_ERROR;
		fr_tls_session_request_unbind(tls_session->ssl);	/* Was bound in this function */
		return UNLANG_ACTION_CALCULATE_RESULT;
	}

	if (tls_session->invalid) {
		REDEBUG("(TLS) Preventing invalid session from continuing");
		fr_tls_session_error_alert(request, tls_session,
					   FR_ERROR_VALUE_SESSION_INVALID, SSL_AD_INTERNAL_ERROR);
		goto error;
	}

	/*
	 *	This function runs once per handshake message, and
	 *	only for handshake messages.  Count the number of
	 *	handshakes, and if there are too many, then forcibly
	 *	stop the TLS negotiation.
	 */
	tls_session->rounds++;
	if (tls_session->rounds >= FR_TLS_MAX_ROUNDS) {
		REDEBUG("(TLS) Failing TLS session due to too many handshake rounds (limit %u)", FR_TLS_MAX_ROUNDS);
		fr_tls_session_error_alert(request, tls_session,
					   FR_ERROR_VALUE_TOO_MANY_ROUNDS, SSL_AD_INTERNAL_ERROR);
		goto error;
	}

	/*
	 *	OpenSSL does it's magic to convert the encrypted
	 *	dirty_in data to clean_out application data.
	 */
	return tls_session_async_handshake_cont(request, uctx);	/* Must unbind request, possibly asynchronously */
}

/** Ask the virtual server for a session to resume, then start the handshake
 *
 * Only a client picks a session to resume before the handshake starts.  A
 * server is asked for one by OpenSSL, part way through the handshake, and
 * answers from tls_ticket_stateful_load_cb().
 *
 * Nothing is bound to the SSL * yet, so the `load session { ... }` section can
 * push a subrequest without the handshake holding the SSL * while that
 * subrequest runs.
 */
static unlang_action_t tls_session_load_session(request_t *request, void *uctx)
{
	fr_tls_session_t	*tls_session = talloc_get_type_abort(uctx, fr_tls_session_t);
	unlang_action_t		ua;

	/*
	 *	The round runs next whatever happens here, so arm it before
	 *	pushing anything.  unlang_function_repeat_set() only works
	 *	while this frame is on top of the stack, and pushing a child
	 *	puts another frame on top.
	 */
	if (unlikely(unlang_function_repeat_set(request, tls_session_handshake_round) < 0)) {
	error:
		tls_session->result = FR_TLS_RESULT_ERROR;
		return UNLANG_ACTION_CALCULATE_RESULT;
	}

	ua = fr_tls_ticket_stateful_load_client_push(request, tls_session);
	if (ua == UNLANG_ACTION_PUSHED_CHILD) return ua;
	if (ua == UNLANG_ACTION_FAIL) goto error;

	return tls_session_handshake_round(request, uctx);
}

/** Run one round of the handshake, and the policy which precedes the first one
 *
 * The caller pushes this once per round, so the work which happens only once
 * is keyed off the round counter.  `tls_session->rounds` is incremented by
 * tls_session_handshake_round(), so a zero here means no round has run yet.
 *
 * `new session { ... }` is not run here.  That section runs before the
 * session is allocated, so that it can set control attributes which decide how
 * the session is allocated, such as EAP-TLS-Require-Client-Cert.  By the time
 * a handshake round runs, the session already exists and the decision has been
 * taken.  Running `new session { ... }` from here would be too late, so the
 * caller runs it.
 */
static unlang_action_t tls_session_async_handshake(request_t *request, void *uctx)
{
	fr_tls_session_t *tls_session = talloc_get_type_abort(uctx, fr_tls_session_t);

	if ((tls_session->rounds == 0) && !SSL_is_server(tls_session->ssl)) {
		return tls_session_load_session(request, uctx);
	}

	return tls_session_handshake_round(request, uctx);
}

/** Push a handshake call onto the stack
 *
 * We push the handshake frame (as opposed to having the caller do it),
 * so that we guarantee there's a frame that the handshake function can
 * manipulate to manage its own state.
 *
 * The result of processing this handshake round can be found in
 * tls_session->result.
 *
 * @param[in] request		The current request.
 * @param[in] tls_session	to continue handshaking.
 * @return
 *	- UNLANG_ACTION_PUSHED_CHILD on success.
 *	- UNLANG_ACTION_FAIL on failure.
 */
unlang_action_t fr_tls_session_async_handshake_push(request_t *request, fr_tls_session_t *tls_session)
{
	return unlang_function_push(request,
				    tls_session_async_handshake,
				    NULL,
				    tls_session_async_handshake_signal,
				    FR_SIGNAL_ALLOW(FR_SIGNAL_CANCEL),
				    UNLANG_SUB_FRAME,
				    tls_session);
}

/** Will this handshake negotiate TLS 1.3?
 *
 * OpenSSL decides whether to send a TLS 1.2 ticket while it parses the ClientHello extensions, which means that
 * we need to check TLS versions in the ClientHello callback.
 *
 * TLS 1.3 is negotiated when the server allows it, and the client lists it in `supported_versions`.
 * A client which sends no `supported_versions` extension (including a DTLS client) cannot do TLS 1.3.
 *
 * @param[in] ssl	to check.  Must be inside the ClientHello callback.
 * @return
 *	- true if TLS 1.3 will be negotiated.
 *	- false if TLS 1.2 or earlier will be negotiated.
 */
bool fr_tls_session_client_hello_is_tls13(SSL *ssl)
{
	uint8_t const	*p;
	size_t		len, i;
	int		max = SSL_get_max_proto_version(ssl);

	/*
	 *	DTLS isn't TLS.  And DTLS is 0x8000..0xffff
	 */
	if (max && ((max >= 0x8000) || (max < TLS1_3_VERSION))) return false;

	if (SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_supported_versions, &p, &len) != 1) return false;

	/*
	 *	One byte of length, then a list of two byte versions.
	 */
	if ((len < 1) || (p[0] != (len - 1)) || (p[0] & 0x01)) return false;

	for (i = 1; (i + 1) < len; i += 2) {
		if (((p[i] << 8) | p[i + 1]) == TLS1_3_VERSION) return true;
	}

	return false;
}

/** Will this handshake negotiate DTLS 1.2?
 *
 * DTLS has no `supported_versions` extension, this function reads the `client_version` field of the
 * ClientHello.  `client_version` holds the highest version that the client supports.  The server negotiates
 * DTLS 1.2 when the client supports DTLS 1.2 and the server allows DTLS 1.2.
 *
 * DTLS version numbers count down, so a client which supports DTLS 1.2 or later sends a value which is less
 * than or equal to `DTLS1_2_VERSION`.
 *
 * @param[in] ssl	to check.  Must be a DTLS session, inside the ClientHello callback.
 * @return
 *	- true if DTLS 1.2 will be negotiated.
 *	- false if DTLS 1.0 will be negotiated.
 */
bool fr_tls_session_client_hello_is_dtls12(SSL *ssl)
{
	int max = SSL_get_max_proto_version(ssl);

	/*
	 *	The server allows only DTLS 1.0.
	 */
	if (max == DTLS1_VERSION) return false;

	return SSL_client_hello_get0_legacy_version(ssl) <= DTLS1_2_VERSION;
}

/** Callback run during ClientHello phase of handshake
 *
 * The SSL_client_hello* functions can only be called inside a callback like this.
 */
static int fr_tls_session_client_hello_cb(SSL *ssl, int *al, UNUSED void *arg)
{
	fr_tls_conf_t		*conf = fr_tls_session_conf(ssl);
	request_t		*request = SSL_get_ex_data(ssl, FR_TLS_EX_INDEX_REQUEST);

	/*
	 *	If there's an ALPN table set, fail now if we can't agree on an ALPN string.
	 */
	if (conf->alpn_table) {
		int ret = fr_tls_session_alpn_client_hello(ssl, request, al);

		if (ret != SSL_CLIENT_HELLO_SUCCESS) return ret;
	}

	/*
	 *	Is there a session_ticket extension in the CLientHello?
	 *	If not, the client doesn't support session tickets - disable them.
	 */
	if (conf->cache.mode != FR_TLS_TICKET_DISABLED) {
		if (SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_session_ticket, NULL, NULL) == 1) {
			fr_tls_session_t *tls_session = fr_tls_session(ssl);
			tls_session->session_ticket_supported = true;
		} else {
			long ssl_options = SSL_get_options(ssl);
			RDEBUG2("(TLS) Session ticket extension not found in ClientHello");
			ssl_options |= SSL_OP_NO_TICKET;
			SSL_set_options(ssl, ssl_options);
		}

		/*
		 *	Session tickets interact badly with EAP.  For EAP success, we would ideally like to
		 *	send the session ticket only after the inner-tunnel method has succeeded.  However,
		 *	for TLS 1.2, the ticket it sent during the TLS handshake, and there's nothing we can
		 *	do about that.
		 *
		 *	So for stateful session tickets, we just skip `store session` if the inner-tunnel
		 *	method fails.  The peer has a ticket (with an ID), but the server doesn't know about
		 *	that ticket or ID, and therefore won't be able to resume the session.
		 *
		 *	For TLS 1.3, the session ticket is sent after the TLS handshake has completed.
		 *	HOWEVER, the EAP peers will process that ticket only in a few situations.  (1) if they
		 *	see the ticket immediately after the TLS handshake has completed, or (2) when the
		 *	ticket arrives with expected inner-tunnel "success" from the server.
		 *
		 *	i.e. for EAP-TLS, with the inner "protected success indicator".  For PEAP / TTLS /
		 *	FAST, with the MS-CHAPv2 success.  For TTLS with PAP or CHAP, you're out of luck.
		 *
		 *	Overall, stateless session tickets are poorly tested with TLS 1.2, even outside of EAP.
		 *
		 *	All of the above menas that We allow stateless session tickets only when TLS 1.3 has
		 *	been negotiated.  In `auto` mode with TLS 1.2, we forced the use of stateful session
		 *	IDs.
		 */
		if ((conf->cache.mode & FR_TLS_TICKET_STATELESS) && !fr_tls_session_client_hello_is_tls13(ssl)) {
			fr_tls_session_t *tls_session = fr_tls_session(ssl);

			RDEBUG2("(TLS) Stateless session tickets are not used below TLS 1.3");
			SSL_set_options(ssl, SSL_get_options(ssl) | SSL_OP_NO_TICKET);
			tls_session->session_ticket_supported = false;
		}
	}

	if (conf->client_hello_parse) return fr_tls_session_client_hello_pairs(ssl, request);

	return SSL_CLIENT_HELLO_SUCCESS;
}

/** Free a TLS session and any associated OpenSSL data
 *
 * @param session to free.
 * @return 0.
 */
static int _fr_tls_session_free(fr_tls_session_t *session)
{
	/*
	 *	The application can free the session before the cache operations have run, for example
	 *	when the peer closes the connection after the handshake has finished.  A cache section
	 *	needs a request to run, and no request exists in this destructor.  Because of that, the
	 *	cache destructor discards the queued operations.
	 *
	 *	A discarded `store session` is harmless.  Because the server never stored the session
	 *	that the ticket names, the peer cannot resume from the ticket.  A discarded
	 *	`clear session` leaves the session in the cache until the cache entry for the session
	 *	expires.
	 */
	if (fr_tls_ticket_stateful_pending(session->cache)) {
		DEBUG2("(TLS) Discarding queued cache operations, session freed before the operations ran");
	}

	if (session->ssl) {
		/*
		 *  The OpenSSL docs state:
		 *
		 *	SSL_shutdown() can be modified to only set the
		 *	connection to "shutdown" state but not actually
		 *	send the "close notify" alert messages, see
		 *	SSL_CTX_set_quiet_shutdown(3). When "quiet shutdown"
		 *	is enabled, SSL_shutdown() will always succeed and
		 *	return 1.
		 *
		 *  This is only partially correct.  This call does mean
		 *  we don't notify the other party, but the SSL_shutdown
		 *  call can still fail if the handshake hasn't begun, leaving
		 *  spurious errors on the thread local error stack.
		 */
		SSL_set_quiet_shutdown(session->ssl, 1);

		/*
		 *  Don't leave spurious errors raised by SSL_shutdown on
		 *  the error stack.
		 */
		if (SSL_shutdown(session->ssl) != 1) ERR_clear_error();

		SSL_free(session->ssl);
		session->ssl = NULL;
	}

	return 0;
}

/** Set the sizes of the record buffers from `conf->buffer_size`
 *
 * The clean buffers hold `conf->buffer_size` bytes of application data.  The dirty buffers can be larger due
 * to TLS headers, MAC, and padding.  The dirty buffers are therefore larger than the clean ones.
 *
 * The into_ssl buffer has to hold at least one complete record, because OpenSSL decrypts only complete
 * records, and the peer decides how large its records are.
 *
 * Both sizes are rounded up to a 1K boundary, just because.
 *
 * @param[in] tls_session	to set the sizes for.
 */
static void tls_session_set_buffer_sizes(fr_tls_session_t *tls_session)
{
	size_t	records;

	tls_session->clean_size = ROUND_UP_POW2((size_t) tls_session->conf->buffer_size, 1024);

	records = ROUND_UP_DIV(tls_session->clean_size, SSL3_RT_MAX_PLAIN_LENGTH);

	tls_session->dirty_size = tls_session->clean_size + (records * (FR_TLS_MAX_PACKET_SIZE - SSL3_RT_MAX_PLAIN_LENGTH));
	if (tls_session->dirty_size < FR_TLS_MAX_PACKET_SIZE) tls_session->dirty_size = FR_TLS_MAX_PACKET_SIZE;

	tls_session->dirty_size = ROUND_UP_POW2(tls_session->dirty_size, 1024);
}

/** Allocate a new #fr_tls_session_t and initialize it
 *
 */
static fr_tls_session_t *tls_session_alloc(TALLOC_CTX *ctx, request_t *request, SSL_CTX *ssl_ctx)
{
	fr_tls_session_t *tls_session;

	tls_session = talloc_zero(ctx, fr_tls_session_t);
	if (!tls_session) return NULL;

	/*
	 *	The socket type determines whether we use TLS or DTLS.
	 */
	tls_session->socket_type = (SSL_CTX_get_ssl_method(ssl_ctx) == DTLS_method()) ? SOCK_DGRAM : SOCK_STREAM;

	/*
	 *	Cache the configuration pointer, because it doesn't change during the lifetime of the
	 *	connection.
	 */
	tls_session->conf = fr_tls_ctx_conf(ssl_ctx);
	tls_session_set_buffer_sizes(tls_session);

	tls_session->ctx = ssl_ctx;

	tls_session->ssl = SSL_new(ssl_ctx);
	if (!tls_session->ssl) {
		talloc_free(tls_session);
		fr_tls_log_perror(request, "Error creating new TLS session");
		return NULL;
	}

	talloc_set_destructor(tls_session, _fr_tls_session_free);
	fr_pair_list_init(&tls_session->extra_pairs);

	fr_value_box_init_null(&tls_session->session_id);

	tls_session->alpn_id = FR_TLS_ALPN_ID_NONE;

	/*
	 *	Add the message callback to identify what type of
	 *	message/handshake is passed
	 */
	SSL_set_msg_callback(tls_session->ssl, fr_tls_session_msg_cb);
	SSL_set_msg_callback_arg(tls_session->ssl, tls_session);
	SSL_set_info_callback(tls_session->ssl, fr_tls_session_info_cb);

	SSL_set_ex_data(tls_session->ssl, FR_TLS_EX_INDEX_TLS_SESSION, (void *)tls_session);

	/*
	 *	The client sometimes doesn't have a request.  The server always has one.
	 */
	if (!request) return tls_session;

	/*
	 *	If there is a request, then allocate the record buffers and
	 *	create the BIOs.  Otherwise leave the record buffers empty and
	 *	the bio handles as NULL, so that any accidental use
	 *	causes problems.
	 */
	{
		fr_dbuff_t	*record[] = { &tls_session->clean_in, &tls_session->clean_out };
		size_t		i;

		for (i = 0; i < NUM_ELEMENTS(record); i++) {
			uint8_t *buff;

			MEM(buff = talloc_array(tls_session, uint8_t, tls_session->clean_size));
			fr_dbuff_init(record[i], buff, tls_session->clean_size);
		}
	}

	/*
	 *	Create & hook the BIOs to handle the dirty side of the
	 *	SSL.  The caller writes encrypted data into the
	 *	"dirty_in" side via some external mechanism, and
	 *	writes encrypted data out of the "dirty_out" side via
	 *	an external mechanism.  This design allows us to use
	 *	the same TLS code for both RadSec, and for all
	 *	TLS-enabled EAP methods.
	 *
	 *	OpenSSL either reads "dirty_in" and writes
	 *	"clean_out", or reads "clean_in" and writes
	 *	"dirty_out".
	 *
	 *	We allocate a fixed size buffer going into_ssl,
	 *	because an extensible buffer could allow the peer to
	 *	send us unbounded data.  A fixed size buffer allows
	 *	this code to limit that usage.
	 *
	 *	@todo - make the input buffer extendable, but with
	 *	a maximum limit, and only after all TLS negotiation
	 *	has completed, and the session is fully authenticated.
	 *
	 *	The size is dirty_size and not clean_size.  Data
	 *	OpenSSL has not used stay in the buffer, as they are
	 *	generally partial TLS records.  But the buffer has to
	 *	be large enough to hold an entire TLS record.  See
	 *	tls_session_set_buffer_sizes().
	 *
	 *	Init and max are the same, so the buffer is allocated
	 *	once, and does not grow unless a caller explicitly
	 *	raises it.  See fr_tls_bio_dbuff_max_set()`
	 *
	 *	We don't limit the data coming out of from_ssl,
	 *	because OpenSSL decides how much it writes.  Multiple
	 *	handshakes could carry a long certificate chain, which
	 *	exceeds one record in size.
	 */
	{
		BIO	*rbio, *wbio;

		/*
		 *	free_buff is false because tls_session is the talloc
		 *	parent of the buffer as well as of the
		 *	fr_tls_bio_dbuff_t.  talloc frees the buffer with the
		 *	session, and a destructor which freed it too would
		 *	free it twice.
		 */
		MEM(rbio = fr_tls_bio_dbuff_alloc(&tls_session->into_ssl, tls_session, tls_session,
						  tls_session->dirty_size, tls_session->dirty_size, false));
		MEM(wbio = fr_tls_bio_dbuff_alloc(&tls_session->from_ssl, tls_session, tls_session,
						  tls_session->dirty_size, 0, false));

		tls_session->dirty_in = fr_tls_bio_dbuff_in(tls_session->into_ssl);
		tls_session->dirty_out = fr_tls_bio_dbuff_out(tls_session->from_ssl);

		/*
		 *	SSL_set_bio() takes ownership of both BIOs, and the
		 *	fr_tls_bio_dbuff_t destructor frees its own BIO.  Give
		 *	each owner a reference to drop.
		 */
		BIO_up_ref(rbio);
		BIO_up_ref(wbio);
		SSL_set_bio(tls_session->ssl, rbio, wbio);
	}

	return tls_session;
}

/** Create a new client TLS session
 *
 * Configures a new client TLS session, configuring options, setting callbacks etc...
 *
 * If request is not passed, the caller gets a bare SSL*, and owns
 * the transport itself.  The session has no memory BIOs, and OpenSSL
 * does the certificate validation on its own.  This API is used by
 * hiredis, which needs direct access to the bare SSL*
 *
 * If a request is passed, the session management follows the server
 * session path.  Data goes through memory BIOs,
 * fr_tls_session_async_handshake_push() is run for each round, and
 * certificate verification calls the `verify certificate` section of
 * the configured virtual_server.
 *
 * @param[in] ctx 	to alloc session data in. Should usually be NULL unless the lifetime of the
 *			session is tied to another talloc'd object.
 * @param[in] ssl_ctx	containing the base configuration for this session.
 * @param[in] request	which the handshake runs under, or NULL for a session whose transport
 *			is owned by the caller.
 * @return
 *	- A new session on success.
 *	- NULL on error.
 */
fr_tls_session_t *fr_tls_session_alloc_client(TALLOC_CTX *ctx, SSL_CTX *ssl_ctx, request_t *request)
{
	int			verify_mode;
	fr_tls_session_t	*tls_session;
	fr_tls_conf_t		*conf = fr_tls_ctx_conf(ssl_ctx);

	tls_session = tls_session_alloc(ctx, request, ssl_ctx);
	if (!tls_session) return NULL;

	/*
	 *	In Client mode we only connect.
	 *
	 *	This sets up the SSL session to work correctly with
	 *	fr_tls_session_handshake.
	 */
	SSL_set_connect_state(tls_session->ssl);

	/*
	 *	Always verify the peer, but only require a certificate
	 *	when we're doing certificate authentication.
	 *
	 *	PSK doesn't use certs, so we can't require certs if
	 *	we're using PSK.
	 */
	verify_mode = SSL_VERIFY_PEER;
	if (!conf->psk.identity) {
		ROPTIONAL(RDEBUG2, DEBUG2, "Requiring Server certificate");
		verify_mode |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
	}

	if (request) {
		/*
		 *	fr_tls_verify_cert_cb() pauses the handshake and runs
		 *	the `verify certificate` section.  It needs a request,
		 *	and it needs to be called from inside
		 *	tls_session_async_handshake_cont().
		 */
		tls_session->verify_peer_cert = true;
		SSL_set_verify(tls_session->ssl, verify_mode, fr_tls_verify_cert_cb);
	} else {
		/*
		 *	With no request there is nowhere to run a policy, so
		 *	OpenSSL does the validating.  When the callback is
		 *	NULL OpenSSL uses its own validation function, and the
		 *	flags modify that function's behaviour.
		 */
		SSL_set_verify(tls_session->ssl, verify_mode, NULL);
	}

	SSL_set_ex_data(tls_session->ssl, FR_TLS_EX_INDEX_CONF, (void *)conf);

	/*
	 *	Datagrams need to be limited to a pre-configured MTU.  So we remember that, and tell OpenSSL
	 *	to limit the MTU.
	 */
	if ((tls_session->socket_type == SOCK_DGRAM) && (fr_dtls_session_init(tls_session, conf) < 0)) {
		talloc_free(tls_session);
		return NULL;
	}

	/*
	 *	Session resumption needs somewhere to keep its state, and is
	 *	driven by the caller.  See fr_tls_ticket_stateful_load_client_push() and
	 *	fr_tls_ticket_stateful_pending_push().
	 */
	if (request && (conf->cache.mode != FR_TLS_TICKET_DISABLED)) {
		tls_session->allow_session_resumption = true;	/* otherwise it's false */
		fr_tls_ticket_stateful_session_alloc(tls_session);
	}

	return tls_session;
}

/** Create a new server TLS session
 *
 * Configures a new server TLS session, configuring options, setting callbacks etc...
 *
 * @param[in] ctx		to alloc session data in. Should usually be NULL
 *				unless the lifetime of the session is tied to another
 *				talloc'd object.
 * @param[in] ssl_ctx		containing the base configuration for this session.
 * @param[in] request		The current #request_t.
 * @param[in] client_cert	Whether to require a client_cert.
 * @return
 *	- A new session on success.
 *	- NULL on error.
 */
fr_tls_session_t *fr_tls_session_alloc_server(TALLOC_CTX *ctx, SSL_CTX *ssl_ctx, request_t *request, bool client_cert)
{
	fr_tls_session_t	*tls_session;
	int			verify_mode = 0;
	fr_pair_t		*vp;
	fr_tls_conf_t		*conf = fr_tls_ctx_conf(ssl_ctx);

	RDEBUG2("(TLS) Initiating new TLS session");

	tls_session = tls_session_alloc(ctx, request, ssl_ctx);
	if (!tls_session) return NULL;

	fr_tls_session_request_bind(tls_session->ssl, request);	/* Is unbound in this function */

	/*
	 *	This sets the context sessions can be resumed in.
	 *	This is to prevent sessions being created by one application
	 *	and used by another.  In our case it prevents sessions being
	 *	reused between modules, or TLS server components such as
	 *	RADSEC.
	 *
	 *	A context must always be set when doing session resumption
	 *	otherwise session resumption will fail.
	 *
	 *	As the context ID must be <= 32, we digest the context
	 *	data with sha256.
	 *
	 *	This seems to only be used for stateful session resumption
	 *	not session-tickets
	 */
	if (conf->cache.mode != FR_TLS_TICKET_DISABLED) {
		char		*context_id;
		EVP_MD_CTX	*md_ctx;
		uint8_t		digest[SHA256_DIGEST_LENGTH];

		static_assert(sizeof(digest) <= SSL_MAX_SSL_SESSION_ID_LENGTH,
			      "SSL_MAX_SSL_SESSION_ID_LENGTH must be >= SHA256_DIGEST_LENGTH");
		fr_assert(conf->cache.id_name);

		if (tmpl_aexpand(tls_session, &context_id, request, conf->cache.id_name, NULL, NULL) < 0) {
			RPEDEBUG("(TLS) Failed expanding session ID");
		error:
			fr_tls_session_request_unbind(tls_session->ssl);	/* Was bound in this function */
			talloc_free(tls_session);
			return NULL;
		}

		MEM(md_ctx = EVP_MD_CTX_create());
		EVP_DigestInit_ex(md_ctx, EVP_sha256(), NULL);
		EVP_DigestUpdate(md_ctx, context_id, talloc_strlen(context_id));
		EVP_DigestFinal_ex(md_ctx, digest, NULL);
		EVP_MD_CTX_destroy(md_ctx);
		talloc_free(context_id);

		if (!fr_cond_assert(SSL_set_session_id_context(tls_session->ssl,
							       digest, sizeof(digest)) == 1)) goto error;
	}

	/*
	 *	Add the session certificate to the session.
	 */
	vp = fr_pair_find_by_da(&request->control_pairs, NULL, attr_tls_session_cert_file);
	if (vp) {
		RDEBUG2("(TLS) Loading TLS session certificate \"%pV\"", &vp->data);

		if (SSL_use_certificate_file(tls_session->ssl, vp->vp_strvalue, SSL_FILETYPE_PEM) != 1) {
			fr_tls_log_perror(request, "Failed loading TLS session certificate \"%s\"",
				      vp->vp_strvalue);
			goto error;
		}

		if (SSL_use_PrivateKey_file(tls_session->ssl, vp->vp_strvalue, SSL_FILETYPE_PEM) != 1) {
			fr_tls_log_perror(request, "Failed loading TLS session certificate \"%s\"",
				      vp->vp_strvalue);
			goto error;
		}

		if (SSL_check_private_key(tls_session->ssl) != 1) {
			fr_tls_log_perror(request, "Failed validating TLS session certificate \"%s\"",
				      vp->vp_strvalue);
			goto error;
		}
	/*
	 *	Better to perform explicit checks, than rely
	 *	on OpenSSL's opaque error messages.
	 */
	} else {
		if (!conf->chains || !conf->chains[0]->private_key_file) {
			REDEBUG("(TLS) Server requires a private key file");
			fr_tls_session_error_add(request, FR_ERROR_VALUE_NO_SERVER_PRIVATE_KEY);
			goto error;
		}

		if (!conf->chains || !conf->chains[0]->certificate_file) {
			REDEBUG("(TLS) Server requires a certificate file");
			fr_tls_session_error_add(request, FR_ERROR_VALUE_NO_SERVER_CERTIFICATE);
			goto error;
		}
	}

	/** Dynamic toggle for allowing disallowing client certs
	 *
	 * This is mainly used for testing in environments where we can't
	 * get test credentials for the host.
	 */
	vp = fr_pair_find_by_da(&request->control_pairs, NULL, attr_tls_session_require_client_cert);
	if (vp) client_cert = vp->vp_bool;

	/*
	 *	In Server mode we only accept.
	 *
	 *	This sets up the SSL session to work correctly with
	 *	fr_tls_session_handshake.
	 */
	SSL_set_accept_state(tls_session->ssl);

	/*
	 *	Verify the peer certificate, if asked.
	 */
	if (client_cert) {
		RDEBUG2("(TLS) Setting verify mode to require certificate from client");
		verify_mode = SSL_VERIFY_PEER;
		verify_mode |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
		verify_mode |= SSL_VERIFY_CLIENT_ONCE;
	}
	tls_session->verify_peer_cert = client_cert;

	SSL_set_verify(tls_session->ssl, verify_mode, fr_tls_verify_cert_cb);
	SSL_set_ex_data(tls_session->ssl, FR_TLS_EX_INDEX_CONF, (void *)conf);

	/*
	 *	Datagrams need to be limited to a pre-configured MTU.  So we remember that, and tell OpenSSL
	 *	to limit the MTU.
	 */
	if ((tls_session->socket_type == SOCK_DGRAM) && (fr_dtls_session_init(tls_session, conf) < 0)) {
		goto error;
	}

	SSL_CTX_set_client_hello_cb(ssl_ctx, fr_tls_session_client_hello_cb, NULL);

	if (conf->cache.mode != FR_TLS_TICKET_DISABLED) {
		tls_session->allow_session_resumption = true;	/* otherwise it's false */
		if (conf->cache.mode & FR_TLS_TICKET_STATEFUL) fr_tls_ticket_stateful_session_alloc(tls_session);
	}

	fr_tls_session_request_unbind(tls_session->ssl);	/* Was bound in this function */

	return tls_session;
}

static unlang_action_t tls_new_session_result(request_t *request, UNUSED void *uctx)
{
	request_t	*parent = request->parent;

	fr_assert(parent);

	/*
	 *	Copy control attributes back to the parent.
	 */
	if (fr_pair_list_copy(parent->control_ctx, &parent->control_pairs, &request->control_pairs) < 0) return UNLANG_ACTION_FAIL;

	return UNLANG_ACTION_CALCULATE_RESULT;
}

unlang_action_t fr_tls_new_session_push(request_t *request, fr_tls_conf_t const *tls_conf)
{
	request_t	*child;
	fr_value_box_t	id;

	/*
	 *	There is no session yet, so there is no ID to report.
	 */
	fr_value_box_init_null(&id);

	MEM(child = tls_subrequest_alloc(request, enum_tls_packet_type_new_session->vb_uint32, &id));

	if (unlang_subrequest_child_push(NULL, child, request, true, UNLANG_SUB_FRAME) < 0) {
		/*
		 *	The child hasn't run, so we shouldn't call
		 *	unlang_subrequest_detach_and_free().
		 */
		fr_assert(!request_is_detachable(child));
		talloc_free(child);
		return UNLANG_ACTION_FAIL;
	}

	if (!fr_cond_assert(unlang_function_push(child,
						 NULL,
						 tls_new_session_result,
						 NULL, FR_SIGNAL_NONE,
						 UNLANG_SUB_FRAME, NULL) == UNLANG_ACTION_PUSHED_CHILD)) {
		/*
		 *	We just pushed the child frame onto the stack.
		 *	We don't want the subrequest to execute, if we then
		 *	failed to push the function that executes after it
		 *	returns.
		 */
	error:
		unlang_interpret_frame_discard(request);
		fr_assert(!request_is_detachable(child));
		talloc_free(child);
		return UNLANG_ACTION_FAIL;
	}

	/*
	 *	unlang_call_push() fails when the virtual server was never
	 *	compiled, not only when memory runs out.  So this is a
	 *	configuration error, and is reachable.
	 */
	if (unlang_call_push(NULL, child, tls_conf->virtual_server, UNLANG_SUB_FRAME) < 0) goto error;

	return UNLANG_ACTION_PUSHED_CHILD;
}
#endif /* WITH_TLS */
