#!/bin/sh
#
#  Queue our own fatal TLS alert in the same handshake round where OpenSSL
#  sends an alert of its own, and check that the peer receives the alert from
#  OpenSSL.
#
#  fr_tls_session_alert_send() in src/lib/tls/session.c clears from_ssl before
#  fr_tls_session_alert_send() writes our own alert.  When OpenSSL has already
#  written an alert into from_ssl, clearing from_ssl would replace the alert
#  from OpenSSL with our own alert.  The alert from OpenSSL says what was wrong
#  with the handshake, so fr_tls_session_alert_send() drops our own alert
#  instead.
#
#  The alert from OpenSSL is provoked the same way as in alert_send.sh.  The
#  test configuration sets `require_client_certificate = yes`, and s_client
#  connects without a client certificate.  OpenSSL then sends
#  `handshake_failure`, alert 40.
#
#  s_client uses TLS 1.2, because the records that the server writes in TLS
#  1.2 are not yet encrypted when OpenSSL reads the client Certificate
#  message.  In TLS 1.3, the records are encrypted from the ServerHello
#  onwards, and fr_tls_session_alert() refuses to queue the alert.
#
#  The server runs three handshake rounds:
#
#    1. The first round runs before any record arrives, and reads nothing.
#    2. The second round reads the ClientHello, and writes the ServerHello.
#    3. The third round reads the empty client Certificate message, and
#       OpenSSL sends `handshake_failure`.
#
#  `-K 3` queues our own alert (`access_denied`, alert 49) before the third
#  round.  Our own alert is still pending when OpenSSL sends
#  `handshake_failure`.
#
#  Environment:
#    UNIT_TEST_TLS  command that runs unit_test_tls, possibly several words
#    OUTPUT         directory for the log file and the receipt file
#    CONFDIR        directory holding unit_test_tls.conf
#    CERTDIR        directory holding the certificate authority certificate
#    DICT_PATH      dictionary directory
#    PORT           port unit_test_tls listens on
#
#  "make test.tls" sets every variable above and runs this script.  The recipe
#  is in src/tests/tls/all.mk.
#
#  $Id$
#

LOG="$OUTPUT/alert_openssl.log"
CLIENT_LOG="$OUTPUT/alert_openssl_client.log"
RECEIPT="$OUTPUT/alert_openssl.receipt"

mkdir -p "$OUTPUT"
rm -f "$LOG" "$CLIENT_LOG" "$RECEIPT"

fail() {
	echo "alert_openssl.sh: $1"
	echo "--- $LOG ---"
	cat "$LOG"
	echo "--- $CLIENT_LOG ---"
	cat "$CLIENT_LOG"
	exit 1
}

#
#  s_client exits non-zero because the handshake failed, so the script
#  ignores the exit status of s_client.
#
export CLIENT_LOG

$UNIT_TEST_TLS -d "$CONFDIR" -D "$DICT_PATH" -xx -K 3 \
	-e 'echo | openssl s_client -tls1_2 -connect "127.0.0.1:$PORT" \
		-CAfile "$CERTDIR/ca.pem" > "$CLIENT_LOG" 2>&1' \
	> "$LOG" 2>&1

#
#  OpenSSL has to have sent the alert.  Without the alert from OpenSSL, the
#  checks below would pass on a run where s_client never connected.
#
grep -q "Sending client fatal TLS alert (40)" "$LOG" || \
	fail "OpenSSL did not send a fatal handshake_failure alert"

#
#  Our own alert has to have been queued, and then dropped.  Without the
#  queued alert, the test checks nothing that alert_send.sh does not check.
#
grep -q "Not sending TLS alert (49), OpenSSL has already sent an alert" "$LOG" || \
	fail "our own access_denied alert was not dropped"

#
#  The client must receive the alert from OpenSSL, and must not receive our
#  own alert.
#
grep -q "alert handshake failure" "$CLIENT_LOG" || \
	fail "the client did not receive the handshake_failure alert from OpenSSL"

if grep -q "alert access denied" "$CLIENT_LOG"; then
	fail "the client received our own access_denied alert, which replaced the alert from OpenSSL"
fi

#
#  The reply list holds the alert from OpenSSL and nothing else.
#
count=$(grep -c "reply.Alert = {" "$LOG")
[ "$count" = "1" ] || fail "expected one Alert in the reply list, found $count"

grep -q "reply.Alert = { Level = ::Fatal, Description = ::Handshake-Failure }" "$LOG" || \
	fail "the reply list does not hold the handshake_failure alert from OpenSSL"

if grep -q "TLS handshake completed" "$LOG"; then
	fail "the handshake completed"
fi

touch "$RECEIPT"
exit 0
