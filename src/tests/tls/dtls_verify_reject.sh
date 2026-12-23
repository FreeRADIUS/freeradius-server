#!/bin/sh
#
#  Reject the client certificate in the `verify certificate` section of a DTLS
#  server, and check that the client receives the `handshake_failure` alert
#  from OpenSSL.
#
#  verify_reject.sh runs the same check over TLS 1.2 and TLS 1.3.  The comment
#  at the top of verify_reject.sh says how a rejected certificate becomes
#  `handshake_failure`.
#
#  The DTLS test matters because our own code drops every alert that our own
#  code builds for a DTLS session, see fr_tls_session_alert_send() in
#  src/lib/tls/session.c.  A rejected certificate is the one policy failure
#  where a DTLS peer still receives an alert, because OpenSSL builds and sends
#  the alert.  In a full DTLS 1.2 handshake, the server verifies the client
#  certificate before the server writes a ChangeCipherSpec, so OpenSSL sends
#  the alert in plaintext.
#
#  Environment:
#    UNIT_TEST_TLS  command that runs unit_test_tls, possibly several words
#    OUTPUT         directory for the log file and the receipt file
#    CONFDIR        directory holding dtls_verify_reject.conf
#    CERTDIR        directory holding the client certificate
#    DICT_PATH      dictionary directory
#    PORT           port unit_test_tls listens on
#
#  "make test.tls" sets every variable above and runs this script.  The recipe
#  is in src/tests/tls/all.mk.
#
#  $Id$
#

LOG="$OUTPUT/dtls_verify_reject.log"
CLIENT_LOG="$OUTPUT/dtls_verify_reject_client.log"
RECEIPT="$OUTPUT/dtls_verify_reject.receipt"

mkdir -p "$OUTPUT"
rm -f "$LOG" "$CLIENT_LOG" "$RECEIPT"

fail() {
	echo "dtls_verify_reject.sh: $1"
	echo "--- $LOG ---"
	cat "$LOG"
	echo "--- $CLIENT_LOG ---"
	cat "$CLIENT_LOG"
	exit 1
}

if [ ! -r "$CERTDIR/client.pem" ]; then
	echo "dtls_verify_reject.sh: no client certificate in $CERTDIR, run 'make certs'"
	exit 1
fi

#
#  s_client exits non-zero because the handshake failed, so the script
#  ignores the exit status of s_client.  s_client exits as soon as s_client
#  reads the fatal alert.  Without the alert, s_client would retransmit until
#  OpenSSL abandons the handshake, which takes minutes.
#
export CLIENT_LOG

$UNIT_TEST_TLS -d "$CONFDIR" -D "$DICT_PATH" -n dtls_verify_reject -xx \
	-e 'echo | openssl s_client -dtls1_2 -connect "127.0.0.1:$PORT" \
		-cert "$CERTDIR/client.pem" \
		-key "$CERTDIR/client.key" -pass pass:whatever \
		-CAfile "$CERTDIR/ca.pem" > "$CLIENT_LOG" 2>&1' \
	> "$LOG" 2>&1

#
#  The server has to have been speaking DTLS.  Over TCP, verify_reject.sh
#  already covers every check below.
#
grep -q "using udp" "$LOG" || grep -q "Connection is DTLS" "$LOG" || \
	fail "the server log does not show a datagram transport"

grep -q "DTLSv1.2" "$CLIENT_LOG" || \
	fail "the client did not use DTLS 1.2"

#
#  The `verify certificate` section has to have rejected the certificate.
#
grep -q "Certificate validation failed" "$LOG" || \
	fail "the verify certificate section did not reject the certificate"

#
#  OpenSSL has to have sent `handshake_failure`, and the client has to have
#  received `handshake_failure`.
#
grep -q "Sending client fatal TLS alert (40)" "$LOG" || \
	fail "OpenSSL did not send handshake_failure"

grep -q "alert handshake failure" "$CLIENT_LOG" || \
	fail "the client did not receive handshake_failure"

if grep -q "TLS handshake completed" "$LOG"; then
	fail "the handshake completed, so the rejected certificate did not stop the handshake"
fi

touch "$RECEIPT"
exit 0
