#!/bin/sh
#
#  Run unit_test_tls as a DTLS server with -A, so that the server queues a
#  fatal TLS alert for the peer.  Then check that the server dropped the alert,
#  and still failed the handshake.
#
#  alert.sh is the same test over TCP.  There, fr_tls_session_alert_send() in
#  src/lib/tls/session.c builds the seven octets of the alert record by hand.
#  That record is a TLS record.  A DTLS record has a longer header, with an
#  epoch and a sequence number, and each DTLS record has to be written through
#  the BIO so that the datagram queue records the record length.  A TLS record
#  in a DTLS session is never sent, and it shifts every datagram after it.  So
#  for DTLS, fr_tls_session_alert_send() drops the alert, and the end of the
#  round fails the handshake instead.
#
#  The peer is told nothing, so openssl s_client keeps retransmitting its
#  flight until OpenSSL gives up, which takes minutes.  The test does not wait
#  for that.  The command which unit_test_tls runs follows the server log, and
#  stops s_client as soon as the server reports the failed handshake.
#
#  Environment:
#    UNIT_TEST_TLS  command that runs unit_test_tls, possibly several words
#    OUTPUT         directory for the log file and the receipt file
#    CONFDIR        directory holding dtls.conf
#    CERTDIR        directory holding the client certificate
#    DICT_PATH      dictionary directory
#    PORT           port unit_test_tls listens on
#
#  "make test.tls" sets every variable above and runs this script.  The recipe
#  is in src/tests/tls/all.mk.
#
#  $Id$
#

LOG="$OUTPUT/dtls_alert.log"
CLIENT_LOG="$OUTPUT/dtls_alert_client.log"
TAIL_PID="$OUTPUT/dtls_alert.tail.pid"
RECEIPT="$OUTPUT/dtls_alert.receipt"

mkdir -p "$OUTPUT"
rm -f "$LOG" "$CLIENT_LOG" "$TAIL_PID" "$RECEIPT"

fail() {
	echo "dtls_alert.sh: $1"
	echo "--- $LOG ---"
	cat "$LOG"
	echo "--- $CLIENT_LOG ---"
	cat "$CLIENT_LOG"
	exit 1
}

if [ ! -r "$CERTDIR/client.pem" ]; then
	echo "dtls_alert.sh: no client certificate in $CERTDIR, run 'make certs'"
	exit 1
fi

#
#  The command starts s_client in the background, then follows the server log
#  until the server reports the failed handshake, then stops s_client.
#
#  `grep -q` exits on the first match, but `tail -f` only notices that grep has
#  gone the next time tail writes.  When tail has already read every line the
#  server wrote, tail never writes again, because the server writes nothing
#  more while it waits for the command to exit.  The shell waits for tail as
#  well as for grep, so the pipeline would never end.  So the grep side of the
#  pipeline stops tail itself, as soon as grep matches.  tail writes its PID to
#  a file before tail starts, so the file exists before grep can match.
#
#  The server logs this command line, and the log is read from the start.  The
#  pattern is written as `[f]ailed` so that it does not match the logged
#  command line, only the line which reports the failed handshake.
#
#  unit_test_tls waits for the command to exit before unit_test_tls exits, so
#  the log is complete when the checks below run.
#
export LOG CLIENT_LOG TAIL_PID

$UNIT_TEST_TLS -d "$CONFDIR" -D "$DICT_PATH" -n dtls -xx -A \
	-e 'echo | openssl s_client -dtls1_2 -connect "127.0.0.1:$PORT" \
		-cert "$CERTDIR/client.pem" \
		-key "$CERTDIR/client.key" -pass pass:whatever \
		-CAfile "$CERTDIR/ca.pem" > "$CLIENT_LOG" 2>&1 &
	    client=$!
	    sh -c '\''echo $$ > "$TAIL_PID"; exec tail -n +1 -f "$LOG"'\'' | \
		{ grep -q "TLS handshake [f]ailed"; kill $(cat "$TAIL_PID") 2>/dev/null; }
	    kill $client 2>/dev/null
	    wait $client' \
	> "$LOG" 2>&1

#
#  The server has to have been speaking DTLS.  Over TCP the alert is sent, and
#  none of the checks below would mean anything.
#
grep -q "using udp" "$LOG" || grep -q "Connection is DTLS" "$LOG" || \
	fail "the server log does not show a datagram transport"

#
#  The server has to have queued the alert, and then dropped the alert.
#
grep -q "Not sending TLS alert (49), session is DTLS" "$LOG" || \
	fail "the server did not drop the DTLS alert"

#
#  A dropped alert must not be recorded as sent.  `Sent-Alert`, and an Alert
#  in the reply list, would tell an administrator that the peer was told.
#
if grep -q "reply.Alert = {" "$LOG"; then
	fail "the dropped alert was recorded in the reply list"
fi

if grep -q "request.Error = ::Sent-Alert" "$LOG"; then
	fail "the dropped alert was recorded as Sent-Alert"
fi

#
#  Dropping the alert must not let the session through.  The alert was queued
#  to reject the session, so the handshake has to fail.
#
grep -q "TLS handshake failed" "$LOG" || \
	fail "the handshake did not fail after the alert was dropped"

if grep -q "TLS handshake completed" "$LOG"; then
	fail "the handshake completed, so dropping the alert let the session through"
fi

#
#  The client must not have seen an alert.  The old code wrote a TLS alert
#  record into the DTLS output, and nothing the client receives should look
#  like one.
#
if grep -q "alert access denied" "$CLIENT_LOG"; then
	fail "the client received an access_denied alert"
fi

touch "$RECEIPT"
exit 0
