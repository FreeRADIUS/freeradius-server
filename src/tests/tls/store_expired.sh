#!/bin/sh
#
#  Check that the server drops a session that has expired before
#  `store session` would run, and that the connection still comes up.
#
#  OpenSSL records the creation time of a session during the handshake.  The
#  server pushes `store session` only after `establish session` has finished.
#  store_expired.conf sets a session lifetime of 1 second, and pauses
#  `establish session` for 1.5 seconds.  Because the pause is longer than the
#  lifetime, tls_ticket_stateful_store_push() in
#  src/lib/tls/ticket_stateful.c finds that the session has expired, and does
#  not store the session.
#
#  The queued store must still be removed.  A store which stays queued fails
#  the assertion in tls_connection_connected() in src/lib/tls/connection.c,
#  and holds a reference to the session until the connection is freed.
#
#  The test uses TLS 1.2.  A TLS 1.3 server creates the session for a ticket
#  after the handshake, and so after `establish session` has paused.
#
#  Environment:
#    UNIT_TEST_TLS  command that runs unit_test_tls, possibly several words
#    OUTPUT         directory for the log files and the receipt file
#    CONFDIR        directory holding store_expired.conf
#    DICT_PATH      dictionary directory
#    PORT           port unit_test_tls listens on
#
#  "make test.tls" sets every variable above and runs this script.  The recipe
#  is in src/tests/tls/all.mk.
#
#  $Id$
#

RECEIPT="$OUTPUT/store_expired.receipt"
SERVER_LOG="$OUTPUT/store_expired_server.log"
CLIENT_LOG="$OUTPUT/store_expired_client.log"

mkdir -p "$OUTPUT"
rm -f "$RECEIPT" "$SERVER_LOG" "$CLIENT_LOG"

fail() {
	echo "store_expired.sh: $1"
	for f in "$SERVER_LOG" "$CLIENT_LOG"; do
		[ -e "$f" ] || continue
		echo "--- $f ---"
		cat "$f"
	done
	exit 1
}

export CLIENT_LOG

$UNIT_TEST_TLS -d "$CONFDIR" -D "$DICT_PATH" -n store_expired -xx \
	-e '$UNIT_TEST_TLS -d "$CONFDIR" -D "$DICT_PATH" -n store_expired -xx \
		-s "127.0.0.1:$PORT" > "$CLIENT_LOG" 2>&1' \
	> "$SERVER_LOG" 2>&1 || fail "unit_test_tls exited with an error"

if grep -qE "CAUGHT SIGNAL|ASSERT FAILED" "$SERVER_LOG" "$CLIENT_LOG"; then
	fail "a signal or a failed assertion appears in the logs"
fi

grep -q "TLS1.2" "$SERVER_LOG" || fail "the connection did not use TLS 1.2"

grep -q "Session has already expired, not storing" "$SERVER_LOG" || \
	fail "the server did not find the session expired"

if grep -q "# store session" "$SERVER_LOG"; then
	fail "the server ran store session for an expired session"
fi

grep -q "Connection is up and can carry application data" "$SERVER_LOG" || \
	fail "the server did not bring the connection up"

touch "$RECEIPT"
exit 0
