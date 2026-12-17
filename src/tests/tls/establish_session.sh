#!/bin/sh
#
#  Check that the server closes the connection when `establish session` does
#  not return `ok`, `noop`, or `updated`.
#
#  When the server closes the connection, the server must also run
#  `fail session`, must not store the session, and must never report that the
#  connection is up.
#
#  `establish session` can pause, for example while the section waits for a
#  database.  The server must wait for the result before the server reports
#  that the connection is up.  To check the wait, the test runs `ok` and
#  `reject` again with a pause.
#
#  Environment:
#    UNIT_TEST_TLS  command that runs unit_test_tls, possibly several words
#    OUTPUT         directory for the log files and the receipt files
#    CONFDIR        directory holding establish_session.conf
#    DICT_PATH      dictionary directory
#    PORT           port unit_test_tls listens on
#
#  "make test.tls" sets every variable above and runs this script.  The recipe
#  is in src/tests/tls/all.mk.
#
#  $Id$
#

RECEIPT="$OUTPUT/establish_session.receipt"

mkdir -p "$OUTPUT"
rm -f "$RECEIPT" "$OUTPUT"/establish_session_*.log

fail() {
	echo "$NAME: $1"
	for f in "$SERVER_LOG" "$CLIENT_LOG"; do
		[ -e "$f" ] || continue
		echo "--- $f ---"
		cat "$f"
	done
	exit 1
}

#
#  run <rcode> <delay>
#
run() {
	RCODE="$1"
	DELAY="$2"
	NAME="${TLS_MAX}_${CACHE_MODE}_${RCODE}_${DELAY}"

	SERVER_LOG="$OUTPUT/establish_session_${NAME}_server.log"
	CLIENT_LOG="$OUTPUT/establish_session_${NAME}_client.log"

	export RCODE DELAY TLS_MAX CACHE_MODE CLIENT_LOG

	$UNIT_TEST_TLS -d "$CONFDIR" -D "$DICT_PATH" -n establish_session -xx \
		-e 'RCODE=ok DELAY=no $UNIT_TEST_TLS -d "$CONFDIR" -D "$DICT_PATH" -n establish_session -xx \
			-s "127.0.0.1:$PORT" > "$CLIENT_LOG" 2>&1' \
		> "$SERVER_LOG" 2>&1

	if grep -qE "CAUGHT SIGNAL|ASSERT FAILED" "$SERVER_LOG" "$CLIENT_LOG"; then
		fail "a signal or a failed assertion appears in the logs"
	fi

	grep -q "# establish session" "$SERVER_LOG" || fail "establish session did not run"
}

#
#  accept <rcode> <delay>
#
accept() {
	run "$1" "$2"

	grep -q "Connection is up and can carry application data" "$SERVER_LOG" || \
		fail "the server did not keep the connection"

	if grep -q "# fail session" "$SERVER_LOG"; then
		fail "fail session ran for a connection which the policy accepted"
	fi
}

#
#  refuse <rcode> <delay>
#
refuse() {
	run "$1" "$2"

	if grep -q "Connection is up and can carry application data" "$SERVER_LOG"; then
		fail "the server kept the connection"
	fi

	if grep -q "TLS handshake completed" "$SERVER_LOG"; then
		fail "the server reported success before the policy had decided"
	fi

	grep -q "# fail session" "$SERVER_LOG" || fail "fail session did not run"

	grep -q "error \[Establish-Session-Failed\]$" "$SERVER_LOG" || \
		fail "fail session did not see the error Establish-Session-Failed"

	if grep -q "# store session" "$SERVER_LOG"; then
		fail "the server stored the session"
	fi

	#
	#  The peer gets a close_notify, and not only a closed socket.
	#
	grep -q "Sending close_notify" "$SERVER_LOG" || fail "the server did not send a close_notify"
	grep -q "recv .*alert.*close_notify" "$CLIENT_LOG" || fail "the client did not receive a close_notify"
}

CACHE_MODE="stateful"
for TLS_MAX in 1.2 1.3; do
	accept ok no
	accept noop no
	accept updated no
	accept ok yes

	refuse handled no
	refuse reject no
	refuse fail no
	refuse reject yes
done

CACHE_MODE="stateless"
accept ok no
refuse reject no

#
#  The test writes out the receipt itself, so that if a crash causes an
#  early exit the error is flagged by the make framework.
#
touch "$RECEIPT"
exit 0
