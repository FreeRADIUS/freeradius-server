#!/bin/sh
#
#  Fail the connection from outside the connection frame while a ticket
#  section is running, and check that the application is told about the
#  failure once, after the ticket section has finished.
#
#  An IO callback which finds the socket dead calls fr_tls_connection_failed()
#  in src/lib/tls/connection.c.  In the TICKET state, the connection frame is
#  running the ticket sections, and tls_connection_ticket() has already set
#  tls_connection_connected() as the function which runs when those sections
#  finish.  tls_connection_connected() sees `conn->failed`, and closes the
#  connection.  Because of that close, fr_tls_connection_failed() only records
#  the failure.  Closing the connection there as well would tell the application while the
#  ticket section is still running, and would tell the application a second
#  time when the ticket section finishes.
#
#  `-F` makes unit_test_tls call fr_tls_connection_failed() just before a ticket
#  subrequest runs, in the same way as an IO callback would.  The
#  configuration uses stateful session caching, so `store session` is the
#  ticket section which is running.
#
#  The close callback in unit_test_tls ignores a second call, so the test
#  counts the "closing connection" line, which src/lib/tls/connection.c logs
#  on every close.
#
#  Environment:
#    UNIT_TEST_TLS  command that runs unit_test_tls, possibly several words
#    OUTPUT         directory for the log file and the receipt file
#    CONFDIR        directory holding unit_test_tls.conf
#    CERTDIR        directory holding the client certificate
#    DICT_PATH      dictionary directory
#    PORT           port unit_test_tls listens on
#
#  "make test.tls" sets every variable above and runs this script.  The recipe
#  is in src/tests/tls/all.mk.
#
#  $Id$
#

LOG="$OUTPUT/ticket_fail.log"
CLIENT_LOG="$OUTPUT/ticket_fail_client.log"
RECEIPT="$OUTPUT/ticket_fail.receipt"

mkdir -p "$OUTPUT"
rm -f "$LOG" "$CLIENT_LOG" "$RECEIPT"

fail() {
	echo "ticket_fail.sh: $1"
	echo "--- $LOG ---"
	cat "$LOG"
	echo "--- $CLIENT_LOG ---"
	cat "$CLIENT_LOG"
	exit 1
}

if [ ! -r "$CERTDIR/client.pem" ]; then
	echo "ticket_fail.sh: no client certificate in $CERTDIR, run 'make certs'"
	exit 1
fi

#
#  The server fails the connection on purpose, and exits with a non-zero
#  status, so the script ignores the exit status of unit_test_tls.
#
export CLIENT_LOG

$UNIT_TEST_TLS -d "$CONFDIR" -D "$DICT_PATH" -xx -F \
	-e 'echo | openssl s_client -connect "127.0.0.1:$PORT" \
		-cert "$CERTDIR/client.pem" \
		-key "$CERTDIR/client.key" -pass pass:whatever \
		-CAfile "$CERTDIR/ca.pem" > "$CLIENT_LOG" 2>&1' \
	> "$LOG" 2>&1

#
#  The hook has to have fired.  Without the hook, the checks below would pass
#  on a connection which never failed.
#
grep -q "Failing the connection while a ticket section is running" "$LOG" || \
	fail "-F did not fail the connection during a ticket section"

grep -q "connection failed: application" "$LOG" || \
	fail "the connection did not record the application failure"

#
#  The application has to be told exactly once.
#
count=$(grep -c "closing connection" "$LOG")
[ "$count" = "1" ] || fail "expected the connection to close once, found $count closes"

#
#  The close has to come after `store session` has finished.  A close before
#  the end of `store session` tells the application while a ticket section is
#  still running against the connection.
#
store_end=$(grep -n "} # store session" "$LOG" | tail -1 | cut -d: -f1)
close_line=$(grep -n "closing connection" "$LOG" | tail -1 | cut -d: -f1)

[ -n "$store_end" ] || fail "store session did not run"

[ "$close_line" -gt "$store_end" ] || \
	fail "the connection closed (line $close_line) before store session finished (line $store_end)"

if grep -q "connection state is now connected" "$LOG"; then
	fail "the connection reached the connected state after it failed"
fi

touch "$RECEIPT"
exit 0
