#!/bin/sh
#
#  Check that a TLS 1.3 client releases every session that the client is
#  given, when the server sends more than one NewSessionTicket.
#
#  OpenSSL passes the session of each ticket to the store callback in
#  src/lib/tls/ticket_stateful.c.  The callback keeps the session for
#  `store session`, and the client then holds a reference to the session.
#  Each later ticket replaces the earlier one, and the client has to release
#  the reference to the earlier session.
#
#  The client logs "Requested store" for each reference that the client takes,
#  and "Freeing session to store" for each reference that the client releases.
#  Both lines are at debug level 3, so the client runs with -xxx.  The two
#  counts must be equal.
#
#  The leak needs both tickets in one handshake round on the client.  A
#  FreeRADIUS server writes everything that one round produces in one write,
#  so the 2 tickets reach the client together.  A FreeRADIUS server sends one
#  ticket, and `-t 2` makes the server send 2 tickets.  client_tickets.conf
#  has the reason why the server issues stateless tickets.  `-P` makes the
#  server send one byte of application data after the tickets, which tells
#  the client that no ticket is still coming.
#
#  Environment:
#    UNIT_TEST_TLS  command that runs unit_test_tls, possibly several words
#    OUTPUT         directory for the log files and the receipt file
#    CONFDIR        directory holding client_tickets.conf
#    DICT_PATH      dictionary directory
#    PORT           port unit_test_tls listens on
#
#  "make test.tls" sets every variable above and runs this script.  The recipe
#  is in src/tests/tls/all.mk.
#
#  $Id$
#

RECEIPT="$OUTPUT/client_tickets.receipt"
SERVER_LOG="$OUTPUT/client_tickets_server.log"
CLIENT_LOG="$OUTPUT/client_tickets_client.log"

mkdir -p "$OUTPUT"
rm -f "$RECEIPT" "$SERVER_LOG" "$CLIENT_LOG"

fail() {
	echo "client_tickets.sh: $1"
	for f in "$SERVER_LOG" "$CLIENT_LOG"; do
		[ -e "$f" ] || continue
		echo "--- $f ---"
		cat "$f"
	done
	exit 1
}

export CLIENT_LOG

$UNIT_TEST_TLS -d "$CONFDIR" -D "$DICT_PATH" -n client_tickets -xx -P -t 2 \
	-e '$UNIT_TEST_TLS -d "$CONFDIR" -D "$DICT_PATH" -n client_tickets -xxx \
		-s "127.0.0.1:$PORT" > "$CLIENT_LOG" 2>&1' \
	> "$SERVER_LOG" 2>&1 || fail "unit_test_tls exited with an error"

if grep -qE "CAUGHT SIGNAL|ASSERT FAILED" "$SERVER_LOG" "$CLIENT_LOG"; then
	fail "a signal or a failed assertion appears in the logs"
fi

grep -q "version    : TLSv1.3" "$CLIENT_LOG" || fail "the connection did not use TLS 1.3"

grep -q "Connection is up and can carry application data" "$CLIENT_LOG" || \
	fail "the client did not bring the connection up"

tickets=$(grep -c "NewSessionTicket," "$CLIENT_LOG")
[ "$tickets" = "2" ] || fail "expected the client to receive 2 tickets, found $tickets"

takes=$(grep -c "Requested store" "$CLIENT_LOG")
releases=$(grep -c "Freeing session to store" "$CLIENT_LOG")

[ "$takes" = "2" ] || fail "expected the client to take 2 session references, found $takes"
[ "$releases" = "$takes" ] || \
	fail "the client took $takes session references, and released $releases"

grep -q "Replacing the session to store with a newer ticket" "$CLIENT_LOG" || \
	fail "the second ticket did not replace the first ticket"

count=$(grep -c "# store session" "$CLIENT_LOG")
[ "$count" = "1" ] || fail "expected one store session on the client, found $count"

touch "$RECEIPT"
exit 0
