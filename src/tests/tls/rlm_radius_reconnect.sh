#!/bin/sh
#
#  Check that the radius module frees the connection request of a TLS
#  connection when the connection fails, and not only when radiusd exits.
#
#  The radius module runs the TLS handshake in a connection request.  The
#  bottom frame of the request belongs to the module.  The TLS connection
#  frame is above the frame of the module.  When the connection fails, the
#  module cancels the request, and the worker pops every frame of the request
#  and frees the request.  If the TLS connection frame were a top frame, the
#  interpreter would stop after popping the TLS connection frame.  The frame
#  of the module would then stay on the stack, and the worker would not free
#  the request until radiusd exits.  Each reconnection would then keep one
#  more request, TLS session, and TLS bio in memory.
#
#  unit_test_tls is the home server.  `-A` makes unit_test_tls reject the
#  handshake with a fatal TLS alert.  Because unit_test_tls rejects the
#  handshake, the connection fails while the TLS connection frame is on the
#  stack of the connection request, and while radiusd keeps running.
#
#  unit_test_tls runs radiusd as the command of `unit_test_tls -e`, once
#  unit_test_tls is listening.  radiusd.conf in this directory configures the
#  radius module, which is named `home`.  The module numbers its connection
#  requests from 0, so the connection requests are named "home TLS 0",
#  "home TLS 1", and so on.  `radiusd -s` runs radiusd with one thread, so the
#  first connection, which unit_test_tls accepts, has the request
#  "home TLS 0".  The module then reconnects, but unit_test_tls accepts only
#  one connection.
#
#  The command which unit_test_tls runs reads the output of radiusd through a
#  named pipe.  The command stops radiusd once radiusd has freed
#  "home TLS 0".  If radiusd does not free "home TLS 0" while running,
#  `radiusd -e 10` stops radiusd after 10 seconds.  radiusd then frees the
#  request only during shutdown, and the test fails.
#
#  Environment:
#    UNIT_TEST_TLS  command which runs unit_test_tls, possibly several words
#    RADIUSD        command which runs radiusd, possibly several words
#    OUTPUT         directory for the log files and the receipt file
#    CONFDIR        directory holding unit_test_tls.conf and radiusd.conf
#    CERTDIR        directory holding the test certificates
#    DICT_PATH      dictionary directory
#    PORT           port that unit_test_tls listens on, and that radiusd connects to
#
#  `make test.tls` sets every variable above and runs this script.  The recipe
#  is in src/tests/tls/all.mk.
#
#  $Id$
#

LOG="$OUTPUT/rlm_radius_reconnect_server.log"
RADIUSD_LOG="$OUTPUT/rlm_radius_reconnect_radiusd.log"
RECEIPT="$OUTPUT/rlm_radius_reconnect.receipt"
FIFO="$OUTPUT/rlm_radius_reconnect.fifo"
HELPER="$OUTPUT/rlm_radius_reconnect_radiusd.sh"

mkdir -p "$OUTPUT"
rm -f "$LOG" "$RADIUSD_LOG" "$RECEIPT" "$FIFO" "$HELPER"

fail() {
	echo "rlm_radius_reconnect.sh: $1"
	echo "--- $LOG ---"
	cat "$LOG"
	echo "--- $RADIUSD_LOG ---"
	cat "$RADIUSD_LOG"
	exit 1
}

if [ ! -r "$CERTDIR/client.pem" ]; then
	echo "rlm_radius_reconnect.sh: no client certificate in $CERTDIR, run 'make certs'"
	exit 1
fi

#
#  The script writes the command which unit_test_tls runs to `$HELPER`, so that
#  quoting does not have to survive both `-e` and `sh -c`.
#
#  radiusd writes to the named pipe, and the loop below reads the pipe.  The
#  loop keeps reading after the loop stops radiusd, so that the log holds the
#  output of the shutdown.  The read ends when radiusd closes the pipe.
#  radiusd also closes the pipe when radiusd fails to start.
#
cat > "$HELPER" <<'EOF'
mkfifo "$FIFO"

$RADIUSD -d "$CONFDIR" -D "$DICT_PATH" -msxxx -e 10 -l stdout > "$FIFO" 2>&1 &
pid=$!

while IFS= read -r line; do
	printf '%s\n' "$line" >> "$RADIUSD_LOG"

	case "$line" in
	*"(home TLS 0)  Request deinitialising"*)
		kill "$pid" 2> /dev/null
		;;
	esac
done < "$FIFO"

wait "$pid" 2> /dev/null
exit 0
EOF

#
#  radiusd.conf reads the path of the control socket from CONTROL_SOCKET.
#  rlm_radius.sh uses radiusd.conf too, and can run at the same time, so this
#  test uses a socket of its own.
#
CONTROL_SOCKET="$OUTPUT/rlm_radius_reconnect.sock"

export OUTPUT FIFO RADIUSD RADIUSD_LOG CONFDIR DICT_PATH PORT CONTROL_SOCKET

#
#  Because unit_test_tls rejects the connection on purpose, the exit status of
#  unit_test_tls does not show whether the test passed.  The checks below read
#  the log files.
#
$UNIT_TEST_TLS -d "$CONFDIR" -D "$DICT_PATH" -n unit_test_tls -xx -A \
	-e 'sh "$OUTPUT/rlm_radius_reconnect_radiusd.sh"' \
	> "$LOG" 2>&1

if grep -qE "CAUGHT SIGNAL|ASSERT FAILED" "$LOG" "$RADIUSD_LOG"; then
	fail "a signal or a failed assertion appears in a log file"
fi

grep -q "TLS connection failed" "$RADIUSD_LOG" || \
	fail "the radius module did not report the failed TLS connection"

#
#  The radius module must close the connection before radiusd starts to shut
#  down.  "Signalled to terminate" is the first line of the shutdown.
#
stop=$(grep -n -m1 "Signalled to terminate" "$RADIUSD_LOG" | cut -d: -f1)
[ -n "$stop" ] || fail "radiusd did not log the start of its shutdown"

closed=$(grep -n -m1 "home - Connection closed" "$RADIUSD_LOG" | cut -d: -f1)
[ -n "$closed" ] || fail "the radius module did not close the connection"
[ "$closed" -lt "$stop" ] || fail "the radius module closed the connection only during shutdown"

#
#  The worker must free the connection request after the connection closes,
#  and before the shutdown.
#
freed=$(grep -n -m1 "(home TLS 0)  Request deinitialising" "$RADIUSD_LOG" | cut -d: -f1)
[ -n "$freed" ] || fail "radiusd never freed the connection request"
[ "$freed" -gt "$closed" ] || fail "radiusd freed the connection request before the connection closed"
[ "$freed" -lt "$stop" ] || \
	fail "radiusd freed the connection request only during shutdown, each reconnection keeps one request in memory"

touch "$RECEIPT"
exit 0
