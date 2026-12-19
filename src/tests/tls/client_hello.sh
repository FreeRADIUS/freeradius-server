#!/bin/sh
#
#  Check that `client_hello_parse = yes` works for a request which has no
#  parent, and that the server does not store TLS-Client-Hello in the session.
#
#  The request which unit_test_tls uses for a connection has no parent.  The
#  request of a RADIUS/TLS connection also has no parent.  The attributes then
#  go into the session-state list of the request.  The server stores the session-state
#  list in the session, and a resumed session gets the stored list back.  A
#  resumed session must still have only one TLS-Client-Hello, from the
#  ClientHello of the new connection.
#
#  The test runs twice, with stateful and with stateless resumption.  Each run
#  makes two connections, and the second connection resumes the session.
#
#  Environment:
#    UNIT_TEST_TLS  command that runs unit_test_tls, possibly several words
#    OUTPUT         directory for the log files and the receipt files
#    CONFDIR        directory holding client_hello.conf
#    DICT_PATH      dictionary directory
#    PORT           port unit_test_tls listens on
#
#  "make test.tls" sets every variable above and runs this script.  The recipe
#  is in src/tests/tls/all.mk.
#
#  $Id$
#

RECEIPT="$OUTPUT/client_hello.receipt"

mkdir -p "$OUTPUT"
rm -f "$RECEIPT"

fail() {
	echo "$1"
	for f in "$OUTPUT"/client_hello_*.log; do
		[ -e "$f" ] || continue
		echo "--- $f ---"
		cat "$f"
	done
	exit 1
}

run() {
	CACHE_MODE="$1"

	SERVER_LOG="$OUTPUT/client_hello_${CACHE_MODE}_server.log"
	CLIENT_LOG="$OUTPUT/client_hello_${CACHE_MODE}_client.log"
	SERVER_RECEIPT="$OUTPUT/client_hello_${CACHE_MODE}_server.receipt"
	CLIENT_RECEIPT="$OUTPUT/client_hello_${CACHE_MODE}_client.receipt"

	rm -f "$SERVER_LOG" "$CLIENT_LOG" "$SERVER_RECEIPT" "$CLIENT_RECEIPT"

	export CACHE_MODE GROUPS_LIST SIGALGS_LIST CLIENT_LOG CLIENT_RECEIPT

	$UNIT_TEST_TLS -d "$CONFDIR" -D "$DICT_PATH" -n client_hello -xx -c 2 -P \
		-r "$SERVER_RECEIPT" \
		-e '$UNIT_TEST_TLS -d "$CONFDIR" -D "$DICT_PATH" -n client_hello -xx -c 2 \
			-s "127.0.0.1:$PORT" -r "$CLIENT_RECEIPT" > "$CLIENT_LOG" 2>&1' \
		> "$SERVER_LOG" 2>&1

	[ -e "$SERVER_RECEIPT" ] || fail "$CACHE_MODE: server did not create $SERVER_RECEIPT"
	[ -e "$CLIENT_RECEIPT" ] || fail "$CACHE_MODE: client did not create $CLIENT_RECEIPT"

	count=$(grep -c "resumed    : yes" "$SERVER_LOG")
	[ "$count" = "1" ] || fail "$CACHE_MODE: expected one resumed session, found $count"

	#
	#  Each connection has exactly one TLS-Client-Hello.  The debug
	#  output also has the string before the server expands the string, and
	#  the pattern does not match that string.
	#
	count=$(grep -c 'client hello count 1$' "$SERVER_LOG")
	[ "$count" = "2" ] || fail "$CACHE_MODE: expected one TLS-Client-Hello in each of two connections, found $count"

	#
	#  The client sends `supported_versions` with TLS 1.3 and TLS 1.2.  The
	#  legacy version of the ClientHello is also TLS 1.2, and must not be in
	#  the list a second time.
	#
	count=$(grep -c 'client hello versions TLS1\.3TLS1\.2$' "$SERVER_LOG")
	[ "$count" = "2" ] || fail "$CACHE_MODE: expected versions TLS1.3TLS1.2 in each of two connections, found $count"

	#
	#  The server prints the signature algorithms separated by spaces, and
	#  prints each algorithm by the name in the dictionary.  The server
	#  prints an algorithm without a name as a decimal number.  The test
	#  fails on a number, because a number means that the dictionary does
	#  not have a name for an algorithm which the client offers.  The debug
	#  output also has the string before the server expands the string, and
	#  the patterns do not match that string.
	#
	count=$(grep -c 'client hello signatures [a-z]' "$SERVER_LOG")
	[ "$count" = "2" ] || fail "$CACHE_MODE: expected the signature algorithms of each of two connections, found $count"

	if grep -Eq 'client hello signatures( [^ %]+)* [0-9]+( |$)' "$SERVER_LOG"; then
		fail "$CACHE_MODE: the server printed a signature algorithm as a number, and not as a name"
	fi
}

GROUPS_LIST="prime256v1"
SIGALGS_LIST=""
run stateful
run stateless

#
#  OpenSSL 3.5 added ML-KEM and ML-DSA.  The client offers three ML-KEM groups
#  and three ML-DSA signature algorithms.  The server must print the names of
#  the groups and of the signature algorithms, and not the numbers.
#
#  The OpenSSL configuration file of the system can remove ML-DSA from the
#  defaults of OpenSSL.  For example, on the rocky9 build image, the client
#  offers no ML-DSA by default.  Because of that, the client sets the signature
#  algorithms, and does not use the defaults.  Because the server certificate
#  is an RSA certificate, the list includes the RSA algorithms.
#
OPENSSL=$(sed -n 's/^.* := "*openssl \([0-9]*\)\.\([0-9]*\)\..*$/\1 \2/p' "$SERVER_LOG" | \
	awk 'NR == 1 { print $1 * 100 + $2 }')
[ -n "$OPENSSL" ] || fail "could not find the version of OpenSSL in $SERVER_LOG"

if [ "$OPENSSL" -ge 305 ]; then
	GROUPS_LIST="X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:prime256v1"
	SIGALGS_LIST="mldsa44:mldsa65:mldsa87:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512"
	run stateless

	count=$(grep -c 'client hello groups X25519MLKEM768SecP256r1MLKEM768SecP384r1MLKEM1024secp256r1$' "$SERVER_LOG")
	[ "$count" = "2" ] || fail "expected the names of the ML-KEM groups in each of two connections, found $count"

	for name in mldsa44 mldsa65 mldsa87; do
		count=$(grep -c "client hello signatures [^%]*$name" "$SERVER_LOG")
		[ "$count" = "2" ] || fail "expected $name in each of two connections, found $count"
	done
fi

#
#  The test writes out the receipt itself, so that if a crash causes an
#  early exit the error is flagged by the make framework.
#
touch "$RECEIPT"
exit 0
