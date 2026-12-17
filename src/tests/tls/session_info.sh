#!/bin/sh
#
#  Check the attributes which the server adds to the session-state list after
#  the TLS handshake: TLS-Session-Version, TLS-Session-Cipher-Suite,
#  TLS-Session-Key-Exchange-Group, and TLS-Session-Peer-Signature-Scheme.
#
#  Every connection has a version and a cipher suite.  A connection does not
#  always have a group or a signature scheme.  For example, the client does
#  not sign the handshake of a resumed session.  A resumed session gets the
#  session-state list of the old session back, so the server must not store the
#  group and the signature scheme in the session.
#
#  Each run makes two connections, and the second connection resumes the
#  session of the first connection.
#
#  OpenSSL 3.2 added the function which returns the group, and OpenSSL 3.5
#  added the function which returns the signature scheme.  With an older
#  OpenSSL, the two attributes do not exist, and the test expects an empty value.
#
#  Environment:
#    UNIT_TEST_TLS  command that runs unit_test_tls, possibly several words
#    OUTPUT         directory for the log files and the receipt files
#    CONFDIR        directory holding session_info.conf
#    DICT_PATH      dictionary directory
#    PORT           port unit_test_tls listens on
#
#  "make test.tls" sets every variable above and runs this script.  The recipe
#  is in src/tests/tls/all.mk.
#
#  $Id$
#

RECEIPT="$OUTPUT/session_info.receipt"

mkdir -p "$OUTPUT"
rm -f "$RECEIPT" "$OUTPUT"/session_info_*.log

fail() {
	echo "$1"
	for f in "$OUTPUT"/session_info_*.log; do
		[ -e "$f" ] || continue
		echo "--- $f ---"
		cat "$f"
	done
	exit 1
}

#
#  Print the version of OpenSSL from a server log, as the major version times
#  100, plus the minor version.
#
openssl_version() {
	sed -n 's/^.* := "*openssl \([0-9]*\)\.\([0-9]*\)\..*$/\1 \2/p' "$1" | \
		awk 'NR == 1 { print $1 * 100 + $2 }'
}

#
#  check <log> <name> <first> <second>
#
#  Check the value in each of the two connections.  The debug output also has
#  each string before the server expands the string, and sed skips that string
#  because of the '%'.
#
check() {
	found=$(sed -n "s/^.* := $2 \[\([^]%]*\)\]\$/[\1]/p" "$1" | tr -d '\n')
	[ "$found" = "[$3][$4]" ] || fail "$NAME: expected $2 [$3][$4], found $found"
}

#
#  run <name> <group> <first scheme> <second scheme>
#
#  VERSION and CIPHER are the version and the cipher suite of both connections.
#
run() {
	NAME="$1"
	group="$2"
	first="$3"
	second="$4"

	SERVER_LOG="$OUTPUT/session_info_${NAME}_server.log"
	CLIENT_LOG="$OUTPUT/session_info_${NAME}_client.log"
	SERVER_RECEIPT="$OUTPUT/session_info_${NAME}_server.receipt"
	CLIENT_RECEIPT="$OUTPUT/session_info_${NAME}_client.receipt"

	rm -f "$SERVER_RECEIPT" "$CLIENT_RECEIPT"

	export CACHE_MODE CLIENT_CERT TLS_MAX CIPHER_LIST GROUPS_LIST CLIENT_LOG CLIENT_RECEIPT

	$UNIT_TEST_TLS -d "$CONFDIR" -D "$DICT_PATH" -n session_info -xx -c 2 -P \
		-r "$SERVER_RECEIPT" \
		-e '$UNIT_TEST_TLS -d "$CONFDIR" -D "$DICT_PATH" -n session_info -xx -c 2 \
			-s "127.0.0.1:$PORT" -r "$CLIENT_RECEIPT" > "$CLIENT_LOG" 2>&1' \
		> "$SERVER_LOG" 2>&1

	[ -e "$SERVER_RECEIPT" ] || fail "$NAME: server did not create $SERVER_RECEIPT"
	[ -e "$CLIENT_RECEIPT" ] || fail "$NAME: client did not create $CLIENT_RECEIPT"

	count=$(grep -c "resumed    : yes" "$SERVER_LOG")
	[ "$count" = "1" ] || fail "$NAME: expected one resumed session, found $count"

	OPENSSL=$(openssl_version "$SERVER_LOG")
	[ -n "$OPENSSL" ] || fail "$NAME: could not find the version of OpenSSL in $SERVER_LOG"

	[ "$OPENSSL" -ge 302 ] || group=""
	[ "$OPENSSL" -ge 305 ] || first=""
	[ "$OPENSSL" -ge 305 ] || second=""

	check "$SERVER_LOG" version "$VERSION" "$VERSION"
	check "$SERVER_LOG" cipher "$CIPHER" "$CIPHER"
	check "$SERVER_LOG" group "$group" "$group"
	check "$SERVER_LOG" scheme "$first" "$second"
}

CIPHER_LIST="DEFAULT"
GROUPS_LIST="prime256v1"
TLS_MAX="1.3"
VERSION="TLS 1.3"
CIPHER="TLS_AES_256_GCM_SHA384"

#
#  The client signs the first handshake, and does not sign the second.
#
CLIENT_CERT="yes"
CACHE_MODE="stateful"
run stateful secp256r1 rsa_pss_rsae_sha256 ""

CACHE_MODE="stateless"
run stateless secp256r1 rsa_pss_rsae_sha256 ""

#
#  Without a client certificate, the client does not sign any handshake.
#
CLIENT_CERT="no"
run no_cert secp256r1 "" ""

#
#  RSA key exchange does not use a group.
#
CACHE_MODE="stateful"
TLS_MAX="1.2"
VERSION="TLS 1.2"
CIPHER_LIST="AES256-GCM-SHA384"
CIPHER="AES256-GCM-SHA384"
run rsa "" "" ""

#
#  The reason for the attributes is to see whether a client uses a
#  post-quantum key exchange.  OpenSSL 3.5 added ML-KEM.
#
if [ "$OPENSSL" -ge 305 ]; then
	CIPHER_LIST="DEFAULT"
	TLS_MAX="1.3"
	VERSION="TLS 1.3"
	CIPHER="TLS_AES_256_GCM_SHA384"
	GROUPS_LIST="X25519MLKEM768"
	run mlkem X25519MLKEM768 "" ""
fi

#
#  The test writes out the receipt itself, so that if a crash causes an
#  early exit the error is flagged by the make framework.
#
touch "$RECEIPT"
exit 0
