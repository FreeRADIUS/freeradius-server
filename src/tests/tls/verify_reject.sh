#!/bin/sh
#
#  Reject the client certificate in the `verify certificate` section, and
#  check that the client receives the `handshake_failure` alert from OpenSSL.
#
#  Our own code does not send the alert for a rejected certificate.  When the
#  `verify certificate` section rejects the certificate, fr_tls_verify_cert_cb()
#  in src/lib/tls/verify.c sets X509_V_ERR_APPLICATION_VERIFICATION, and
#  returns 0.  OpenSSL then fails the handshake, and maps
#  X509_V_ERR_APPLICATION_VERIFICATION to `handshake_failure`, alert 40.
#
#  The test runs unit_test_tls twice, once for each TLS version, because the
#  TLS version decides whether OpenSSL encrypts the alert:
#
#    1. Over TLS 1.2, the server verifies the client certificate before the
#       server writes a ChangeCipherSpec.  OpenSSL sends the alert in
#       plaintext.
#    2. Over TLS 1.3, the server verifies the client certificate after the
#       ServerHello.  OpenSSL sends the alert encrypted.
#
#  `-c 2` cannot run both connections in one unit_test_tls.  unit_test_tls
#  stops at the first connection which fails, and every connection here fails.
#
#  dtls_verify_reject.sh runs the same check over DTLS.
#
#  Environment:
#    UNIT_TEST_TLS  command that runs unit_test_tls, possibly several words
#    OUTPUT         directory for the log file and the receipt file
#    CONFDIR        directory holding verify_reject.conf
#    CERTDIR        directory holding the client certificate
#    DICT_PATH      dictionary directory
#    PORT           port unit_test_tls listens on
#
#  "make test.tls" sets every variable above and runs this script.  The recipe
#  is in src/tests/tls/all.mk.
#
#  $Id$
#

RECEIPT="$OUTPUT/verify_reject.receipt"

mkdir -p "$OUTPUT"
rm -f "$OUTPUT"/verify_reject_1[23].log "$OUTPUT"/verify_reject_1[23]_client.log "$RECEIPT"

#
#  Each run of unit_test_tls writes to its own log file, and each s_client
#  writes to its own client log file, so that each check reads the output of
#  one TLS version.
#
fail() {
	echo "verify_reject.sh: $1"
	echo "--- $LOG ---"
	cat "$LOG"
	echo "--- $CLIENT_LOG ---"
	cat "$CLIENT_LOG"
	exit 1
}

if [ ! -r "$CERTDIR/client.pem" ]; then
	echo "verify_reject.sh: no client certificate in $CERTDIR, run 'make certs'"
	exit 1
fi

for v in 2 3; do
	LOG="$OUTPUT/verify_reject_1$v.log"
	CLIENT_LOG="$OUTPUT/verify_reject_1${v}_client.log"
	export CLIENT_LOG v

	#
	#  s_client exits non-zero because the handshake failed, so the script
	#  ignores the exit status of s_client.
	#
	#  A TLS 1.3 client finishes the handshake when the client sends the client
	#  Finished message, which is before the server verifies the client
	#  certificate.  Without -ign_eof, s_client exits at the end of its input,
	#  before the alert arrives.  With -ign_eof, s_client keeps reading until
	#  the server closes the connection, so s_client reads the alert first.
	#
	$UNIT_TEST_TLS -d "$CONFDIR" -D "$DICT_PATH" -n verify_reject -xx \
		-e 'echo | openssl s_client -tls1_$v -ign_eof -connect "127.0.0.1:$PORT" \
			-cert "$CERTDIR/client.pem" \
			-key "$CERTDIR/client.key" -pass pass:whatever \
			-CAfile "$CERTDIR/ca.pem" > "$CLIENT_LOG" 2>&1' \
		> "$LOG" 2>&1

	#
	#  The client has to have used the TLS version under test.  Without the
	#  version check, a server which refused TLS 1.3 would pass the TLS 1.3
	#  run.
	#
	grep -q "TLSv1\.$v" "$CLIENT_LOG" || \
		fail "the client did not use TLS 1.$v"

	#
	#  The `verify certificate` section has to have rejected the certificate.
	#
	grep -q "Certificate validation failed" "$LOG" || \
		fail "the verify certificate section did not reject the certificate over TLS 1.$v"

	#
	#  OpenSSL has to have sent `handshake_failure`, and the client has to
	#  have received `handshake_failure`.  Over TLS 1.3 the client receives
	#  the alert encrypted, so the client check also says that the client
	#  could decrypt the alert.
	#
	grep -q "Sending client fatal TLS alert (40)" "$LOG" || \
		fail "OpenSSL did not send handshake_failure over TLS 1.$v"

	grep -q "alert handshake failure" "$CLIENT_LOG" || \
		fail "the client did not receive handshake_failure over TLS 1.$v"

	if grep -q "TLS handshake completed" "$LOG"; then
		fail "the handshake completed over TLS 1.$v, so the rejected certificate did not stop the handshake"
	fi
done

touch "$RECEIPT"
exit 0
