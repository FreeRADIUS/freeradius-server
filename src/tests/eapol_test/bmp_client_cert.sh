#!/bin/sh
#
#  Create a client certificate whose Common Name (CN) is a BMPString, for the
#  `tls-bmp-common-name` test.
#
#  A BMPString stores each character in 2 bytes.  The CN is the two characters
#  U+6164 and U+6D69, whose BMPString bytes are the ASCII text "admi".  The
#  server must decode the CN as the UTF-8 form of the two characters, and not
#  as "admi".  The script signs the certificate with the test certificate
#  authority (CA) in `raddb/certs/rsa`.
#
#  Usage: bmp_client_cert.sh <output directory>
#
#  The script writes `client.key` and `client.pem` into the output directory.
#
#  $Id$
#
set -e

OUT="$1"
CERTDIR=raddb/certs/rsa

mkdir -p "$OUT"

#
#  `string_mask = default` lets OpenSSL use a BMPString for characters which
#  a PrintableString cannot hold.  The CN is written as UTF-8 octets, so that
#  this script stays ASCII.
#
{
	echo "[req]"
	echo "distinguished_name = dn"
	echo "prompt = no"
	echo "string_mask = default"
	echo "utf8 = yes"
	echo "[dn]"
	printf 'CN = \346\205\244\346\265\251\n'
	echo "[client]"
	echo "basicConstraints = CA:FALSE"
	echo "extendedKeyUsage = clientAuth"
} > "$OUT/client.cnf"

openssl req -new -newkey rsa:2048 -nodes -keyout "$OUT/client.key" -out "$OUT/client.csr" \
	-config "$OUT/client.cnf" > "$OUT/openssl.log" 2>&1

openssl x509 -req -in "$OUT/client.csr" -CA "$CERTDIR/ca.pem" -CAkey "$CERTDIR/ca.key" \
	-passin pass:whatever -CAcreateserial -CAserial "$OUT/client.srl" -days 2 \
	-extfile "$OUT/client.cnf" -extensions client -out "$OUT/client.pem" >> "$OUT/openssl.log" 2>&1

#
#  Fail here, rather than in the EAP test, if OpenSSL did not use a BMPString.
#
openssl asn1parse -in "$OUT/client.pem" | grep -q BMPSTRING
