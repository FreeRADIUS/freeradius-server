#pragma once
/*
 *   This library is free software; you can redistribute it and/or
 *   modify it under the terms of the GNU Lesser General Public
 *   License as published by the Free Software Foundation; either
 *   version 2.1 of the License, or (at your option) any later version.
 *
 *   This library is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 *   Lesser General Public License for more details.
 *
 *   You should have received a copy of the GNU Lesser General Public
 *   License along with this library; if not, write to the Free Software
 *   Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

/** Throwaway keys and certificates for TLS tests
 *
 * This file has no tests in it.  It makes the certificates which the tests
 * use: a CA, and a server and a client certificate which the CA issued, plus
 * any other certificate a test needs, such as an expired one.  They are made
 * when the tests run, so that there are no certificate files in the tree to
 * expire, and no dependency on raddb/certs having been built.
 *
 * Everything here is static, and the header is included by one test
 * program at a time.
 *
 * @file src/lib/tls/test/tls_test_certs.h
 *
 * @copyright 2026 Alister Winfield (alister@ticklers.org)
 */
#include <freeradius-devel/tls/openssl_user_macros.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <stdbool.h>
#include <stdio.h>

/** Make an EC P-256 key
 *
 * @return a new key, or NULL on failure.
 */
static inline EVP_PKEY *tls_test_key_alloc(void)
{
	return EVP_EC_gen("P-256");
}

/** Add one X509v3 extension, in the syntax of openssl.cnf
 */
static inline bool tls_test_cert_ext_add(X509 *cert, X509 *issuer, int nid, char const *value)
{
	X509V3_CTX	v3ctx = { 0 };	/* no config database, which is what X509V3_set_ctx_nodb() does */
	X509_EXTENSION	*ext;
	bool		ok;

	X509V3_set_ctx(&v3ctx, issuer, cert, NULL, NULL, 0);

	ext = X509V3_EXT_conf_nid(NULL, &v3ctx, nid, value);
	if (!ext) return false;

	ok = (X509_add_ext(cert, ext, -1) == 1);
	X509_EXTENSION_free(ext);

	return ok;
}

/** Make a certificate
 *
 * @param[in] key		the subject's key.
 * @param[in] cn		the subject's common name.
 * @param[in] issuer		the issuing CA's certificate, or NULL for a self-signed certificate.
 * @param[in] issuer_key	the issuing CA's key, or NULL for a self-signed certificate.
 * @param[in] ca		whether the certificate is a CA.
 * @param[in] san		subjectAltName, e.g. "IP:127.0.0.1,DNS:localhost", or NULL for none.
 * @param[in] eku		extendedKeyUsage, e.g. "serverAuth", or NULL for none.
 * @param[in] days		how long the certificate is valid for.  Negative for one which
 *				expired that many days ago.
 * @return a new certificate, or NULL on failure.
 */
static inline X509 *tls_test_cert_alloc(EVP_PKEY *key, char const *cn,
					X509 *issuer, EVP_PKEY *issuer_key,
					bool ca, char const *san, char const *eku, int days)
{
	static long	serial = 1;
	X509		*cert;
	X509_NAME	*name;

	cert = X509_new();
	if (!cert) return NULL;

	if (X509_set_version(cert, X509_VERSION_3) != 1) goto error;
	if (ASN1_INTEGER_set(X509_get_serialNumber(cert), serial++) != 1) goto error;

	if (days >= 0) {
		if (!X509_gmtime_adj(X509_getm_notBefore(cert), -60)) goto error;
		if (!X509_gmtime_adj(X509_getm_notAfter(cert), (long) days * 86400)) goto error;
	} else {
		if (!X509_gmtime_adj(X509_getm_notBefore(cert), ((long) days - 1) * 86400)) goto error;
		if (!X509_gmtime_adj(X509_getm_notAfter(cert), (long) days * 86400)) goto error;
	}

	name = X509_NAME_new();
	if (!name) goto error;
	if ((X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (unsigned char const *) cn, -1, -1, 0) != 1) ||
	    (X509_set_subject_name(cert, name) != 1) ||
	    (X509_set_issuer_name(cert, issuer ? X509_get_subject_name(issuer) : name) != 1)) {
		X509_NAME_free(name);
		goto error;
	}
	X509_NAME_free(name);

	if (X509_set_pubkey(cert, key) != 1) goto error;

	if (!issuer) issuer = cert;

	if (ca) {
		if (!tls_test_cert_ext_add(cert, issuer, NID_basic_constraints, "critical,CA:TRUE")) goto error;
		if (!tls_test_cert_ext_add(cert, issuer, NID_key_usage, "critical,keyCertSign,cRLSign")) goto error;
	} else {
		if (!tls_test_cert_ext_add(cert, issuer, NID_basic_constraints, "critical,CA:FALSE")) goto error;
		if (!tls_test_cert_ext_add(cert, issuer, NID_key_usage, "critical,digitalSignature")) goto error;
	}
	if (!tls_test_cert_ext_add(cert, issuer, NID_subject_key_identifier, "hash")) goto error;
	if ((issuer != cert) && !tls_test_cert_ext_add(cert, issuer, NID_authority_key_identifier, "keyid")) goto error;
	if (san && !tls_test_cert_ext_add(cert, issuer, NID_subject_alt_name, san)) goto error;
	if (eku && !tls_test_cert_ext_add(cert, issuer, NID_ext_key_usage, eku)) goto error;

	if (X509_sign(cert, issuer_key ? issuer_key : key, EVP_sha256()) <= 0) goto error;

	return cert;

error:
	X509_free(cert);
	return NULL;
}

/** Write a certificate to a PEM file
 *
 * @return true on success.
 */
static inline bool tls_test_cert_write(char const *path, X509 *cert)
{
	FILE	*fp;
	bool	ok;

	fp = fopen(path, "w");
	if (!fp) return false;

	ok = (PEM_write_X509(fp, cert) == 1);
	if (fclose(fp) != 0) ok = false;

	return ok;
}

/** A CA, with a server and a client certificate which it issued
 *
 */
typedef struct {
	char		dir[64];		//!< Temporary directory holding ca.pem.
	char		ca_file[96];		//!< The CA certificate, in PEM.

	EVP_PKEY	*ca_key;
	X509		*ca;

	EVP_PKEY	*server_key;
	X509		*server;		//!< CN=server, SAN IP:127.0.0.1 and DNS:localhost, serverAuth.

	EVP_PKEY	*client_key;
	X509		*client;		//!< CN=client, clientAuth.
} tls_test_pki_t;

/** Make a CA, a server certificate and a client certificate, and write the CA to a file
 *
 * @return true on success.
 */
static inline bool tls_test_pki_init(tls_test_pki_t *pki)
{
	memset(pki, 0, sizeof(*pki));

	strlcpy(pki->dir, "/tmp/fr_tls_test.XXXXXX", sizeof(pki->dir));
	if (!mkdtemp(pki->dir)) return false;
	snprintf(pki->ca_file, sizeof(pki->ca_file), "%s/ca.pem", pki->dir);

	if (!(pki->ca_key = tls_test_key_alloc())) return false;
	if (!(pki->ca = tls_test_cert_alloc(pki->ca_key, "test CA", NULL, NULL, true, NULL, NULL, 1))) return false;
	if (!tls_test_cert_write(pki->ca_file, pki->ca)) return false;

	if (!(pki->server_key = tls_test_key_alloc())) return false;
	if (!(pki->server = tls_test_cert_alloc(pki->server_key, "server", pki->ca, pki->ca_key, false,
						"IP:127.0.0.1,DNS:localhost", "serverAuth", 1))) return false;

	if (!(pki->client_key = tls_test_key_alloc())) return false;
	if (!(pki->client = tls_test_cert_alloc(pki->client_key, "client", pki->ca, pki->ca_key, false,
						NULL, "clientAuth", 1))) return false;

	return true;
}

/** Free everything which tls_test_pki_init() made, and remove its files
 *
 */
static inline void tls_test_pki_free(tls_test_pki_t *pki)
{
	if (pki->ca_file[0]) (void) unlink(pki->ca_file);
	if (pki->dir[0]) (void) rmdir(pki->dir);

	X509_free(pki->ca);
	EVP_PKEY_free(pki->ca_key);
	X509_free(pki->server);
	EVP_PKEY_free(pki->server_key);
	X509_free(pki->client);
	EVP_PKEY_free(pki->client_key);

	memset(pki, 0, sizeof(*pki));
}
