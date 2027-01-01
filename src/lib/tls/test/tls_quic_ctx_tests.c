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

/** Tests for the SSL_CTX which QUIC transports use, and for the OpenSSL QUIC version checks
 *
 * fr_tls_ctx_alloc_quic() is only built when WITH_TLS_QUIC is defined, which needs
 * OpenSSL 4.0 or later.  OpenSSL 3.5 has a QUIC server, but a server also needs
 * SSL_get_peer_addr() to find the client's address, and that arrived in 4.0.  With
 * an older OpenSSL, only the version check is tested.
 *
 * @file src/lib/tls/test/tls_quic_ctx_tests.c
 *
 * @copyright 2026 Alister Winfield (alister@ticklers.org)
 */
#include <freeradius-devel/util/test/acutest_common_init.h>
#include <freeradius-devel/util/test/acutest_helpers.h>

#include <freeradius-devel/tls/base.h>
#include <freeradius-devel/tls/version.h>

#include "tls_test_certs.h"

/*
 *	Version numbers, in the 0xMNN00PP0 layout of OpenSSL 3 and later.
 */
#define V(_major, _minor, _patch) ((uint32_t) (((_major) << 28) | ((_minor) << 20) | ((_patch) << 4)))

/** The versions which keep finished QUIC streams are reported, and the fixed ones are not
 *
 */
static void test_quic_stream_leak_versions(void)
{
	char const *range;

	/*
	 *	Before 4.0.  RADIUS/QUIC can't be built with these, and they are not reported.
	 */
	TEST_CHECK(fr_openssl_quic_stream_leak(V(3, 5, 0)) == NULL);
	TEST_CHECK(fr_openssl_quic_stream_leak(V(3, 6, 99)) == NULL);

	/*
	 *	4.0.0 - 4.0.3 are affected, 4.0.4 is fixed.
	 */
	range = fr_openssl_quic_stream_leak(V(4, 0, 0));
	TEST_CHECK(range != NULL);
	TEST_CHECK(range && (strcmp(range, "4.0.0 - 4.0.3") == 0));
	TEST_MSG("range = %s", range ? range : "NULL");

	TEST_CHECK(fr_openssl_quic_stream_leak(V(4, 0, 3)) != NULL);
	TEST_CHECK(fr_openssl_quic_stream_leak(V(4, 0, 3) | 0x0f) != NULL);	/* status bits */
	TEST_CHECK(fr_openssl_quic_stream_leak(V(4, 0, 4)) == NULL);
	TEST_CHECK(fr_openssl_quic_stream_leak(V(4, 0, 10)) == NULL);

	/*
	 *	4.1.0 is affected, 4.1.1 is fixed.
	 */
	range = fr_openssl_quic_stream_leak(V(4, 1, 0));
	TEST_CHECK(range != NULL);
	TEST_CHECK(range && (strcmp(range, "4.1.0 - 4.1.0") == 0));
	TEST_MSG("range = %s", range ? range : "NULL");

	TEST_CHECK(fr_openssl_quic_stream_leak(V(4, 1, 1)) == NULL);
	TEST_CHECK(fr_openssl_quic_stream_leak(V(4, 2, 0)) == NULL);
	TEST_CHECK(fr_openssl_quic_stream_leak(V(5, 0, 0)) == NULL);
}

#ifdef WITH_TLS_QUIC
static tls_test_pki_t	pki;
static bool		pki_done = false;

/** Remove the certificates, and their files, when the process exits
 *
 */
static void quic_pki_free(void)
{
	if (!pki_done) return;

	tls_test_pki_free(&pki);
	pki_done = false;
}

/** Make the certificates once per process
 *
 * The test binary usually runs every test in one process (--no-exec), so this
 * keeps the run fast.  Run with exec, each test makes its own.
 */
static void quic_pki_init(void)
{
	if (pki_done) return;

	TEST_ASSERT(tls_test_pki_init(&pki));
	pki_done = true;
	atexit(quic_pki_free);
}

/** Allocate a configuration with one chain, which presents `cert`
 *
 */
static fr_tls_conf_t *quic_conf_alloc(TALLOC_CTX *ctx, X509 *cert, EVP_PKEY *key, bool with_ca)
{
	fr_tls_conf_t		*conf;
	fr_tls_chain_conf_t	*chain;

	quic_pki_init();

	conf = talloc_zero(ctx, fr_tls_conf_t);
	TEST_ASSERT(conf != NULL);

	if (with_ca) conf->ca_file = pki.ca_file;

	/*
	 *	The default which the configuration parser sets.  Zero would make every handshake fail.
	 */
	conf->max_cert_list = 102400;

	if (cert) {
		chain = talloc_zero(conf, fr_tls_chain_conf_t);
		chain->certificate_file = "test certificate";
		chain->private_key_file = "test key";
		chain->verify_mode = FR_TLS_CHAIN_VERIFY_NONE;
		chain->leaf = cert;
		chain->private_key = key;

		conf->chains = talloc_array(conf, fr_tls_chain_conf_t *, 1);
		conf->chains[0] = chain;
	}

	return conf;
}

static fr_tls_conf_t *quic_server_conf_alloc(TALLOC_CTX *ctx)
{
	quic_pki_init();
	return quic_conf_alloc(ctx, pki.server, pki.server_key, true);
}

/** A server with a CA and a chain gets a context with the settings QUIC needs
 *
 */
static void test_server_ctx(void)
{
	fr_tls_conf_t	*conf;
	SSL_CTX		*ssl_ctx;

	quic_pki_init();
	conf = quic_server_conf_alloc(NULL);

	ssl_ctx = fr_tls_ctx_alloc_quic(conf, false);
	TEST_ASSERT(ssl_ctx != NULL);

	/*
	 *	There is no check of the protocol version.  A QUIC SSL_CTX always
	 *	reports 0 for its minimum and maximum, as QUIC itself only does
	 *	TLS 1.3.
	 */
	TEST_CHECK((SSL_CTX_get_options(ssl_ctx) & SSL_OP_NO_TICKET) != 0);
	TEST_CHECK(SSL_CTX_get_session_cache_mode(ssl_ctx) == SSL_SESS_CACHE_OFF);
	TEST_CHECK(SSL_CTX_get_verify_mode(ssl_ctx) == (SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT));
	TEST_CHECK(SSL_CTX_get0_certificate(ssl_ctx) == pki.server);
	TEST_CHECK(SSL_CTX_get_max_cert_list(ssl_ctx) == 102400);
	TEST_CHECK(SSL_CTX_get_ex_data(ssl_ctx, FR_TLS_EX_INDEX_CONF) == conf);
	TEST_CHECK(SSL_CTX_get_ex_data(ssl_ctx, FR_TLS_EX_CTX_INDEX_VERIFY_STORE) != NULL);
DIAG_OFF_OPTIONAL(used-but-marked-unused)	/* fix spurious warnings for sk macros */
	TEST_CHECK(sk_X509_NAME_num(SSL_CTX_get_client_CA_list(ssl_ctx)) == 1);
DIAG_ON_OPTIONAL(used-but-marked-unused)

	SSL_CTX_free(ssl_ctx);
	talloc_free(conf);
}

/** A server must be given the CAs which it verifies client certificates with
 *
 * Falling back to the system CAs would accept a client certificate from any
 * public CA.
 */
static void test_server_requires_ca(void)
{
	fr_tls_conf_t *conf;

	quic_pki_init();
	conf = quic_conf_alloc(NULL, pki.server, pki.server_key, false);

	TEST_CHECK(fr_tls_ctx_alloc_quic(conf, false) == NULL);

	talloc_free(conf);
}

/** A server must have a certificate to present
 *
 */
static void test_server_requires_chain(void)
{
	fr_tls_conf_t *conf;

	quic_pki_init();
	conf = quic_conf_alloc(NULL, NULL, NULL, true);

	TEST_CHECK(fr_tls_ctx_alloc_quic(conf, false) == NULL);

	talloc_free(conf);
}

/** A CA file which cannot be read is an error, not an empty trust store
 *
 */
static void test_bad_ca_file(void)
{
	fr_tls_conf_t *conf;

	quic_pki_init();
	conf = quic_server_conf_alloc(NULL);
	conf->ca_file = "/nonexistent/ca.pem";

	TEST_CHECK(fr_tls_ctx_alloc_quic(conf, false) == NULL);
	TEST_CHECK(fr_tls_ctx_alloc_quic(conf, true) == NULL);

	talloc_free(conf);
}

/** QUIC is TLS 1.3 only, so a lower maximum is a configuration error
 *
 */
static void test_tls_max_version(void)
{
	fr_tls_conf_t	*conf;
	SSL_CTX		*ssl_ctx;

	quic_pki_init();
	conf = quic_server_conf_alloc(NULL);

	conf->tls_max_version = (float) 1.2;
	TEST_CHECK(fr_tls_ctx_alloc_quic(conf, false) == NULL);
	TEST_CHECK(fr_tls_ctx_alloc_quic(conf, true) == NULL);

	conf->tls_max_version = (float) 1.3;
	ssl_ctx = fr_tls_ctx_alloc_quic(conf, false);
	TEST_CHECK(ssl_ctx != NULL);
	SSL_CTX_free(ssl_ctx);

	talloc_free(conf);
}

/** TLS-PSK is not supported with QUIC
 *
 */
static void test_psk_rejected(void)
{
#ifdef PSK_MAX_IDENTITY_LEN
	fr_tls_conf_t *conf;

	quic_pki_init();
	conf = quic_server_conf_alloc(NULL);
	conf->psk.identity = "identity";

	TEST_CHECK(fr_tls_ctx_alloc_quic(conf, false) == NULL);
	TEST_CHECK(fr_tls_ctx_alloc_quic(conf, true) == NULL);

	conf->psk.identity = NULL;
	conf->load_psk = true;
	TEST_CHECK(fr_tls_ctx_alloc_quic(conf, false) == NULL);

	talloc_free(conf);
#else
	TEST_MSG("OpenSSL was built without PSK");
#endif
}

/** Cipher suites and groups which OpenSSL does not know are errors
 *
 */
static void test_bad_cipher_suites_and_groups(void)
{
	fr_tls_conf_t	*conf;
	SSL_CTX		*ssl_ctx;

	quic_pki_init();
	conf = quic_server_conf_alloc(NULL);

	conf->cipher_suites = "NOT_A_CIPHER_SUITE";
	TEST_CHECK(fr_tls_ctx_alloc_quic(conf, false) == NULL);

	conf->cipher_suites = "TLS_AES_128_GCM_SHA256";
	ssl_ctx = fr_tls_ctx_alloc_quic(conf, false);
	TEST_CHECK(ssl_ctx != NULL);
	SSL_CTX_free(ssl_ctx);

	conf->group_list = "not-a-group";
	TEST_CHECK(fr_tls_ctx_alloc_quic(conf, false) == NULL);

	conf->group_list = "X25519:P-256";
	ssl_ctx = fr_tls_ctx_alloc_quic(conf, false);
	TEST_CHECK(ssl_ctx != NULL);
	SSL_CTX_free(ssl_ctx);

	talloc_free(conf);
}

/** An expired server certificate is refused when the chain is verified strictly
 *
 */
static void test_expired_chain(void)
{
	fr_tls_conf_t	*conf;
	EVP_PKEY	*key;
	X509		*cert;

	quic_pki_init();

	key = tls_test_key_alloc();
	TEST_ASSERT(key != NULL);
	cert = tls_test_cert_alloc(key, "expired", pki.ca, pki.ca_key, false, "IP:127.0.0.1", "serverAuth", -1);
	TEST_ASSERT(cert != NULL);

	conf = quic_conf_alloc(NULL, cert, key, true);
	conf->chains[0]->verify_mode = FR_TLS_CHAIN_VERIFY_HARD;

	TEST_CHECK(fr_tls_ctx_alloc_quic(conf, false) == NULL);

	talloc_free(conf);
	X509_free(cert);
	EVP_PKEY_free(key);
}

/** A client needs no certificate of its own, and always verifies the server
 *
 * Without a ca_file or ca_path, the client verifies the server with the system CAs.
 */
static void test_client_ctx(void)
{
	fr_tls_conf_t	*conf;
	SSL_CTX		*ssl_ctx;

	quic_pki_init();

	/*
	 *	No CA, so the system CAs, and no client certificate.  The peer is still verified.
	 */
	conf = quic_conf_alloc(NULL, NULL, NULL, false);
	ssl_ctx = fr_tls_ctx_alloc_quic(conf, true);
	TEST_ASSERT(ssl_ctx != NULL);

	TEST_CHECK((SSL_CTX_get_options(ssl_ctx) & SSL_OP_NO_TICKET) != 0);
	TEST_CHECK(SSL_CTX_get_session_cache_mode(ssl_ctx) == SSL_SESS_CACHE_OFF);
	TEST_CHECK(SSL_CTX_get_verify_mode(ssl_ctx) == SSL_VERIFY_PEER);
	TEST_CHECK(SSL_CTX_get0_certificate(ssl_ctx) == NULL);

	SSL_CTX_free(ssl_ctx);
	talloc_free(conf);

	/*
	 *	A CA and a client certificate.
	 */
	conf = quic_conf_alloc(NULL, pki.client, pki.client_key, true);
	ssl_ctx = fr_tls_ctx_alloc_quic(conf, true);
	TEST_ASSERT(ssl_ctx != NULL);

	TEST_CHECK(SSL_CTX_get_verify_mode(ssl_ctx) == SSL_VERIFY_PEER);
	TEST_CHECK(SSL_CTX_get0_certificate(ssl_ctx) == pki.client);

	SSL_CTX_free(ssl_ctx);
	talloc_free(conf);
}

/** Each context holds its own reference to the certificate
 *
 * The chain configuration owns the certificate, and every SSL_CTX made from it
 * takes a reference of its own.  So two contexts can be made from one
 * configuration, and freeing one leaves the other's certificate in place.
 */
static void test_ctx_reuse(void)
{
	fr_tls_conf_t	*conf;
	SSL_CTX		*a, *b;

	quic_pki_init();
	conf = quic_server_conf_alloc(NULL);

	a = fr_tls_ctx_alloc_quic(conf, false);
	b = fr_tls_ctx_alloc_quic(conf, false);
	TEST_CHECK(a != NULL);
	TEST_CHECK(b != NULL);

	SSL_CTX_free(a);
	TEST_CHECK(b && (SSL_CTX_get0_certificate(b) == pki.server));
	SSL_CTX_free(b);

	talloc_free(conf);
}

#endif

TEST_LIST = {
	{ "quic_stream_leak_versions",		test_quic_stream_leak_versions },
#ifdef WITH_TLS_QUIC
	{ "server_ctx",				test_server_ctx },
	{ "server_requires_ca",			test_server_requires_ca },
	{ "server_requires_chain",		test_server_requires_chain },
	{ "bad_ca_file",			test_bad_ca_file },
	{ "tls_max_version",			test_tls_max_version },
	{ "psk_rejected",			test_psk_rejected },
	{ "bad_cipher_suites_and_groups",	test_bad_cipher_suites_and_groups },
	{ "expired_chain",			test_expired_chain },
	{ "client_ctx",				test_client_ctx },
	{ "ctx_reuse",				test_ctx_reuse },
#endif
	TEST_TERMINATOR
};
