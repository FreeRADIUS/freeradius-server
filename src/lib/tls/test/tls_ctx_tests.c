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

/** Tests for the SSL_CTX which fr_tls_ctx_alloc() makes
 *
 * These cover the parts of the context which do not depend on the transport: the CAs, the certificate chains,
 * and the handshake settings.  No connection is made.
 *
 * @file src/lib/tls/test/tls_ctx_tests.c
 *
 * @copyright 2026 Alister Winfield (alister@ticklers.org)
 */
#include <freeradius-devel/util/test/acutest_common_init.h>
#include <freeradius-devel/util/test/acutest_helpers.h>

#include <freeradius-devel/tls/base.h>

#include "tls_test_certs.h"

static tls_test_pki_t	pki;
static bool		pki_done = false;

/** Remove the certificates, and their files, when the process exits
 *
 */
static void ctx_pki_free(void)
{
	if (!pki_done) return;

	tls_test_pki_free(&pki);
	pki_done = false;
}

/** Make the certificates once per process
 *
 */
static void ctx_pki_init(void)
{
	if (pki_done) return;

	TEST_ASSERT(tls_test_pki_init(&pki));
	pki_done = true;
	atexit(ctx_pki_free);
}

/** Allocate a configuration with one chain, which presents `cert`
 *
 * The other values are the defaults which the configuration parser sets.
 */
static fr_tls_conf_t *ctx_conf_alloc(X509 *cert, EVP_PKEY *key, bool with_ca)
{
	fr_tls_conf_t		*conf;
	fr_tls_chain_conf_t	*chain;

	conf = talloc_zero(NULL, fr_tls_conf_t);
	TEST_ASSERT(conf != NULL);

	if (with_ca) conf->ca_file = pki.ca_file;
	conf->max_cert_list = 102400;
	conf->tls_min_version = (float) 1.2;
	conf->ecdh_curve = "prime256v1";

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

static fr_tls_conf_t *ctx_server_conf_alloc(void)
{
	ctx_pki_init();
	return ctx_conf_alloc(pki.server, pki.server_key, true);
}

/** Whether the verify store of a context accepts a certificate
 *
 */
static bool ctx_verify(SSL_CTX *ssl_ctx, X509 *cert)
{
	X509_STORE	*store;
	X509_STORE_CTX	*store_ctx;
	bool		ok;

	store = SSL_CTX_get_ex_data(ssl_ctx, FR_TLS_EX_CTX_INDEX_VERIFY_STORE);
	TEST_ASSERT(store != NULL);

	store_ctx = X509_STORE_CTX_new();
	TEST_ASSERT(store_ctx != NULL);
	TEST_ASSERT(X509_STORE_CTX_init(store_ctx, store, cert, NULL) == 1);

	ok = (X509_verify_cert(store_ctx) == 1);

	X509_STORE_CTX_free(store_ctx);
	return ok;
}

/** A server trusts client certificates from its CA, and presents its own chain
 *
 */
static void test_server_ctx(void)
{
	fr_tls_conf_t	*conf;
	SSL_CTX		*ssl_ctx;

	conf = ctx_server_conf_alloc();

	ssl_ctx = fr_tls_ctx_alloc(conf, false);
	TEST_ASSERT(ssl_ctx != NULL);

	TEST_CHECK(SSL_CTX_get_ex_data(ssl_ctx, FR_TLS_EX_INDEX_CONF) == conf);
	TEST_CHECK(SSL_CTX_get0_certificate(ssl_ctx) == pki.server);
	TEST_CHECK((SSL_CTX_get_mode(ssl_ctx) & SSL_MODE_NO_AUTO_CHAIN) != 0);

	/*
	 *	The store checks the purpose of the peer's certificate, and the peer is a client.
	 */
	TEST_CHECK(ctx_verify(ssl_ctx, pki.client));
	TEST_CHECK(!ctx_verify(ssl_ctx, pki.server));

	/*
	 *	The names of the CAs, which a server sends to its clients.
	 */
DIAG_OFF_OPTIONAL(used-but-marked-unused)	/* fix spurious warnings for sk macros */
	TEST_CHECK(sk_X509_NAME_num(SSL_CTX_get_client_CA_list(ssl_ctx)) == 1);
DIAG_ON_OPTIONAL(used-but-marked-unused)

	SSL_CTX_free(ssl_ctx);
	talloc_free(conf);
}

/** A client trusts server certificates from its CA, and needs no certificate of its own
 *
 */
static void test_client_ctx(void)
{
	fr_tls_conf_t	*conf;
	SSL_CTX		*ssl_ctx;

	ctx_pki_init();
	conf = ctx_conf_alloc(NULL, NULL, true);

	ssl_ctx = fr_tls_ctx_alloc(conf, true);
	TEST_ASSERT(ssl_ctx != NULL);

	TEST_CHECK(SSL_CTX_get0_certificate(ssl_ctx) == NULL);
	TEST_CHECK(ctx_verify(ssl_ctx, pki.server));
	TEST_CHECK(!ctx_verify(ssl_ctx, pki.client));

	SSL_CTX_free(ssl_ctx);
	talloc_free(conf);
}

/** The system CAs are used when there is no `ca_file` or `ca_path`, and only then
 *
 * OpenSSL finds the system CAs with SSL_CERT_FILE and SSL_CERT_DIR, so the test points them at its own CA.
 */
static void test_system_ca(void)
{
	fr_tls_conf_t	*conf;
	SSL_CTX		*ssl_ctx;
	EVP_PKEY	*other_key;
	X509		*other;
	char		other_file[128];

	ctx_pki_init();

	/*
	 *	A second CA, which issued none of the certificates.
	 */
	other_key = tls_test_key_alloc();
	TEST_ASSERT(other_key != NULL);
	other = tls_test_cert_alloc(other_key, "other CA", NULL, NULL, true, NULL, NULL, 1);
	TEST_ASSERT(other != NULL);
	snprintf(other_file, sizeof(other_file), "%s/other_ca.pem", pki.dir);
	TEST_ASSERT(tls_test_cert_write(other_file, other));

	TEST_ASSERT(setenv(X509_get_default_cert_file_env(), pki.ca_file, 1) == 0);
	TEST_ASSERT(setenv(X509_get_default_cert_dir_env(), "/nonexistent", 1) == 0);

	conf = ctx_conf_alloc(NULL, NULL, false);
	ssl_ctx = fr_tls_ctx_alloc(conf, true);
	TEST_ASSERT(ssl_ctx != NULL);
	TEST_CHECK(ctx_verify(ssl_ctx, pki.server));
	SSL_CTX_free(ssl_ctx);

	conf->ca_file = other_file;
	ssl_ctx = fr_tls_ctx_alloc(conf, true);
	TEST_ASSERT(ssl_ctx != NULL);
	TEST_CHECK(!ctx_verify(ssl_ctx, pki.server));
	SSL_CTX_free(ssl_ctx);

	(void) unsetenv(X509_get_default_cert_file_env());
	(void) unsetenv(X509_get_default_cert_dir_env());
	(void) unlink(other_file);

	talloc_free(conf);
	X509_free(other);
	EVP_PKEY_free(other_key);
}

/** A CA file which cannot be read is an error, not an empty trust store
 *
 */
static void test_bad_ca_file(void)
{
	fr_tls_conf_t *conf;

	conf = ctx_server_conf_alloc();
	conf->ca_file = "/nonexistent/ca.pem";

	TEST_CHECK(fr_tls_ctx_alloc(conf, false) == NULL);
	TEST_CHECK(fr_tls_ctx_alloc(conf, true) == NULL);

	talloc_free(conf);
}

/** An expired certificate in our own chain is refused when the chain is verified strictly
 *
 */
static void test_expired_chain(void)
{
	fr_tls_conf_t	*conf;
	SSL_CTX		*ssl_ctx;
	EVP_PKEY	*key;
	X509		*cert;

	ctx_pki_init();

	key = tls_test_key_alloc();
	TEST_ASSERT(key != NULL);
	cert = tls_test_cert_alloc(key, "expired", pki.ca, pki.ca_key, false, "IP:127.0.0.1", "serverAuth", -1);
	TEST_ASSERT(cert != NULL);

	conf = ctx_conf_alloc(cert, key, true);

	ssl_ctx = fr_tls_ctx_alloc(conf, false);
	TEST_CHECK(ssl_ctx != NULL);
	SSL_CTX_free(ssl_ctx);

	conf->chains[0]->verify_mode = FR_TLS_CHAIN_VERIFY_HARD;
	TEST_CHECK(fr_tls_ctx_alloc(conf, false) == NULL);

	talloc_free(conf);
	X509_free(cert);
	EVP_PKEY_free(key);
}

/** The groups, signature algorithms, and limits on the peer's certificates are set
 *
 */
static void test_handshake_settings(void)
{
	fr_tls_conf_t	*conf;
	SSL_CTX		*ssl_ctx;

	conf = ctx_server_conf_alloc();
	conf->max_cert_list = 50000;
	conf->verify_depth = 3;
	conf->group_list = "X25519:P-256";
	conf->signature_algorithms = "ECDSA+SHA256";

	ssl_ctx = fr_tls_ctx_alloc(conf, false);
	TEST_ASSERT(ssl_ctx != NULL);
	TEST_CHECK(SSL_CTX_get_max_cert_list(ssl_ctx) == 50000);
	TEST_CHECK(SSL_CTX_get_verify_depth(ssl_ctx) == 3);
	SSL_CTX_free(ssl_ctx);

	conf->group_list = "not-a-group";
	TEST_CHECK(fr_tls_ctx_alloc(conf, false) == NULL);

	conf->group_list = NULL;
	conf->signature_algorithms = "not-an-algorithm";
	TEST_CHECK(fr_tls_ctx_alloc(conf, false) == NULL);

	/*
	 *	An empty string is the same as not setting it.
	 */
	conf->signature_algorithms = "";
	ssl_ctx = fr_tls_ctx_alloc(conf, false);
	TEST_CHECK(ssl_ctx != NULL);
	SSL_CTX_free(ssl_ctx);

	talloc_free(conf);
}

/** A fixed TLS-PSK key takes the place of the certificates, but not of the handshake settings
 *
 */
static void test_psk(void)
{
#ifdef PSK_MAX_IDENTITY_LEN
	fr_tls_conf_t	*conf;
	SSL_CTX		*ssl_ctx;

	conf = ctx_server_conf_alloc();
	conf->psk.identity = "identity";
	conf->psk.key = talloc_memdup(conf, "0123456789abcdef", 16);
	conf->max_cert_list = 50000;
	conf->verify_depth = 3;

	/*
	 *	The CAs are not loaded, so it does not matter that the file is missing.
	 */
	conf->ca_file = "/nonexistent/ca.pem";

	ssl_ctx = fr_tls_ctx_alloc(conf, false);
	TEST_ASSERT(ssl_ctx != NULL);
	TEST_CHECK(SSL_CTX_get0_certificate(ssl_ctx) == NULL);
	TEST_CHECK(SSL_CTX_get_ex_data(ssl_ctx, FR_TLS_EX_CTX_INDEX_VERIFY_STORE) == NULL);
	TEST_CHECK(SSL_CTX_get_max_cert_list(ssl_ctx) == 50000);
	TEST_CHECK(SSL_CTX_get_verify_depth(ssl_ctx) == 3);
	SSL_CTX_free(ssl_ctx);

	conf->group_list = "not-a-group";
	TEST_CHECK(fr_tls_ctx_alloc(conf, false) == NULL);

	talloc_free(conf);
#else
	TEST_MSG("OpenSSL was built without PSK");
#endif
}

TEST_LIST = {
	{ "server_ctx",			test_server_ctx },
	{ "client_ctx",			test_client_ctx },
	{ "system_ca",			test_system_ca },
	{ "bad_ca_file",		test_bad_ca_file },
	{ "expired_chain",		test_expired_chain },
	{ "handshake_settings",		test_handshake_settings },
	{ "psk",			test_psk },
	TEST_TERMINATOR
};
