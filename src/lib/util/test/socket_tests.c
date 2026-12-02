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

/** Tests for socket address compares
 *
 * @file src/lib/util/test/socket_tests.c
 *
 * @copyright 2026 Network RADIUS SAS (legal@networkradius.com)
 */
#include "acutest_common_init.h"
#include "acutest_helpers.h"

#include <freeradius-devel/util/socket.h>

static void socket_inet_init(fr_socket_t *sock, int af, char const *src, uint16_t src_port,
			     char const *dst, uint16_t dst_port)
{
	*sock = (fr_socket_t) {
		.af = af,
		.type = SOCK_DGRAM,
		.fd = -1,
	};

	TEST_CHECK(fr_inet_pton(&sock->inet.src_ipaddr, src, -1, AF_UNSPEC, false, false) == 0);
	TEST_CHECK(fr_inet_pton(&sock->inet.dst_ipaddr, dst, -1, AF_UNSPEC, false, false) == 0);
	sock->inet.src_port = src_port;
	sock->inet.dst_port = dst_port;
}

/*
 *	Two copies of one address are equal.
 */
static void test_socket_cmp_inet_equal(void)
{
	fr_socket_t a, b;

	TEST_CASE("IPv4 copies are equal");
	socket_inet_init(&a, AF_INET, "192.0.2.1", 1000, "192.0.2.2", 1812);
	b = a;
	TEST_CHECK(fr_socket_cmp(&a, &b) == CMP_EQ);

	TEST_CASE("IPv6 copies are equal");
	socket_inet_init(&a, AF_INET6, "2001:db8::1", 1000, "2001:db8::2", 1812);
	b = a;
	TEST_CHECK(fr_socket_cmp(&a, &b) == CMP_EQ);
}

/*
 *	Each field of the inet variant changes the result.
 */
static void test_socket_cmp_inet_fields(void)
{
	fr_socket_t a, b;

	socket_inet_init(&a, AF_INET, "192.0.2.1", 1000, "192.0.2.2", 1812);

	TEST_CASE("src_port");
	b = a;
	b.inet.src_port = 1001;
	TEST_CHECK(fr_socket_cmp(&a, &b) == CMP_LT);
	TEST_CHECK(fr_socket_cmp(&b, &a) == CMP_GT);

	TEST_CASE("dst_port");
	b = a;
	b.inet.dst_port = 1813;
	TEST_CHECK(fr_socket_cmp(&a, &b) == CMP_LT);
	TEST_CHECK(fr_socket_cmp(&b, &a) == CMP_GT);

	TEST_CASE("ifindex");
	b = a;
	b.inet.ifindex = 2;
	TEST_CHECK(fr_socket_cmp(&a, &b) == CMP_LT);
	TEST_CHECK(fr_socket_cmp(&b, &a) == CMP_GT);

	TEST_CASE("src_ipaddr");
	b = a;
	TEST_CHECK(fr_inet_pton(&b.inet.src_ipaddr, "192.0.2.9", -1, AF_UNSPEC, false, false) == 0);
	TEST_CHECK(fr_socket_cmp(&a, &b) == CMP_LT);
	TEST_CHECK(fr_socket_cmp(&b, &a) == CMP_GT);

	TEST_CASE("dst_ipaddr");
	b = a;
	TEST_CHECK(fr_inet_pton(&b.inet.dst_ipaddr, "192.0.2.9", -1, AF_UNSPEC, false, false) == 0);
	TEST_CHECK(fr_socket_cmp(&a, &b) == CMP_LT);
	TEST_CHECK(fr_socket_cmp(&b, &a) == CMP_GT);

	TEST_CASE("ports are compared before addresses");
	b = a;
	b.inet.src_port = 999;
	TEST_CHECK(fr_inet_pton(&b.inet.src_ipaddr, "192.0.2.9", -1, AF_UNSPEC, false, false) == 0);
	TEST_CHECK(fr_socket_cmp(&a, &b) == CMP_GT);
}

/*
 *	The compare ignores fd and type.
 */
static void test_socket_cmp_inet_ignored(void)
{
	fr_socket_t a, b;

	socket_inet_init(&a, AF_INET, "192.0.2.1", 1000, "192.0.2.2", 1812);

	TEST_CASE("fd is not compared");
	b = a;
	b.fd = 7;
	TEST_CHECK(fr_socket_cmp(&a, &b) == CMP_EQ);

	TEST_CASE("type is not compared");
	b = a;
	b.type = SOCK_STREAM;
	TEST_CHECK(fr_socket_cmp(&a, &b) == CMP_EQ);
}

/*
 *	The string variants compare the string contents, not the pointers.  Each string is in its own
 *	buffer, so that equal strings have different pointers.
 */
static void test_socket_cmp_strings(void)
{
	fr_socket_t	a, b;
	char		path_a1[] = "/var/run/a";
	char		path_a2[] = "/var/run/a";
	char		path_b[] = "/var/run/b";

	TEST_CASE("unix paths");
	a = (fr_socket_t) { .af = AF_LOCAL, .unix.path = path_a1 };
	b = (fr_socket_t) { .af = AF_LOCAL, .unix.path = path_a2 };
	TEST_CHECK(fr_socket_cmp(&a, &b) == CMP_EQ);
	b.unix.path = path_b;
	TEST_CHECK(fr_socket_cmp(&a, &b) == CMP_LT);
	TEST_CHECK(fr_socket_cmp(&b, &a) == CMP_GT);

	TEST_CASE("file paths");
	a = (fr_socket_t) { .af = AF_FR_FILENAME, .file.path = path_a1 };
	b = (fr_socket_t) { .af = AF_FR_FILENAME, .file.path = path_a2 };
	TEST_CHECK(fr_socket_cmp(&a, &b) == CMP_EQ);
	b.file.path = path_b;
	TEST_CHECK(fr_socket_cmp(&a, &b) == CMP_LT);
	TEST_CHECK(fr_socket_cmp(&b, &a) == CMP_GT);

	TEST_CASE("virtual servers");
	a = (fr_socket_t) { .af = AF_FR_VIRTUAL_SERVER, .virtual.server = path_a1 };
	b = (fr_socket_t) { .af = AF_FR_VIRTUAL_SERVER, .virtual.server = path_a2 };
	TEST_CHECK(fr_socket_cmp(&a, &b) == CMP_EQ);
	b.virtual.server = path_b;
	TEST_CHECK(fr_socket_cmp(&a, &b) == CMP_LT);
	TEST_CHECK(fr_socket_cmp(&b, &a) == CMP_GT);
}

/*
 *	Sockets with different address families are never equal, and the order follows `af`.
 */
static void test_socket_cmp_af(void)
{
	fr_socket_t	v4, v6, local, file;
	char		path[] = "/var/run/a";

	socket_inet_init(&v4, AF_INET, "192.0.2.1", 1000, "192.0.2.2", 1812);
	socket_inet_init(&v6, AF_INET6, "2001:db8::1", 1000, "2001:db8::2", 1812);
	local = (fr_socket_t) { .af = AF_LOCAL, .unix.path = path };
	file = (fr_socket_t) { .af = AF_FR_FILENAME, .file.path = path };

	TEST_CASE("AF_INET and AF_INET6");
	TEST_CHECK(fr_socket_cmp(&v4, &v6) == CMP(AF_INET, AF_INET6));
	TEST_CHECK(fr_socket_cmp(&v6, &v4) == CMP(AF_INET6, AF_INET));

	TEST_CASE("AF_INET and AF_LOCAL");
	TEST_CHECK(fr_socket_cmp(&v4, &local) == CMP(AF_INET, AF_LOCAL));
	TEST_CHECK(fr_socket_cmp(&local, &v4) == CMP(AF_LOCAL, AF_INET));

	TEST_CASE("same string, different address family");
	TEST_CHECK(fr_socket_cmp(&local, &file) == CMP(AF_LOCAL, AF_FR_FILENAME));
	TEST_CHECK(fr_socket_cmp(&file, &local) == CMP(AF_FR_FILENAME, AF_LOCAL));
}

TEST_LIST = {
	{ "socket_cmp_inet_equal",	test_socket_cmp_inet_equal },
	{ "socket_cmp_inet_fields",	test_socket_cmp_inet_fields },
	{ "socket_cmp_inet_ignored",	test_socket_cmp_inet_ignored },
	{ "socket_cmp_strings",		test_socket_cmp_strings },
	{ "socket_cmp_af",		test_socket_cmp_af },
	TEST_TERMINATOR
};
