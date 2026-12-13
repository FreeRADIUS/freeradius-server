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

/** Tests for the RADIUS bio verify callbacks
 *
 * The verify callbacks are fr_radius_bio_verify() for stream sockets, and
 * fr_radius_bio_verify_datagram() for datagram sockets.  The tests call
 * the callbacks directly, and the stream callback also through a memory bio.
 *
 * The tests also call fr_radius_bio_decode() and fr_radius_bio_encode(), which need the
 * RADIUS dictionary.  test_init() loads the dictionaries from `share/dictionary` before any
 * test runs, and exits when the load fails.  Run the tests from the top of the source tree.
 * The dictionary code loads the RADIUS library, so FR_LIBRARY_PATH has to name the
 * directory of the built libraries:
 *
 *	FR_LIBRARY_PATH=build/lib/local/.libs/ ./build/bin/local/radius_bio_tests
 *
 * @file src/protocols/radius/tests/radius_bio_tests.c
 *
 * @copyright 2026 Network RADIUS SAS (legal@networkradius.com)
 */

#define TEST_GLOBAL_INIT test_init()
#define TEST_GLOBAL_FINI test_fini()
static void test_init(void);
static void test_fini(void);

#include <freeradius-devel/util/test/acutest_common_init.h>
#include <freeradius-devel/util/test/acutest_helpers.h>

#include <freeradius-devel/util/conf.h>
#include <freeradius-devel/util/dict.h>

#include <freeradius-devel/bio/bio_priv.h>
#include <freeradius-devel/bio/mem.h>
#include <freeradius-devel/bio/pipe.h>
#include <freeradius-devel/radius/bio.h>

#include <freeradius-devel/server/cf_parse.h>
#include <freeradius-devel/server/cf_util.h>

#define MESSAGE_AUTHENTICATOR	80

#define TEST_SECRET		"testing123"

static TALLOC_CTX		*autofree;
static fr_dict_t		*internal_dict;
static fr_dict_attr_t const	*attr_packet_type;
static fr_dict_attr_t const	*attr_user_name;

/** Load the dictionaries, and initialise the RADIUS library
 *
 *  acutest runs test_init() and test_fini() once, in the process which runs the tests.  By default,
 *  acutest runs each test in a forked child, which exits without calling test_fini().  Only
 *  test_fini() frees the dictionaries: the RADIUS library first, then the internal dictionary, then
 *  `autofree`.
 */
static void test_init(void)
{
	fr_dict_t const *dict_radius;

	autofree = talloc_init_const("radius_bio_tests");
	if (!autofree) {
	error:
		fr_perror("radius_bio_tests");
		fr_exit_now(EXIT_FAILURE);
	}

	if (fr_check_lib_magic(RADIUSD_MAGIC_NUMBER) < 0) goto error;

	if (!fr_dict_global_ctx_init(autofree, false, "share/dictionary")) goto error;

	if (fr_dict_internal_afrom_file(&internal_dict, FR_DICTIONARY_INTERNAL_DIR, __FILE__) < 0) goto error;

	if (fr_radius_global_init() < 0) goto error;

	if (fr_radius_bio_global_init() < 0) goto error;

	dict_radius = fr_dict_by_protocol_name("radius");
	if (!dict_radius) goto error;

	attr_packet_type = fr_dict_attr_by_name(NULL, fr_dict_root(dict_radius), "Packet-Type");
	attr_user_name = fr_dict_attr_by_name(NULL, fr_dict_root(dict_radius), "User-Name");
	if (!attr_packet_type || !attr_user_name) goto error;
}

/** Release the RADIUS library and the internal dictionary before the dictionary context is freed
 */
static void test_fini(void)
{
	fr_radius_bio_global_free();
	fr_radius_global_free();
	fr_dict_free(&internal_dict, __FILE__);
	talloc_free(autofree);
}

#define MAX_PACKET_SIZE		4096

static int	cb_noop(fr_bio_t *bio)		{ (void) bio; return 0; }
static void	cb_noop_void(fr_bio_t *bio)	{ (void) bio; }

static fr_bio_cb_funcs_t test_cb = {
	.read_resume	= cb_noop,
	.write_resume	= cb_noop,
	.read_blocked	= cb_noop,
	.write_blocked	= cb_noop,
	.eof		= cb_noop_void,
};

/** Make a verify context which allows Access-Request and Access-Accept.
 */
static fr_radius_ctx_t test_ctx(void)
{
	return (fr_radius_ctx_t) {
		.max_attributes = 200,
		.max_packet_size = MAX_PACKET_SIZE,
		.allowed = {
			[FR_RADIUS_CODE_ACCESS_REQUEST] = true,
			[FR_RADIUS_CODE_ACCESS_ACCEPT] = true,
		},
	};
}

/** Build a packet with a header, and the given attributes.
 *
 * @param[out] out	where to write the packet.
 * @param[in] code	of the packet.
 * @param[in] attrs	to copy after the header, which may be NULL.
 * @param[in] attrs_len	length of the attributes.
 * @return the length of the packet.
 */
static size_t make_packet(uint8_t *out, uint8_t code, uint8_t const *attrs, size_t attrs_len)
{
	size_t len = RADIUS_HEADER_LENGTH + attrs_len;

	memset(out, 0, len);
	out[0] = code;
	out[1] = 1;
	out[2] = len >> 8;
	out[3] = len & 0xff;

	if (attrs_len) memcpy(out + RADIUS_HEADER_LENGTH, attrs, attrs_len);

	return len;
}

/** Make a packet whose attributes are a User-Name of "ab".
 */
static size_t make_valid(uint8_t *out, uint8_t code)
{
	static uint8_t const user_name[] = { 1, 4, 'a', 'b' };

	return make_packet(out, code, user_name, sizeof(user_name));
}

/** Call the stream verify callback on a buffer holding in_buffer bytes.
 */
static fr_bio_verify_action_t stream_verify(fr_radius_ctx_t *ctx, uint8_t const *buf, size_t in_buffer,
					    size_t *size_out)
{
	fr_bio_t	dummy = {};
	size_t		size = in_buffer;
	fr_bio_verify_action_t action;

	action = fr_radius_bio_verify(&dummy, ctx, NULL, buf, &size);
	if (size_out) *size_out = size;

	return action;
}

/** Call the datagram verify callback on a buffer holding in_buffer bytes.
 */
static fr_bio_verify_action_t datagram_verify(fr_radius_ctx_t *ctx, uint8_t const *buf, size_t in_buffer,
					      size_t *size_out)
{
	fr_bio_t	dummy = {};
	size_t		size = in_buffer;
	fr_bio_verify_action_t action;

	action = fr_radius_bio_verify_datagram(&dummy, ctx, NULL, buf, &size);
	if (size_out) *size_out = size;

	return action;
}

/*
 *	Stream sockets, calling the callback directly.
 */

/** A buffer which holds less than a header asks for the header.
 */
static void test_stream_short_buffer(void)
{
	fr_radius_ctx_t	ctx = test_ctx();
	uint8_t			buf[MAX_PACKET_SIZE];
	size_t			size;
	size_t			in_buffer;

	(void) make_valid(buf, FR_RADIUS_CODE_ACCESS_REQUEST);

	/*
	 *	3 is less than the length field, 4 is the length field alone, and 19 is one byte short of a
	 *	header.  None of them is an error, as TCP can split a packet anywhere.
	 */
	for (in_buffer = 0; in_buffer < RADIUS_HEADER_LENGTH; in_buffer++) {
		TEST_CASE("less than a header");
		TEST_MSG("in_buffer = %zu", in_buffer);
		TEST_CHECK(stream_verify(&ctx, buf, in_buffer, &size) == FR_BIO_VERIFY_WANT_MORE);
		TEST_CHECK_LEN(size, RADIUS_HEADER_LENGTH);
	}
}

/** A complete packet is returned, and only that packet.
 */
static void test_stream_one_packet(void)
{
	fr_radius_ctx_t	ctx = test_ctx();
	uint8_t			buf[MAX_PACKET_SIZE];
	size_t			len, size;

	len = make_valid(buf, FR_RADIUS_CODE_ACCESS_REQUEST);

	TEST_CASE("exactly one packet");
	TEST_CHECK(stream_verify(&ctx, buf, len, &size) == FR_BIO_VERIFY_OK);
	TEST_CHECK_LEN(size, len);

	TEST_CASE("one packet, and the start of another");
	(void) make_valid(buf + len, FR_RADIUS_CODE_ACCESS_ACCEPT);
	TEST_CHECK(stream_verify(&ctx, buf, len + 7, &size) == FR_BIO_VERIFY_OK);
	TEST_CHECK_LEN(size, len);

	TEST_CASE("two packets");
	TEST_CHECK(stream_verify(&ctx, buf, len * 2, &size) == FR_BIO_VERIFY_OK);
	TEST_CHECK_LEN(size, len);
}

/** A packet which is not all in the buffer asks for the rest of the packet.
 */
static void test_stream_partial_packet(void)
{
	fr_radius_ctx_t	ctx = test_ctx();
	uint8_t			buf[MAX_PACKET_SIZE];
	size_t			len, size;

	len = make_valid(buf, FR_RADIUS_CODE_ACCESS_REQUEST);

	TEST_CASE("the header, and no attributes");
	TEST_CHECK(stream_verify(&ctx, buf, RADIUS_HEADER_LENGTH, &size) == FR_BIO_VERIFY_WANT_MORE);
	TEST_CHECK_LEN(size, len);

	TEST_CASE("all but the last byte");
	TEST_CHECK(stream_verify(&ctx, buf, len - 1, &size) == FR_BIO_VERIFY_WANT_MORE);
	TEST_CHECK_LEN(size, len);
}

/** A packet with a code which the module does not know is skipped, and the packets after it are kept.
 */
static void test_stream_unknown_code(void)
{
	fr_radius_ctx_t	ctx = test_ctx();
	uint8_t			buf[MAX_PACKET_SIZE];
	size_t			len, size;
	uint8_t			code;

	len = make_valid(buf, 0);
	(void) make_valid(buf + len, FR_RADIUS_CODE_ACCESS_ACCEPT);

	/*
	 *	Code 0 is invalid, FR_RADIUS_CODE_MAX is the first code which is too large, and 255 is the
	 *	largest value.
	 */
	for (code = 0; ; code = (code == 0) ? FR_RADIUS_CODE_MAX : 255) {
		TEST_CASE("unknown code, followed by a valid packet");
		TEST_MSG("code = %u", code);
		buf[0] = code;
		TEST_CHECK(stream_verify(&ctx, buf, len * 2, &size) == FR_BIO_VERIFY_DISCARD);
		TEST_CHECK_LEN(size, len);

		if (code == 255) break;
	}
}

/** A packet with a code which is known, but not allowed, is skipped.
 */
static void test_stream_not_allowed(void)
{
	fr_radius_ctx_t	ctx = test_ctx();
	uint8_t			buf[MAX_PACKET_SIZE];
	size_t			len, size;

	len = make_valid(buf, FR_RADIUS_CODE_ACCOUNTING_RESPONSE);
	(void) make_valid(buf + len, FR_RADIUS_CODE_ACCESS_ACCEPT);

	TEST_CHECK(stream_verify(&ctx, buf, len * 2, &size) == FR_BIO_VERIFY_DISCARD);
	TEST_CHECK_LEN(size, len);
}

/** A packet with more attributes than the limit is skipped, and the packets after it are kept.
 */
static void test_stream_too_many_attributes(void)
{
	fr_radius_ctx_t	ctx = test_ctx();
	uint8_t			buf[MAX_PACKET_SIZE];
	uint8_t const		attrs[] = { 1, 3, 'a', 1, 3, 'b', 1, 3, 'c' };
	size_t			len, size;

	ctx.max_attributes = 2;

	len = make_packet(buf, FR_RADIUS_CODE_ACCESS_REQUEST, attrs, sizeof(attrs));
	(void) make_valid(buf + len, FR_RADIUS_CODE_ACCESS_ACCEPT);

	TEST_CASE("three attributes, limit of two");
	TEST_CHECK(stream_verify(&ctx, buf, len * 2, &size) == FR_BIO_VERIFY_DISCARD);
	TEST_CHECK_LEN(size, len);

	TEST_CASE("two attributes, limit of two");
	len = make_packet(buf, FR_RADIUS_CODE_ACCESS_REQUEST, attrs, 6);
	TEST_CHECK(stream_verify(&ctx, buf, len, &size) == FR_BIO_VERIFY_OK);
	TEST_CHECK_LEN(size, len);

	TEST_CASE("three attributes, limit of zero means no limit");
	ctx.max_attributes = 0;
	len = make_packet(buf, FR_RADIUS_CODE_ACCESS_REQUEST, attrs, sizeof(attrs));
	TEST_CHECK(stream_verify(&ctx, buf, len, &size) == FR_BIO_VERIFY_OK);
	TEST_CHECK_LEN(size, len);
}

/** Errors which leave the stream without a known start of the next packet close the connection.
 */
static void test_stream_fatal(void)
{
	fr_radius_ctx_t	ctx = test_ctx();
	uint8_t			buf[MAX_PACKET_SIZE];
	size_t			len, size;
	uint8_t const		*attrs;

	struct {
		char const	*name;
		uint8_t const	*attrs;
		size_t		len;
	} const			*p, bad[] = {
#define BAD(_name, ...) { _name, (uint8_t const[]) { __VA_ARGS__ }, sizeof((uint8_t const[]) { __VA_ARGS__ }) }
		BAD("attribute number zero", 0, 3, 'a'),
		BAD("attribute length of zero", 1, 0, 'a'),
		BAD("attribute length of one", 1, 1, 'a'),
		BAD("attribute runs past the packet", 1, 9, 'a'),
		BAD("a single byte after the attributes", 1, 3, 'a', 1),
		BAD("Message-Authenticator is too short", MESSAGE_AUTHENTICATOR, 10, 0, 0, 0, 0, 0, 0, 0, 0),
		BAD("two Message-Authenticators",
		    MESSAGE_AUTHENTICATOR, 18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		    MESSAGE_AUTHENTICATOR, 18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
#undef BAD
	};

	for (p = bad; p < (bad + NUM_ELEMENTS(bad)); p++) {
		len = make_packet(buf, FR_RADIUS_CODE_ACCESS_REQUEST, p->attrs, p->len);

		TEST_CASE(p->name);
		TEST_CHECK(stream_verify(&ctx, buf, len, &size) == FR_BIO_VERIFY_ERROR_CLOSE);
	}

	TEST_CASE("length field is less than a header");
	len = make_valid(buf, FR_RADIUS_CODE_ACCESS_REQUEST);
	buf[2] = 0;
	buf[3] = RADIUS_HEADER_LENGTH - 1;
	TEST_CHECK(stream_verify(&ctx, buf, len, &size) == FR_BIO_VERIFY_ERROR_CLOSE);

	TEST_CASE("Message-Authenticator is required, and missing");
	ctx.require_message_authenticator = true;
	len = make_valid(buf, FR_RADIUS_CODE_ACCESS_ACCEPT);
	TEST_CHECK(stream_verify(&ctx, buf, len, &size) == FR_BIO_VERIFY_ERROR_CLOSE);

	TEST_CASE("Message-Authenticator is required, and present");
	attrs = (uint8_t const[]) { MESSAGE_AUTHENTICATOR, 18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
	len = make_packet(buf, FR_RADIUS_CODE_ACCESS_ACCEPT, attrs, 18);
	TEST_CHECK(stream_verify(&ctx, buf, len, &size) == FR_BIO_VERIFY_OK);
	TEST_CHECK_LEN(size, len);
}

/** A packet which is larger than the module allows closes the connection, even when only the header has arrived.
 */
static void test_stream_too_large(void)
{
	fr_radius_ctx_t	ctx = test_ctx();
	uint8_t			buf[MAX_PACKET_SIZE];
	uint8_t			attrs[200];
	size_t			len, size, i;

	ctx.max_packet_size = 64;

	for (i = 0; i < sizeof(attrs); i += 4) {
		attrs[i] = 1;
		attrs[i + 1] = 4;
		attrs[i + 2] = 'a';
		attrs[i + 3] = 'b';
	}

	len = make_packet(buf, FR_RADIUS_CODE_ACCESS_REQUEST, attrs, sizeof(attrs));
	TEST_CHECK(len > ctx.max_packet_size);

	TEST_CASE("only the header of a large packet");
	TEST_CHECK(stream_verify(&ctx, buf, RADIUS_HEADER_LENGTH, &size) == FR_BIO_VERIFY_ERROR_CLOSE);

	TEST_CASE("all of a large packet");
	TEST_CHECK(stream_verify(&ctx, buf, len, &size) == FR_BIO_VERIFY_ERROR_CLOSE);

	TEST_CASE("a packet of exactly the maximum");
	len = make_packet(buf, FR_RADIUS_CODE_ACCESS_REQUEST, attrs, ctx.max_packet_size - RADIUS_HEADER_LENGTH);
	TEST_CHECK_LEN(len, ctx.max_packet_size);
	TEST_CHECK(stream_verify(&ctx, buf, len, &size) == FR_BIO_VERIFY_OK);
	TEST_CHECK_LEN(size, len);
}

/*
 *	Datagram sockets, calling the callback directly.
 */

/** A datagram holds one packet, and trailing bytes are padding.
 */
static void test_datagram_one_packet(void)
{
	fr_radius_ctx_t	ctx = test_ctx();
	uint8_t			buf[MAX_PACKET_SIZE];
	size_t			len, size;

	len = make_valid(buf, FR_RADIUS_CODE_ACCESS_REQUEST);

	TEST_CASE("exactly one packet");
	TEST_CHECK(datagram_verify(&ctx, buf, len, &size) == FR_BIO_VERIFY_OK);
	TEST_CHECK_LEN(size, len);

	TEST_CASE("padding after the packet is not part of the packet");
	memset(buf + len, 0xff, 9);
	TEST_CHECK(datagram_verify(&ctx, buf, len + 9, &size) == FR_BIO_VERIFY_OK);
	TEST_CHECK_LEN(size, len);
}

/** A datagram which is not a good packet is discarded, and never closes the socket.
 */
static void test_datagram_discard(void)
{
	fr_radius_ctx_t	ctx = test_ctx();
	uint8_t			buf[MAX_PACKET_SIZE];
	uint8_t const		attrs[] = { 1, 3, 'a', 1, 3, 'b', 1, 3, 'c' };
	size_t			len, size;

	len = make_valid(buf, FR_RADIUS_CODE_ACCESS_REQUEST);

	TEST_CASE("less than a header");
	TEST_CHECK(datagram_verify(&ctx, buf, RADIUS_HEADER_LENGTH - 1, &size) == FR_BIO_VERIFY_DISCARD);

	TEST_CASE("the length field is larger than the datagram");
	TEST_CHECK(datagram_verify(&ctx, buf, len - 1, &size) == FR_BIO_VERIFY_DISCARD);

	TEST_CASE("the length field is less than a header");
	buf[2] = 0;
	buf[3] = RADIUS_HEADER_LENGTH - 1;
	TEST_CHECK(datagram_verify(&ctx, buf, len, &size) == FR_BIO_VERIFY_DISCARD);

	TEST_CASE("unknown code");
	len = make_valid(buf, 0);
	TEST_CHECK(datagram_verify(&ctx, buf, len, &size) == FR_BIO_VERIFY_DISCARD);
	len = make_valid(buf, FR_RADIUS_CODE_MAX);
	TEST_CHECK(datagram_verify(&ctx, buf, len, &size) == FR_BIO_VERIFY_DISCARD);

	TEST_CASE("code which is not allowed");
	len = make_valid(buf, FR_RADIUS_CODE_ACCOUNTING_RESPONSE);
	TEST_CHECK(datagram_verify(&ctx, buf, len, &size) == FR_BIO_VERIFY_DISCARD);

	TEST_CASE("bad attribute");
	len = make_packet(buf, FR_RADIUS_CODE_ACCESS_REQUEST, (uint8_t const[]) { 1, 9, 'a' }, 3);
	TEST_CHECK(datagram_verify(&ctx, buf, len, &size) == FR_BIO_VERIFY_DISCARD);

	TEST_CASE("Message-Authenticator is too short");
	len = make_packet(buf, FR_RADIUS_CODE_ACCESS_REQUEST,
			  (uint8_t const[]) { MESSAGE_AUTHENTICATOR, 3, 0 }, 3);
	TEST_CHECK(datagram_verify(&ctx, buf, len, &size) == FR_BIO_VERIFY_DISCARD);

	TEST_CASE("Message-Authenticator is required, and missing");
	ctx.require_message_authenticator = true;
	len = make_valid(buf, FR_RADIUS_CODE_ACCESS_REQUEST);
	TEST_CHECK(datagram_verify(&ctx, buf, len, &size) == FR_BIO_VERIFY_DISCARD);
	ctx.require_message_authenticator = false;

	TEST_CASE("too many attributes");
	ctx.max_attributes = 2;
	len = make_packet(buf, FR_RADIUS_CODE_ACCESS_REQUEST, attrs, sizeof(attrs));
	TEST_CHECK(datagram_verify(&ctx, buf, len, &size) == FR_BIO_VERIFY_DISCARD);
	ctx.max_attributes = 200;

	TEST_CASE("larger than the maximum");
	ctx.max_packet_size = 20;
	len = make_valid(buf, FR_RADIUS_CODE_ACCESS_REQUEST);
	TEST_CHECK(datagram_verify(&ctx, buf, len, &size) == FR_BIO_VERIFY_DISCARD);
}

/*
 *	Stream sockets, through a memory bio.
 */

/** A memory bio in front of a pipe, which stands in for the network.
 */
static fr_bio_t *test_mem_alloc(TALLOC_CTX *ctx, fr_bio_t **source_p, fr_radius_ctx_t *vctx)
{
	fr_bio_t *mem, *source;

	source = fr_bio_pipe_alloc(ctx, &test_cb, 1024);
	if (!source) return NULL;

	mem = fr_bio_mem_alloc(ctx, 1024, 0, source);
	if (!mem) return NULL;

	if (fr_bio_mem_set_verify(mem, fr_radius_bio_verify, vctx, false) < 0) return NULL;

	*source_p = source;
	return mem;
}

/** Put bytes where the memory bio's reads will find them.
 */
static ssize_t test_source_write(fr_bio_t *source, uint8_t const *data, size_t size)
{
	return source->write(source, NULL, data, size);
}

/** A packet which the module does not accept does not take the packets after it.
 */
static void test_mem_unknown_code_keeps_next_packet(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_radius_ctx_t	vctx = test_ctx();
	fr_bio_t		*mem, *source;
	uint8_t			in[MAX_PACKET_SIZE], good[MAX_PACKET_SIZE], out[MAX_PACKET_SIZE];
	size_t			len;
	ssize_t			slen;

	mem = test_mem_alloc(ctx, &source, &vctx);
	TEST_CHECK(mem != NULL);
	if (!mem) goto done;

	len = make_valid(in, 200);
	(void) make_valid(in + len, FR_RADIUS_CODE_ACCESS_ACCEPT);
	(void) make_valid(good, FR_RADIUS_CODE_ACCESS_ACCEPT);
	TEST_CHECK_SLEN(test_source_write(source, in, len * 2), (ssize_t) (len * 2));

	TEST_CASE("the valid packet is returned");
	slen = fr_bio_read(mem, NULL, out, sizeof(out));
	TEST_CHECK_SLEN(slen, (ssize_t) len);
	if (slen == (ssize_t) len) TEST_CHECK(memcmp(out, good, len) == 0);

	TEST_CASE("nothing else is left");
	TEST_CHECK_SLEN(fr_bio_read(mem, NULL, out, sizeof(out)), 0);

done:
	talloc_free(ctx);
}

/** A packet which arrives in pieces is returned when the packet is complete, and the connection stays open.
 */
static void test_mem_split_packet(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_radius_ctx_t	vctx = test_ctx();
	fr_bio_t		*mem, *source;
	uint8_t			in[MAX_PACKET_SIZE], out[MAX_PACKET_SIZE];
	size_t			len;

	mem = test_mem_alloc(ctx, &source, &vctx);
	TEST_CHECK(mem != NULL);
	if (!mem) goto done;

	len = make_valid(in, FR_RADIUS_CODE_ACCESS_ACCEPT);

	/*
	 *	The first piece is part of the header, and the second piece ends in the attributes.
	 */
	TEST_CHECK_SLEN(test_source_write(source, in, 10), 10);

	TEST_CASE("part of the header");
	TEST_CHECK_SLEN(fr_bio_read(mem, NULL, out, sizeof(out)), 0);

	TEST_CHECK_SLEN(test_source_write(source, in + 10, len - 11), (ssize_t) (len - 11));

	TEST_CASE("all but the last byte");
	TEST_CHECK_SLEN(fr_bio_read(mem, NULL, out, sizeof(out)), 0);

	TEST_CHECK_SLEN(test_source_write(source, in + len - 1, 1), 1);

	TEST_CASE("the whole packet");
	TEST_CHECK_SLEN(fr_bio_read(mem, NULL, out, sizeof(out)), (ssize_t) len);
	TEST_CHECK(memcmp(out, in, len) == 0);

done:
	talloc_free(ctx);
}

/** Packets which arrive together are returned one at a time.
 */
static void test_mem_two_packets(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_radius_ctx_t	vctx = test_ctx();
	fr_bio_t		*mem, *source;
	uint8_t			in[MAX_PACKET_SIZE], out[MAX_PACKET_SIZE];
	size_t			len;

	mem = test_mem_alloc(ctx, &source, &vctx);
	TEST_CHECK(mem != NULL);
	if (!mem) goto done;

	len = make_valid(in, FR_RADIUS_CODE_ACCESS_ACCEPT);
	(void) make_valid(in + len, FR_RADIUS_CODE_ACCESS_REQUEST);
	TEST_CHECK_SLEN(test_source_write(source, in, len * 2), (ssize_t) (len * 2));

	TEST_CASE("first packet");
	TEST_CHECK_SLEN(fr_bio_read(mem, NULL, out, sizeof(out)), (ssize_t) len);
	TEST_CHECK(memcmp(out, in, len) == 0);

	TEST_CASE("second packet");
	TEST_CHECK_SLEN(fr_bio_read(mem, NULL, out, sizeof(out)), (ssize_t) len);
	TEST_CHECK(memcmp(out, in + len, len) == 0);

done:
	talloc_free(ctx);
}

/** A packet which cannot be skipped fails the read.
 */
static void test_mem_fatal(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_radius_ctx_t	vctx = test_ctx();
	fr_bio_t		*mem, *source;
	uint8_t			in[MAX_PACKET_SIZE], out[MAX_PACKET_SIZE];
	size_t			len;

	mem = test_mem_alloc(ctx, &source, &vctx);
	TEST_CHECK(mem != NULL);
	if (!mem) goto done;

	len = make_packet(in, FR_RADIUS_CODE_ACCESS_REQUEST, (uint8_t const[]) { 1, 9, 'a' }, 3);
	TEST_CHECK_SLEN(test_source_write(source, in, len), (ssize_t) len);

	TEST_CASE("an attribute which runs past the packet");
	TEST_CHECK(fr_bio_read(mem, NULL, out, sizeof(out)) < 0);

done:
	talloc_free(ctx);
}

/*
 *	fr_radius_bio_validate(), which both verify callbacks wrap.
 */

/** An incomplete packet returns 0, and `want` is the total number of octets which the buffer must hold.
 */
static void test_validate_incomplete(void)
{
	fr_radius_ctx_t	ctx = test_ctx();
	uint8_t			buf[MAX_PACKET_SIZE];
	size_t			len, want, data_len;

	len = make_valid(buf, FR_RADIUS_CODE_ACCESS_REQUEST);

	for (data_len = 0; data_len < RADIUS_HEADER_LENGTH; data_len++) {
		TEST_CASE("less than a header asks for the header");
		TEST_MSG("data_len = %zu", data_len);
		want = 0;
		TEST_CHECK_RET(fr_radius_bio_validate(&ctx, &want, buf, data_len), 0);
		TEST_CHECK_LEN(want, RADIUS_HEADER_LENGTH);
	}

	for (data_len = RADIUS_HEADER_LENGTH; data_len < len; data_len++) {
		TEST_CASE("the header, and part of the attributes, asks for the whole packet");
		TEST_MSG("data_len = %zu", data_len);
		want = 0;
		TEST_CHECK_RET(fr_radius_bio_validate(&ctx, &want, buf, data_len), 0);
		TEST_CHECK_LEN(want, len);
	}

	TEST_CASE("an incomplete packet with an unknown code is not checked until the packet is complete");
	buf[0] = 0;
	TEST_CHECK_RET(fr_radius_bio_validate(&ctx, &want, buf, len - 1), 0);
	TEST_CHECK_LEN(want, len);

	TEST_CASE("the whole packet");
	buf[0] = FR_RADIUS_CODE_ACCESS_REQUEST;
	TEST_CHECK_RET(fr_radius_bio_validate(&ctx, &want, buf, len), 1);
	TEST_CHECK_LEN(want, len);
}

/** A packet which is larger than `max_packet_size` returns <0, and `want` is larger than `max_packet_size`.
 */
static void test_validate_too_large(void)
{
	fr_radius_ctx_t	ctx = test_ctx();
	uint8_t			buf[MAX_PACKET_SIZE];
	uint8_t			attrs[60];
	size_t			len, want, i;

	for (i = 0; i < sizeof(attrs); i += 4) {
		attrs[i] = 1;
		attrs[i + 1] = 4;
		attrs[i + 2] = 'a';
		attrs[i + 3] = 'b';
	}

	ctx.max_packet_size = 64;
	len = make_packet(buf, FR_RADIUS_CODE_ACCESS_REQUEST, attrs, sizeof(attrs));
	TEST_CHECK(len > ctx.max_packet_size);

	TEST_CASE("only the header of a large packet");
	TEST_CHECK(fr_radius_bio_validate(&ctx, &want, buf, RADIUS_HEADER_LENGTH) < 0);
	TEST_CHECK_LEN(want, len);
	TEST_CHECK(want > ctx.max_packet_size);

	TEST_CASE("all of a large packet");
	TEST_CHECK(fr_radius_bio_validate(&ctx, &want, buf, len) < 0);
	TEST_CHECK_LEN(want, len);

	TEST_CASE("a packet of exactly the maximum");
	len = make_packet(buf, FR_RADIUS_CODE_ACCESS_REQUEST, attrs, ctx.max_packet_size - RADIUS_HEADER_LENGTH);
	TEST_CHECK_RET(fr_radius_bio_validate(&ctx, &want, buf, len), 1);
	TEST_CHECK_LEN(want, len);

	TEST_CASE("a max_packet_size of zero means no limit");
	ctx.max_packet_size = 0;
	len = make_packet(buf, FR_RADIUS_CODE_ACCESS_REQUEST, attrs, sizeof(attrs));
	TEST_CHECK_RET(fr_radius_bio_validate(&ctx, &want, buf, len), 1);
	TEST_CHECK_LEN(want, len);
}

/** A malformed packet returns <0.  `want` is the packet length when the caller can skip the packet, and
 *  0 when the Length field is less than a header or fr_radius_ok() treats the error as fatal.
 */
static void test_validate_malformed(void)
{
	fr_radius_ctx_t	ctx = test_ctx();
	uint8_t			buf[MAX_PACKET_SIZE];
	uint8_t const		attrs[] = { 1, 3, 'a', 1, 3, 'b', 1, 3, 'c' };
	size_t			len, want;

	TEST_CASE("the Length field is less than a header");
	len = make_valid(buf, FR_RADIUS_CODE_ACCESS_REQUEST);
	buf[2] = 0;
	buf[3] = RADIUS_HEADER_LENGTH - 1;
	want = 1;
	TEST_CHECK(fr_radius_bio_validate(&ctx, &want, buf, len) < 0);
	TEST_CHECK_LEN(want, 0);

	TEST_CASE("a bad attribute");
	len = make_packet(buf, FR_RADIUS_CODE_ACCESS_REQUEST, (uint8_t const[]) { 1, 9, 'a' }, 3);
	want = 1;
	TEST_CHECK(fr_radius_bio_validate(&ctx, &want, buf, len) < 0);
	TEST_CHECK_LEN(want, 0);

	TEST_CASE("Message-Authenticator is required, and missing");
	ctx.require_message_authenticator = true;
	len = make_valid(buf, FR_RADIUS_CODE_ACCESS_REQUEST);
	want = 1;
	TEST_CHECK(fr_radius_bio_validate(&ctx, &want, buf, len) < 0);
	TEST_CHECK_LEN(want, 0);
	ctx.require_message_authenticator = false;

	TEST_CASE("an unknown code can be skipped");
	len = make_valid(buf, 0);
	TEST_CHECK(fr_radius_bio_validate(&ctx, &want, buf, len) < 0);
	TEST_CHECK_LEN(want, len);
	len = make_valid(buf, FR_RADIUS_CODE_MAX);
	TEST_CHECK(fr_radius_bio_validate(&ctx, &want, buf, len) < 0);
	TEST_CHECK_LEN(want, len);

	TEST_CASE("a code which is not allowed can be skipped");
	len = make_valid(buf, FR_RADIUS_CODE_ACCOUNTING_RESPONSE);
	TEST_CHECK(fr_radius_bio_validate(&ctx, &want, buf, len) < 0);
	TEST_CHECK_LEN(want, len);

	TEST_CASE("too many attributes can be skipped");
	ctx.max_attributes = 2;
	len = make_packet(buf, FR_RADIUS_CODE_ACCESS_REQUEST, attrs, sizeof(attrs));
	TEST_CHECK(fr_radius_bio_validate(&ctx, &want, buf, len) < 0);
	TEST_CHECK_LEN(want, len);
}

/** RADIUS/1.1 does not use Message-Authenticator, so validation does not check Message-Authenticator.
 */
static void test_validate_radius_1_1(void)
{
	fr_radius_ctx_t	ctx = test_ctx();
	uint8_t			buf[MAX_PACKET_SIZE];
	uint8_t const		bad_ma[] = { FR_MESSAGE_AUTHENTICATOR, 3, 'a' };
	size_t			len, want;

	TEST_CASE("Message-Authenticator is required, and missing");
	ctx.require_message_authenticator = true;
	len = make_valid(buf, FR_RADIUS_CODE_ACCESS_REQUEST);
	TEST_CHECK(fr_radius_bio_validate(&ctx, &want, buf, len) < 0);

	ctx.radius_1_1 = true;
	TEST_CHECK(fr_radius_bio_validate(&ctx, &want, buf, len) == 1);
	TEST_CHECK_LEN(want, len);

	TEST_CASE("Message-Authenticator has the wrong length");
	ctx.require_message_authenticator = false;
	ctx.radius_1_1 = false;
	len = make_packet(buf, FR_RADIUS_CODE_ACCESS_REQUEST, bad_ma, sizeof(bad_ma));
	TEST_CHECK(fr_radius_bio_validate(&ctx, &want, buf, len) < 0);

	ctx.radius_1_1 = true;
	TEST_CHECK(fr_radius_bio_validate(&ctx, &want, buf, len) == 1);
	TEST_CHECK_LEN(want, len);
}

/*
 *	fr_radius_bio_decode() and fr_radius_bio_encode().
 */

static fr_radius_ctx_t const test_common = {
	.secret = TEST_SECRET,
	.secret_length = sizeof(TEST_SECRET) - 1,
	.verify = true,
};

/** Make a packet context which verifies packets with the shared secret.
 */
static fr_radius_packet_ctx_t test_packet_ctx(void)
{
	return (fr_radius_packet_ctx_t) {
		.common = &test_common,
	};
}

/** Decoding a request gives Packet-Type first, then the attributes, fills in the packet context from the
 *  header of the request, and does not change the packet.
 */
static void test_decode_request(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_radius_packet_ctx_t	packet_ctx = test_packet_ctx();
	uint8_t			buf[MAX_PACKET_SIZE], copy[MAX_PACKET_SIZE];
	fr_pair_list_t		list;
	fr_pair_t		*vp;
	size_t			len;

	fr_pair_list_init(&list);

	len = make_valid(buf, FR_RADIUS_CODE_ACCESS_REQUEST);
	buf[1] = 42;
	memset(buf + 4, 0x5a, RADIUS_AUTH_VECTOR_LENGTH);
	memcpy(copy, buf, len);

	TEST_CASE("an Access-Request decodes");
	TEST_CHECK_SLEN(fr_radius_bio_decode(ctx, &list, buf, len, &packet_ctx), (ssize_t) len);

	TEST_CASE("Packet-Type is the first pair");
	vp = fr_pair_list_head(&list);
	TEST_ASSERT(vp != NULL);
	TEST_CHECK(vp->da == attr_packet_type);
	TEST_CHECK_RET((int) vp->vp_uint32, FR_RADIUS_CODE_ACCESS_REQUEST);

	TEST_CASE("User-Name follows");
	vp = fr_pair_list_next(&list, vp);
	TEST_ASSERT(vp != NULL);
	TEST_CHECK(vp->da == attr_user_name);
	TEST_CHECK_STRCMP(vp->vp_strvalue, "ab");

	TEST_CASE("the packet context has the Code, ID, and Authenticator of the request");
	TEST_CHECK_RET((int) packet_ctx.code, FR_RADIUS_CODE_ACCESS_REQUEST);
	TEST_CHECK_RET((int) packet_ctx.id, 42);
	TEST_CHECK(memcmp(packet_ctx.vector, copy + 4, RADIUS_AUTH_VECTOR_LENGTH) == 0);

	TEST_CASE("the packet is not changed");
	TEST_CHECK(memcmp(buf, copy, len) == 0);

	TEST_CASE("the packet context can decode the next request");
	fr_pair_list_free(&list);
	buf[1] = 43;
	TEST_CHECK_SLEN(fr_radius_bio_decode(ctx, &list, buf, len, &packet_ctx), (ssize_t) len);
	TEST_CHECK_RET((int) packet_ctx.id, 43);

	talloc_free(ctx);
}

/** Decode `request`, encode a reply with the same packet context, check the header, and decode the reply.
 *
 *  The decode of the reply verifies the Response Authenticator, which shows that the encoder signed the
 *  reply with the Request Authenticator and the shared secret.
 */
static void test_reply(char const *kind, uint8_t *request, size_t request_len, unsigned int reply_code)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_radius_packet_ctx_t	packet_ctx = test_packet_ctx();
	fr_radius_packet_ctx_t	reply_ctx;
	uint8_t			reply[MAX_PACKET_SIZE];
	fr_pair_list_t		list, decoded;
	fr_pair_t		*vp;
	ssize_t			slen;

	fr_pair_list_init(&list);
	fr_pair_list_init(&decoded);

	TEST_CASE(kind);
	slen = fr_radius_bio_decode(ctx, &decoded, request, request_len, &packet_ctx);
	if (!TEST_CHECK(slen == (ssize_t) request_len)) {
		TEST_MSG("%s, decode of the request failed: %s", kind, fr_strerror());
		talloc_free(ctx);
		return;
	}
	fr_pair_list_free(&decoded);

	vp = fr_pair_afrom_da(ctx, attr_packet_type);
	TEST_ASSERT(vp != NULL);
	vp->vp_uint32 = reply_code;
	fr_pair_append(&list, vp);

	slen = fr_radius_bio_encode(&list, reply, sizeof(reply), &packet_ctx);
	if (!TEST_CHECK(slen >= RADIUS_HEADER_LENGTH)) {
		TEST_MSG("%s, encode failed: %s", kind, fr_strerror());
		talloc_free(ctx);
		return;
	}

	TEST_CASE("the reply has the reply Code, the ID of the request, and its own length");
	TEST_MSG("%s", kind);
	TEST_CHECK_RET((int) reply[0], (int) reply_code);
	TEST_CHECK_RET((int) reply[1], (int) request[1]);
	TEST_CHECK_RET((int) fr_nbo_to_uint16(reply + 2), (int) slen);

	TEST_CASE("encoding the reply does not change the packet context");
	TEST_CHECK_RET((int) packet_ctx.code, (int) request[0]);
	TEST_CHECK(memcmp(packet_ctx.vector, request + 4, RADIUS_AUTH_VECTOR_LENGTH) == 0);

	TEST_CASE("the reply decodes, and verifies against the request");
	reply_ctx = packet_ctx;
	TEST_CHECK_SLEN(fr_radius_bio_decode(ctx, &decoded, reply, (size_t) slen, &reply_ctx), slen);
	TEST_MSG("%s, decode failed: %s", kind, fr_strerror());
	vp = fr_pair_list_head(&decoded);
	TEST_ASSERT(vp != NULL);
	TEST_CHECK_RET((int) vp->vp_uint32, (int) reply_code);

	TEST_CASE("decoding the reply does not change the packet context");
	TEST_CHECK_RET((int) reply_ctx.code, (int) request[0]);
	TEST_CHECK(memcmp(reply_ctx.vector, request + 4, RADIUS_AUTH_VECTOR_LENGTH) == 0);

	TEST_CASE("a reply decoded with a different Request Authenticator does not verify");
	reply_ctx = packet_ctx;
	reply_ctx.vector[0] ^= 0xff;
	fr_pair_list_free(&decoded);
	TEST_CHECK(fr_radius_bio_decode(ctx, &decoded, reply, (size_t) slen, &reply_ctx) < 0);

	talloc_free(ctx);
}

/** Sign a request in place with the shared secret, so that the decoder can verify the request.
 */
static void sign_request(uint8_t *request)
{
	TEST_CHECK(fr_radius_sign(request, NULL, (uint8_t const *) TEST_SECRET, sizeof(TEST_SECRET) - 1) == 0);
}

/** Replies to Access-Request, Accounting-Request, CoA-Request, and Disconnect-Request encode, and verify.
 */
static void test_encode_reply(void)
{
	uint8_t			request[MAX_PACKET_SIZE];
	size_t			len;

	len = make_valid(request, FR_RADIUS_CODE_ACCESS_REQUEST);
	request[1] = 42;
	memset(request + 4, 0x5a, RADIUS_AUTH_VECTOR_LENGTH);
	test_reply("Access-Reject to an Access-Request", request, len, FR_RADIUS_CODE_ACCESS_REJECT);

	len = make_valid(request, FR_RADIUS_CODE_ACCOUNTING_REQUEST);
	request[1] = 43;
	sign_request(request);
	test_reply("Accounting-Response to an Accounting-Request", request, len,
		   FR_RADIUS_CODE_ACCOUNTING_RESPONSE);

	len = make_valid(request, FR_RADIUS_CODE_COA_REQUEST);
	request[1] = 44;
	sign_request(request);
	test_reply("CoA-NAK to a CoA-Request", request, len, FR_RADIUS_CODE_COA_NAK);

	len = make_valid(request, FR_RADIUS_CODE_DISCONNECT_REQUEST);
	request[1] = 45;
	sign_request(request);
	test_reply("Disconnect-NAK to a Disconnect-Request", request, len, FR_RADIUS_CODE_DISCONNECT_NAK);
}

static fr_radius_ctx_t const test_common_ma = {
	.secret = TEST_SECRET,
	.secret_length = sizeof(TEST_SECRET) - 1,
	.verify = true,
	.require_message_authenticator = true,
	.limit_proxy_state = true,
};

/** Sign a reply which has no Message-Authenticator, and decode the reply with require_message_authenticator.
 *
 *  The test calls fr_radius_decode() directly.  fr_radius_bio_decode() asserts that fr_radius_ok() accepts
 *  the packet, and fr_radius_ok() does not know the code of the request.
 */
static ssize_t decode_reply_by_code(uint8_t request_code, uint8_t reply_code)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	uint8_t			reply[MAX_PACKET_SIZE];
	uint8_t			vector[RADIUS_AUTH_VECTOR_LENGTH];
	fr_radius_packet_ctx_t	packet_ctx;
	fr_pair_list_t		list;
	size_t			len;
	ssize_t			slen;

	fr_pair_list_init(&list);
	memset(vector, 0x5a, sizeof(vector));

	len = make_valid(reply, reply_code);
	TEST_CHECK(fr_radius_sign(reply, vector, (uint8_t const *) TEST_SECRET, sizeof(TEST_SECRET) - 1) == 0);

	packet_ctx = (fr_radius_packet_ctx_t) {
		.common = &test_common_ma,
		.code = request_code,
	};
	memcpy(packet_ctx.vector, vector, sizeof(packet_ctx.vector));

	slen = fr_radius_decode(ctx, &list, reply, len, &packet_ctx);
	talloc_free(ctx);

	return slen;
}

/** Decode a request which has no Message-Authenticator, with require_message_authenticator and
 *  limit_proxy_state.
 */
static ssize_t decode_request_by_code(uint8_t code, bool proxy_state)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	uint8_t			request[MAX_PACKET_SIZE];
	static uint8_t const	attrs[] = { FR_PROXY_STATE, 4, 'a', 'b' };
	fr_radius_packet_ctx_t	packet_ctx = { .common = &test_common_ma };
	fr_pair_list_t		list;
	size_t			len;
	ssize_t			slen;

	fr_pair_list_init(&list);

	if (proxy_state) {
		len = make_packet(request, code, attrs, sizeof(attrs));
	} else {
		len = make_valid(request, code);
	}
	if (code != FR_RADIUS_CODE_ACCESS_REQUEST) sign_request(request);

	slen = fr_radius_decode(ctx, &list, request, len, &packet_ctx);
	talloc_free(ctx);

	return slen;
}

/** require_message_authenticator and limit_proxy_state apply only to packets of an Access-Request exchange.
 */
static void test_message_authenticator_by_code(void)
{
	fr_radius_ctx_t	ctx = test_ctx();
	uint8_t		buf[MAX_PACKET_SIZE];
	size_t		len, want;

	ctx.require_message_authenticator = true;
	ctx.allowed[FR_RADIUS_CODE_ACCOUNTING_REQUEST] = true;
	ctx.allowed[FR_RADIUS_CODE_ACCOUNTING_RESPONSE] = true;
	ctx.allowed[FR_RADIUS_CODE_PROTOCOL_ERROR] = true;

	TEST_CASE("validate: an Access-Request without Message-Authenticator is rejected");
	len = make_valid(buf, FR_RADIUS_CODE_ACCESS_REQUEST);
	TEST_CHECK(fr_radius_bio_validate(&ctx, &want, buf, len) < 0);

	TEST_CASE("validate: an Access-Accept without Message-Authenticator is rejected");
	len = make_valid(buf, FR_RADIUS_CODE_ACCESS_ACCEPT);
	TEST_CHECK(fr_radius_bio_validate(&ctx, &want, buf, len) < 0);

	TEST_CASE("validate: a Protocol-Error without Message-Authenticator is rejected");
	len = make_valid(buf, FR_RADIUS_CODE_PROTOCOL_ERROR);
	TEST_CHECK(fr_radius_bio_validate(&ctx, &want, buf, len) < 0);

	TEST_CASE("validate: an Accounting-Request without Message-Authenticator is accepted");
	len = make_valid(buf, FR_RADIUS_CODE_ACCOUNTING_REQUEST);
	TEST_CHECK(fr_radius_bio_validate(&ctx, &want, buf, len) == 1);

	TEST_CASE("validate: an Accounting-Response without Message-Authenticator is accepted");
	len = make_valid(buf, FR_RADIUS_CODE_ACCOUNTING_RESPONSE);
	TEST_CHECK(fr_radius_bio_validate(&ctx, &want, buf, len) == 1);

	TEST_CASE("decode: an Access-Request without Message-Authenticator is rejected");
	TEST_CHECK(decode_request_by_code(FR_RADIUS_CODE_ACCESS_REQUEST, false) < 0);

	TEST_CASE("decode: an Accounting-Request without Message-Authenticator is accepted");
	TEST_CHECK(decode_request_by_code(FR_RADIUS_CODE_ACCOUNTING_REQUEST, false) > 0);

	TEST_CASE("decode: an Accounting-Request with Proxy-State and no Message-Authenticator is accepted");
	TEST_CHECK(decode_request_by_code(FR_RADIUS_CODE_ACCOUNTING_REQUEST, true) > 0);

	TEST_CASE("decode: an Access-Accept to an Access-Request without Message-Authenticator is rejected");
	TEST_CHECK(decode_reply_by_code(FR_RADIUS_CODE_ACCESS_REQUEST, FR_RADIUS_CODE_ACCESS_ACCEPT) < 0);

	TEST_CASE("decode: a Protocol-Error to an Access-Request without Message-Authenticator is rejected");
	TEST_CHECK(decode_reply_by_code(FR_RADIUS_CODE_ACCESS_REQUEST, FR_RADIUS_CODE_PROTOCOL_ERROR) < 0);

	TEST_CASE("decode: an Access-Accept to a Status-Server without Message-Authenticator is accepted");
	TEST_CHECK(decode_reply_by_code(FR_RADIUS_CODE_STATUS_SERVER, FR_RADIUS_CODE_ACCESS_ACCEPT) > 0);

	TEST_CASE("decode: an Accounting-Response without Message-Authenticator is accepted");
	TEST_CHECK(decode_reply_by_code(FR_RADIUS_CODE_ACCOUNTING_REQUEST, FR_RADIUS_CODE_ACCOUNTING_RESPONSE) > 0);

	TEST_CASE("decode: a Protocol-Error to an Accounting-Request without Message-Authenticator is accepted");
	TEST_CHECK(decode_reply_by_code(FR_RADIUS_CODE_ACCOUNTING_REQUEST, FR_RADIUS_CODE_PROTOCOL_ERROR) > 0);
}

/** The encoder needs a valid Packet-Type, a request for a reply, a reply code which answers the request,
 *  and a shared secret.
 */
static void test_encode_errors(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_radius_ctx_t		no_secret = { };
	uint8_t			reply[MAX_PACKET_SIZE];
	fr_radius_packet_ctx_t	packet_ctx;
	fr_pair_list_t		list;
	fr_pair_t		*vp;

	fr_pair_list_init(&list);

	packet_ctx = (fr_radius_packet_ctx_t) {
		.common = &test_common,
		.code = FR_RADIUS_CODE_ACCESS_REQUEST,
		.id = 1,
		.vector = { 0x5a },
	};

	TEST_CASE("no Packet-Type");
	TEST_CHECK(fr_radius_bio_encode(&list, reply, sizeof(reply), &packet_ctx) < 0);

	vp = fr_pair_afrom_da(ctx, attr_packet_type);
	TEST_ASSERT(vp != NULL);
	vp->vp_uint32 = FR_RADIUS_CODE_ACCESS_REJECT;
	fr_pair_append(&list, vp);

	TEST_CASE("an invalid Packet-Type");
	vp->vp_uint32 = FR_RADIUS_CODE_MAX;
	TEST_CHECK(fr_radius_bio_encode(&list, reply, sizeof(reply), &packet_ctx) < 0);
	vp->vp_uint32 = FR_RADIUS_CODE_ACCESS_REJECT;

	TEST_CASE("an output buffer which is too small for the packet");
	TEST_CHECK(fr_radius_bio_encode(&list, reply, RADIUS_HEADER_LENGTH - 1, &packet_ctx) <= 0);

	TEST_CASE("a reply code which does not answer the request");
	vp->vp_uint32 = FR_RADIUS_CODE_ACCOUNTING_RESPONSE;
	TEST_CHECK(fr_radius_bio_encode(&list, reply, sizeof(reply), &packet_ctx) < 0);
	vp->vp_uint32 = FR_RADIUS_CODE_ACCESS_REJECT;

	TEST_CASE("a request code in reply to a request");
	vp->vp_uint32 = FR_RADIUS_CODE_ACCESS_REQUEST;
	TEST_CHECK(fr_radius_bio_encode(&list, reply, sizeof(reply), &packet_ctx) < 0);
	TEST_CHECK_RET((int) packet_ctx.code, FR_RADIUS_CODE_ACCESS_REQUEST);
	vp->vp_uint32 = FR_RADIUS_CODE_ACCESS_REJECT;

	TEST_CASE("a reply without a request");
	packet_ctx.code = 0;
	TEST_CHECK(fr_radius_bio_encode(&list, reply, sizeof(reply), &packet_ctx) < 0);
	packet_ctx.code = FR_RADIUS_CODE_ACCESS_REQUEST;

	TEST_CASE("no shared secret");
	packet_ctx.common = &no_secret;
	TEST_CHECK(fr_radius_bio_encode(&list, reply, sizeof(reply), &packet_ctx) < 0);

	talloc_free(ctx);
}

/** A client encodes a request, and decodes the reply with the same packet context.
 */
static void test_client_flow(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_radius_packet_ctx_t	client_ctx = test_packet_ctx();
	fr_radius_packet_ctx_t	server_ctx = test_packet_ctx();
	uint8_t			request[MAX_PACKET_SIZE], reply[MAX_PACKET_SIZE];
	fr_pair_list_t		list, decoded;
	fr_pair_t		*vp;
	ssize_t			request_len, reply_len;

	fr_pair_list_init(&list);
	fr_pair_list_init(&decoded);

	vp = fr_pair_afrom_da(ctx, attr_packet_type);
	TEST_ASSERT(vp != NULL);
	vp->vp_uint32 = FR_RADIUS_CODE_ACCESS_REQUEST;
	fr_pair_append(&list, vp);

	TEST_CASE("the client encodes an Access-Request");
	client_ctx.id = 7;
	request_len = fr_radius_bio_encode(&list, request, sizeof(request), &client_ctx);
	TEST_ASSERT(request_len >= RADIUS_HEADER_LENGTH);
	TEST_CHECK_RET((int) request[1], 7);

	TEST_CASE("the encoder fills in the packet context from the request");
	TEST_CHECK_RET((int) client_ctx.code, FR_RADIUS_CODE_ACCESS_REQUEST);
	TEST_CHECK(memcmp(client_ctx.vector, request + 4, RADIUS_AUTH_VECTOR_LENGTH) == 0);

	TEST_CASE("the client cannot encode a second request with the same packet context");
	TEST_CHECK(fr_radius_bio_encode(&list, reply, sizeof(reply), &client_ctx) < 0);
	TEST_CHECK(memcmp(client_ctx.vector, request + 4, RADIUS_AUTH_VECTOR_LENGTH) == 0);

	TEST_CASE("the server decodes the request, and encodes an Access-Accept");
	TEST_CHECK_SLEN(fr_radius_bio_decode(ctx, &decoded, request, (size_t) request_len, &server_ctx), request_len);
	fr_pair_list_free(&decoded);
	vp->vp_uint32 = FR_RADIUS_CODE_ACCESS_ACCEPT;
	reply_len = fr_radius_bio_encode(&list, reply, sizeof(reply), &server_ctx);
	TEST_ASSERT(reply_len >= RADIUS_HEADER_LENGTH);

	TEST_CASE("the client decodes the reply with the packet context of the request");
	TEST_CHECK_SLEN(fr_radius_bio_decode(ctx, &decoded, reply, (size_t) reply_len, &client_ctx), reply_len);
	TEST_MSG("decode failed: %s", fr_strerror());
	vp = fr_pair_list_head(&decoded);
	TEST_ASSERT(vp != NULL);
	TEST_CHECK_RET((int) vp->vp_uint32, FR_RADIUS_CODE_ACCESS_ACCEPT);

	TEST_CASE("a reply which does not answer the request is rejected");
	client_ctx.code = FR_RADIUS_CODE_ACCOUNTING_REQUEST;
	fr_pair_list_free(&decoded);
	TEST_CHECK(fr_radius_bio_decode(ctx, &decoded, reply, (size_t) reply_len, &client_ctx) < 0);
	TEST_CHECK_RET((int) client_ctx.reason, FR_RADIUS_FAIL_UNEXPECTED_RESPONSE_CODE);

	talloc_free(ctx);
}

/** Parse a `radius` subsection, in the same way as proto_bio
 *
 *  The configuration is allocated with the size and the talloc type from libfreeradius_radius_bio_protocol.
 */
static fr_radius_bio_conf_t *conf_parse(TALLOC_CTX *ctx, CONF_SECTION *cs)
{
	fr_bio_protocol_t const	*proto = &libfreeradius_radius_bio_protocol;
	void			*conf;

	conf = talloc_zero_array(ctx, uint8_t, proto->conf_size);
	if (!conf) return NULL;
	talloc_set_name_const(conf, proto->conf_type);

	if (cf_section_rules_push(cs, proto->config) < 0) return NULL;
	if (cf_section_parse(conf, conf, cs) < 0) return NULL;

	return conf;
}

static void test_conf_defaults(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	CONF_SECTION		*cs;
	fr_radius_bio_conf_t	*conf;
	fr_radius_ctx_t		*radius_ctx = NULL;
	size_t			i;

	TEST_CASE("an empty radius subsection takes the defaults");
	cs = cf_section_alloc(ctx, NULL, "radius", NULL);
	TEST_ASSERT(cs != NULL);

	conf = conf_parse(ctx, cs);
	TEST_ASSERT(conf != NULL);
	TEST_CHECK(conf->require_message_authenticator == FR_RADIUS_REQUIRE_MA_NO);
	TEST_CHECK(conf->limit_proxy_state == FR_RADIUS_LIMIT_PROXY_STATE_AUTO);
	TEST_CHECK(conf->tunnel_password_zeros == false);
	TEST_CHECK(conf->max_attributes == RADIUS_MAX_ATTRIBUTES);

	TEST_CASE("instantiate maps auto to false, and sets the secret and the packet size");
	TEST_ASSERT(libfreeradius_radius_bio_protocol.instantiate(ctx, (void **) &radius_ctx, conf) == 0);
	TEST_ASSERT(radius_ctx != NULL);
	TEST_CHECK(strcmp(radius_ctx->secret, TEST_SECRET) == 0);
	TEST_CHECK(radius_ctx->secret_length == strlen(TEST_SECRET));
	TEST_CHECK(radius_ctx->require_message_authenticator == false);
	TEST_CHECK(radius_ctx->limit_proxy_state == false);
	TEST_CHECK(radius_ctx->tunnel_password_zeros == false);
	TEST_CHECK(radius_ctx->max_attributes == RADIUS_MAX_ATTRIBUTES);
	TEST_CHECK(radius_ctx->max_packet_size == RADIUS_MAX_PACKET_SIZE);

	TEST_CASE("without type items, no packet code is allowed");
	for (i = 0; i < FR_RADIUS_CODE_MAX; i++) TEST_CHECK(!radius_ctx->allowed[i]);

	talloc_free(ctx);
}

static void test_conf_values(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	CONF_SECTION		*cs;
	fr_radius_bio_conf_t	*conf;
	fr_radius_ctx_t		*radius_ctx = NULL;

	cs = cf_section_alloc(ctx, NULL, "radius", NULL);
	TEST_ASSERT(cs != NULL);
	TEST_ASSERT(cf_pair_alloc(cs, "require_message_authenticator", "yes", T_OP_EQ, T_BARE_WORD, T_BARE_WORD) != NULL);
	TEST_ASSERT(cf_pair_alloc(cs, "limit_proxy_state", "yes", T_OP_EQ, T_BARE_WORD, T_BARE_WORD) != NULL);
	TEST_ASSERT(cf_pair_alloc(cs, "tunnel_password_zeros", "yes", T_OP_EQ, T_BARE_WORD, T_BARE_WORD) != NULL);
	TEST_ASSERT(cf_pair_alloc(cs, "max_attributes", "10", T_OP_EQ, T_BARE_WORD, T_BARE_WORD) != NULL);

	TEST_CASE("the radius subsection sets every item");
	conf = conf_parse(ctx, cs);
	TEST_ASSERT(conf != NULL);
	TEST_CHECK(conf->require_message_authenticator == FR_RADIUS_REQUIRE_MA_YES);
	TEST_CHECK(conf->limit_proxy_state == FR_RADIUS_LIMIT_PROXY_STATE_YES);
	TEST_CHECK(conf->tunnel_password_zeros == true);
	TEST_CHECK(conf->max_attributes == 10);

	TEST_CASE("instantiate copies the values");
	TEST_ASSERT(libfreeradius_radius_bio_protocol.instantiate(ctx, (void **) &radius_ctx, conf) == 0);
	TEST_ASSERT(radius_ctx != NULL);
	TEST_CHECK(radius_ctx->require_message_authenticator == true);
	TEST_CHECK(radius_ctx->limit_proxy_state == true);
	TEST_CHECK(radius_ctx->tunnel_password_zeros == true);
	TEST_CHECK(radius_ctx->max_attributes == 10);

	talloc_free(ctx);
}

static void test_conf_bad_value(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	CONF_SECTION		*cs;

	TEST_CASE("an unknown value for require_message_authenticator is an error");
	cs = cf_section_alloc(ctx, NULL, "radius", NULL);
	TEST_ASSERT(cs != NULL);
	TEST_ASSERT(cf_pair_alloc(cs, "require_message_authenticator", "sometimes", T_OP_EQ, T_BARE_WORD, T_BARE_WORD) != NULL);
	TEST_CHECK(conf_parse(ctx, cs) == NULL);

	talloc_free(ctx);
}

static void test_parse_type(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	CONF_SECTION		*listen_cs, *cs;
	CONF_PAIR		*cp;
	fr_radius_bio_conf_t	*conf;
	fr_radius_ctx_t		*radius_ctx = NULL;
	fr_bio_protocol_t const	*proto = &libfreeradius_radius_bio_protocol;

	listen_cs = cf_section_alloc(ctx, NULL, "listen", NULL);
	TEST_ASSERT(listen_cs != NULL);
	cs = cf_section_alloc(listen_cs, listen_cs, "radius", NULL);
	TEST_ASSERT(cs != NULL);

	conf = conf_parse(ctx, cs);
	TEST_ASSERT(conf != NULL);

	TEST_CASE("type = Access-Request allows Access-Request");
	cp = cf_pair_alloc(listen_cs, "type", "Access-Request", T_OP_EQ, T_BARE_WORD, T_BARE_WORD);
	TEST_ASSERT(cp != NULL);
	TEST_CHECK(proto->parse_type(ctx, NULL, conf, cf_pair_to_item(cp), NULL) == 0);
	TEST_CHECK(conf->allowed[FR_RADIUS_CODE_ACCESS_REQUEST]);
	TEST_CHECK(!conf->allowed[FR_RADIUS_CODE_ACCOUNTING_REQUEST]);

	TEST_CASE("type = Accounting-Request allows Accounting-Request too");
	cp = cf_pair_alloc(listen_cs, "type", "Accounting-Request", T_OP_EQ, T_BARE_WORD, T_BARE_WORD);
	TEST_ASSERT(cp != NULL);
	TEST_CHECK(proto->parse_type(ctx, NULL, conf, cf_pair_to_item(cp), NULL) == 0);
	TEST_CHECK(conf->allowed[FR_RADIUS_CODE_ACCESS_REQUEST]);
	TEST_CHECK(conf->allowed[FR_RADIUS_CODE_ACCOUNTING_REQUEST]);

	TEST_CASE("an unknown packet name is an error");
	cp = cf_pair_alloc(listen_cs, "type", "Not-A-Packet", T_OP_EQ, T_BARE_WORD, T_BARE_WORD);
	TEST_ASSERT(cp != NULL);
	TEST_CHECK(proto->parse_type(ctx, NULL, conf, cf_pair_to_item(cp), NULL) < 0);

	TEST_CASE("instantiate copies the allowed packet codes");
	TEST_ASSERT(proto->instantiate(ctx, (void **) &radius_ctx, conf) == 0);
	TEST_ASSERT(radius_ctx != NULL);
	TEST_CHECK(radius_ctx->allowed[FR_RADIUS_CODE_ACCESS_REQUEST]);
	TEST_CHECK(radius_ctx->allowed[FR_RADIUS_CODE_ACCOUNTING_REQUEST]);
	TEST_CHECK(!radius_ctx->allowed[FR_RADIUS_CODE_COA_REQUEST]);

	talloc_free(ctx);
}

TEST_LIST = {
	{ "stream_short_buffer",		test_stream_short_buffer },
	{ "stream_one_packet",			test_stream_one_packet },
	{ "stream_partial_packet",		test_stream_partial_packet },
	{ "stream_unknown_code",		test_stream_unknown_code },
	{ "stream_not_allowed",			test_stream_not_allowed },
	{ "stream_too_many_attributes",		test_stream_too_many_attributes },
	{ "stream_fatal",			test_stream_fatal },
	{ "stream_too_large",			test_stream_too_large },
	{ "datagram_one_packet",		test_datagram_one_packet },
	{ "datagram_discard",			test_datagram_discard },
	{ "mem_unknown_code_keeps_next_packet",	test_mem_unknown_code_keeps_next_packet },
	{ "mem_split_packet",			test_mem_split_packet },
	{ "mem_two_packets",			test_mem_two_packets },
	{ "mem_fatal",				test_mem_fatal },
	{ "validate_incomplete",		test_validate_incomplete },
	{ "validate_too_large",			test_validate_too_large },
	{ "validate_malformed",			test_validate_malformed },
	{ "validate_radius_1_1",		test_validate_radius_1_1 },
	{ "decode_request",			test_decode_request },
	{ "encode_reply",			test_encode_reply },
	{ "encode_errors",			test_encode_errors },
	{ "client_flow",			test_client_flow },
	{ "message_authenticator_by_code",	test_message_authenticator_by_code },
	{ "conf_defaults",			test_conf_defaults },
	{ "conf_values",			test_conf_values },
	{ "conf_bad_value",			test_conf_bad_value },
	{ "parse_type",				test_parse_type },
	{ NULL, NULL }
};
