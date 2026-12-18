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


/** Tests for the dedup bio expiring entries after a reply
 *
 * @file src/lib/bio/test/bio_dedup_tests.c
 *
 * @copyright 2026 Network RADIUS SAS (legal@networkradius.com)
 */
#include <freeradius-devel/util/test/acutest_common_init.h>
#include <freeradius-devel/util/test/acutest_helpers.h>

#include <freeradius-devel/bio/bio_priv.h>
#include <freeradius-devel/util/rb.h>
#include <freeradius-devel/bio/dedup.h>
#include <freeradius-devel/bio/fd.h>

static int			expired_count;
static int			cancelled_count;
static int			no_reply_count;
static fr_bio_dedup_entry_t	*saved_item;

static uint8_t			request[4] = { 1, 2, 3, 4 };
static uint8_t			reply[4] = { 5, 6, 7, 8 };
static int			packet_ctx;		//!< the tests pass only the address of packet_ctx

/*
 *	The stub transport returns the same request on every read, so the tests do not compare the packet
 *	data.  Instead, the `dedup_ctx` callback creates a dedup context which holds a key and a fake
 *	contents value.  Each request gets a new key, unless `same_key` is set.  Each request gets a new
 *	contents value, unless `same_contents` is set.  With `same_key` set, a request is a duplicate when
 *	`same_contents` is also set, and conflicts with the previous request when `same_contents` is not
 *	set.
 */
typedef struct {
	uintptr_t		key;		//!< the key for the dedup tree
	uintptr_t		contents;	//!< the `duplicate_cmp` callback compares the contents
} test_dedup_ctx_t;

static uintptr_t		next_key;
static bool			same_key;
static uintptr_t		next_contents;
static bool			same_contents;
static bool			discard_packet;		//!< the `dedup_ctx` callback returns NULL
static void			*dedup_ctx_parent;	//!< the ctx passed to the last `dedup_ctx` callback
static int			receive_count;		//!< number of calls to the receive callback

static void *dedup_ctx_alloc(TALLOC_CTX *ctx, UNUSED uint8_t const *packet, UNUSED size_t packet_len,
			     UNUSED void *uctx)
{
	test_dedup_ctx_t *dctx;

	dedup_ctx_parent = ctx;

	if (discard_packet) return NULL;

	dctx = talloc(ctx, test_dedup_ctx_t);
	if (!dctx) return NULL;

	dctx->key = next_key;
	if (!same_key) next_key++;

	dctx->contents = next_contents;
	if (!same_contents) next_contents++;

	return dctx;
}

static fr_cmp_ret_t dedup_key_cmp(void const *one, void const *two)
{
	fr_bio_dedup_entry_t const *a = one, *b = two;
	test_dedup_ctx_t const *dctx_a = talloc_get_type_abort_const(a->dedup_ctx, test_dedup_ctx_t);
	test_dedup_ctx_t const *dctx_b = talloc_get_type_abort_const(b->dedup_ctx, test_dedup_ctx_t);

	return CMP(dctx_a->key, dctx_b->key);
}

static fr_cmp_ret_t dedup_duplicate_cmp(void const *one, void const *two)
{
	fr_bio_dedup_entry_t const *a = one, *b = two;
	test_dedup_ctx_t const *dctx_a = talloc_get_type_abort_const(a->dedup_ctx, test_dedup_ctx_t);
	test_dedup_ctx_t const *dctx_b = talloc_get_type_abort_const(b->dedup_ctx, test_dedup_ctx_t);

	return CMP(dctx_a->contents, dctx_b->contents);
}

/** Save the entry of the new packet.  The dedup bio has already put the entry into the dedup tree.
 */
static void dedup_receive(UNUSED fr_bio_t *bio, fr_bio_dedup_entry_t *item, UNUSED void *pctx)
{
	TEST_MSG("received entry is not in the dedup tree");
	TEST_CHECK(fr_rb_node_inline_in_tree(&item->dedup));

	receive_count++;
	saved_item = item;
}

static void dedup_release(UNUSED fr_bio_t *bio, fr_bio_dedup_entry_t *dedup_ctx,
			  fr_bio_dedup_release_reason_t reason)
{
	/*
	 *	The dedup bio removes the entry from the dedup tree before calling the release callback.
	 */
	TEST_MSG("released entry is still in the dedup tree");
	TEST_CHECK(!fr_rb_node_inline_in_tree(&dedup_ctx->dedup));

	switch (reason) {
	case FR_BIO_DEDUP_EXPIRED:
		expired_count++;
		break;

	case FR_BIO_DEDUP_CANCELLED:
		cancelled_count++;
		break;

	case FR_BIO_DEDUP_NO_REPLY:
		no_reply_count++;
		break;

	default:
		break;
	}
}

static int			dup_signal_count;	//!< number of FR_SIGNAL_DUP signals
static int			cancel_signal_count;	//!< number of FR_SIGNAL_CANCEL signals
static fr_bio_dedup_entry_t	*signal_item;		//!< the entry of the last signal

/** Count the signals for an entry which the application is still processing
 */
static void dedup_signal(UNUSED fr_bio_t *bio, fr_bio_dedup_entry_t *item, fr_signal_t sig)
{
	signal_item = item;

	switch (sig) {
	case FR_SIGNAL_DUP:
		dup_signal_count++;
		break;

	case FR_SIGNAL_CANCEL:
		cancel_signal_count++;
		break;

	default:
		TEST_MSG("unexpected signal %d", (int) sig);
		TEST_CHECK(0);
		break;
	}
}

static fr_bio_dedup_entry_t *dedup_get_item(UNUSED fr_bio_t *bio, UNUSED void *pctx)
{
	return saved_item;
}

static int			stub_reads;		//!< number of times the dedup bio has read from the stub transport

/** The stub transport returns a copy of request on every read, and reports every write as complete.
 */
static ssize_t stub_read(UNUSED fr_bio_t *bio, UNUSED void *pctx, void *buffer, size_t size)
{
	stub_reads++;

	if (size < sizeof(request)) return fr_bio_error(BUFFER_TOO_SMALL);

	memcpy(buffer, request, sizeof(request));
	return sizeof(request);
}

static size_t			stub_bytes;		//!< bytes of reply data which the stub transport has accepted

static ssize_t stub_write_all(UNUSED fr_bio_t *bio, UNUSED void *pctx, void const *buffer, size_t size)
{
	if (!buffer) return 0;		/* nothing to flush */

	stub_bytes += size;
	return size;
}

/** A stub transport write function which always returns IO_WOULD_BLOCK.
 */
static ssize_t stub_write_block(UNUSED fr_bio_t *bio, UNUSED void *pctx, UNUSED void const *buffer, UNUSED size_t size)
{
	return fr_bio_error(IO_WOULD_BLOCK);
}

/** A stub transport write function which accepts one byte of each write.
 */
static ssize_t stub_write_one(UNUSED fr_bio_t *bio, UNUSED void *pctx, void const *buffer, UNUSED size_t size)
{
	if (!buffer) return 0;

	stub_bytes++;
	return 1;
}

static fr_bio_t *stub_alloc(TALLOC_CTX *ctx)
{
	fr_bio_common_t *my;

	my = talloc_zero(ctx, fr_bio_common_t);
	if (!my) return NULL;

	my->bio.read = stub_read;
	my->bio.write = stub_write_all;

	return &my->bio;
}

/** Allocate a dedup bio with at most max_active entries in use in front of the stub transport.
 *
 *  The lifetime is one second, unless the test has already set `cfg->lifetime`.
 *
 *  When `offset` is zero, the dedup bio is for a connected socket.  Otherwise, the dedup bio is for an
 *  unconnected socket, and finds the #fr_bio_fd_packet_ctx_t at `offset` in the `packet_ctx` of each read.
 */
static fr_bio_t *test_dedup_alloc_offset(TALLOC_CTX *ctx, fr_bio_dedup_config_t *cfg, uint32_t max_active,
					 size_t offset)
{
	fr_bio_t *stub;

	expired_count = 0;
	cancelled_count = 0;
	no_reply_count = 0;
	saved_item = NULL;
	stub_bytes = 0;
	stub_reads = 0;

	cfg->el = fr_event_list_alloc(ctx, NULL, NULL);
	if (!cfg->el) return NULL;

	if (!fr_time_delta_ispos(cfg->lifetime)) cfg->lifetime = fr_time_delta_from_sec(1);

	next_key = 1;
	same_key = false;
	next_contents = 1;
	same_contents = false;
	discard_packet = false;
	dedup_ctx_parent = NULL;
	receive_count = 0;
	dup_signal_count = 0;
	cancel_signal_count = 0;
	signal_item = NULL;

	/*
	 *	The stub transport does not put an #fr_bio_fd_packet_ctx_t into the `packet_ctx` of the read.
	 *	A test which passes a non-zero `offset` passes its own `packet_ctx` to fr_bio_read().
	 */
	cfg->connected = (offset == 0);
	cfg->offset = offset;

	stub = stub_alloc(ctx);
	if (!stub) return NULL;

	cfg->max_active = max_active;
	cfg->dedup_ctx = dedup_ctx_alloc;
	cfg->dedup_cmp = dedup_key_cmp;
	cfg->duplicate_cmp = dedup_duplicate_cmp;
	cfg->receive = dedup_receive;
	cfg->release = dedup_release;
	cfg->signal = dedup_signal;
	cfg->get_item = dedup_get_item;

	return fr_bio_dedup_alloc(ctx, cfg, stub);
}

/** Allocate a dedup bio for a connected socket, with at most max_active entries in use.
 */
static fr_bio_t *test_dedup_alloc_max(TALLOC_CTX *ctx, fr_bio_dedup_config_t *cfg, uint32_t max_active)
{
	return test_dedup_alloc_offset(ctx, cfg, max_active, 0);
}

/** Allocate a dedup bio with at most two entries in use, and a one-second lifetime.
 */
static fr_bio_t *test_dedup_alloc(TALLOC_CTX *ctx, fr_bio_dedup_config_t *cfg)
{
	return test_dedup_alloc_max(ctx, cfg, 2);
}

static void count_entry(void const *ptr, int depth, UNUSED int max_depth, UNUSED int is_ref, void *uctx)
{
	if ((depth == 1) && (strcmp(talloc_get_name(ptr), "fr_bio_dedup_entry_t") == 0)) (*(int *) uctx)++;
}

/** Count the entries which the dedup bio has allocated, both in use, and in the free list.
 */
static int test_count_entries(fr_bio_t *dedup)
{
	int count = 0;

	talloc_report_depth_cb(dedup, 0, 1, count_entry, &count);
	return count;
}

/** Read one request through the dedup bio, and attach reply to the dedup entry of the request.
 */
static bool test_read_request(fr_bio_t *dedup, uint8_t *buffer, size_t size)
{
	saved_item = NULL;

	if (fr_bio_read(dedup, &packet_ctx, buffer, size) != sizeof(request)) return false;
	if (!saved_item) return false;

	saved_item->reply = reply;
	saved_item->reply_size = sizeof(reply);
	saved_item->reply_ctx = &packet_ctx;
	return true;
}

/** Run every timer which is due within the next five seconds.
 */
static void test_run_timers(fr_bio_dedup_config_t *cfg)
{
	fr_time_t when = fr_time_add(fr_time(), fr_time_delta_from_sec(5));

	(void) fr_timer_list_run(cfg->el->tl, &when);
}

/** The dedup entry for a reply sent with fr_bio_dedup_respond() expires once the lifetime is over.
 *
 *  Regression test for dedup.md finding 1.  fr_bio_dedup_respond() and fr_bio_dedup_write() did not
 *  arm the expiry timer, so no entry expired.
 */
static void test_respond_expires(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;

	TEST_CASE("fr_bio_dedup_respond() writes the reply");
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), (int) sizeof(reply));

	TEST_CASE("the dedup entry expires once the lifetime is over");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 1);

done:
	talloc_free(ctx);
}

/** The dedup entry for a reply sent with fr_bio_write() expires once the lifetime is over.
 */
static void test_write_expires(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;

	TEST_CASE("fr_bio_write() writes the reply");
	TEST_CHECK_RET((int) fr_bio_write(dedup, &packet_ctx, reply, sizeof(reply)), (int) sizeof(reply));

	TEST_CASE("the dedup entry expires once the lifetime is over");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 1);

done:
	talloc_free(ctx);
}

/** The expiry timer returns each expired entry to the free list, so the dedup bio reads more
 *  requests than the dedup bio has entries.
 *
 *  The UDP bio of the RADIUS server has 256 entries.  Without the fix for dedup.md finding 1, the UDP
 *  bio returned fr_bio_error(OOM) for every request after 256 replies.
 */
static void test_entries_are_reused(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	uint8_t			buffer[64];
	int			i;

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	TEST_CASE("a dedup bio with two entries finds a free entry for each of five requests");
	for (i = 0; i < 5; i++) {
		TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
		TEST_MSG("request %d", i);
		if (!saved_item) break;

		TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), (int) sizeof(reply));
		test_run_timers(&cfg);
	}
	TEST_CHECK_RET(expired_count, 5);

done:
	talloc_free(ctx);
}

/** Two entries with the same expiry time both expire.
 *
 *  See finding 1 in dedup.md.  The expiry tree compared only the expiry time, so the tree treated the
 *  second entry as a duplicate, and never inserted the second entry.
 */
static void test_equal_expiry(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	fr_bio_dedup_entry_t	*first, *second;
	fr_time_t		expires;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	first = saved_item;
	if (!first) goto done;
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, first), (int) sizeof(reply));

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	second = saved_item;
	if (!second) goto done;
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, second), (int) sizeof(reply));

	TEST_CASE("fr_bio_dedup_entry_extend() gives both entries the same expiry time");
	expires = fr_time_add(fr_time(), fr_time_delta_from_sec(2));
	TEST_CHECK(fr_bio_dedup_entry_extend(dedup, first, expires) == 0);
	TEST_CHECK(fr_bio_dedup_entry_extend(dedup, second, expires) == 0);

	TEST_CASE("both entries expire");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 2);

done:
	talloc_free(ctx);
}

/** Call the dedup bio's write_resume callback, as fr_bio_packet_write_resume() does.
 */
static int test_write_resume(fr_bio_t *dedup)
{
	fr_bio_common_t *my = (fr_bio_common_t *) dedup;

	if (!my->priv_cb.write_resume) return -1;

	return my->priv_cb.write_resume(dedup);
}

/** Read a request, and respond while the stub transport is blocked, so that the reply goes on the
 *  pending list.
 */
static bool test_pending_reply(fr_bio_t *dedup, fr_bio_t *stub, uint8_t *buffer, size_t size)
{
	if (!test_read_request(dedup, buffer, size)) return false;

	stub->write = stub_write_block;
	return (fr_bio_dedup_respond(dedup, saved_item) == sizeof(reply));
}

/** write_resume sends a pending reply, and the dedup entry then expires once the lifetime is over.
 */
static void test_resume_sends_pending(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup, *stub;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	TEST_CASE("a reply written while the stub transport is blocked goes on the pending list");
	TEST_CHECK(test_pending_reply(dedup, stub, buffer, sizeof(buffer)));
	TEST_CHECK_RET((int) stub_bytes, 0);

	TEST_CASE("write_resume sends the pending reply");
	stub->write = stub_write_all;
	TEST_CHECK_RET(test_write_resume(dedup), 1);
	TEST_CHECK_RET((int) stub_bytes, (int) sizeof(reply));

	TEST_CASE("the dedup entry then expires once the lifetime is over");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 1);

done:
	talloc_free(ctx);
}

/** write_resume keeps the pending reply when the stub transport is still blocked.
 */
static void test_resume_still_blocked(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup, *stub;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	TEST_CHECK(test_pending_reply(dedup, stub, buffer, sizeof(buffer)));

	TEST_CASE("write_resume reports that writes are still blocked");
	TEST_CHECK_RET(test_write_resume(dedup), 0);

	TEST_CASE("write_resume kept the pending reply, and the next write_resume call sends the pending reply");
	stub->write = stub_write_all;
	TEST_CHECK_RET(test_write_resume(dedup), 1);
	TEST_CHECK_RET((int) stub_bytes, (int) sizeof(reply));

done:
	talloc_free(ctx);
}

static size_t			stub_waiting;		//!< bytes which the stub transport accepted, but has not sent

/** A stub transport write function which accepts one reply, and then blocks until it is flushed.
 *
 *  The TLS bio does the same thing when the socket is blocked.
 */
static ssize_t stub_write_buffered(UNUSED fr_bio_t *bio, UNUSED void *pctx, void const *buffer, size_t size)
{
	if (!buffer) {
		stub_bytes += stub_waiting;
		stub_waiting = 0;
		return 0;
	}

	if (stub_waiting) return fr_bio_error(IO_WOULD_BLOCK);

	stub_waiting = size;
	return size;
}

/** A write with a NULL buffer sends the pending replies.
 */
static void test_flush_sends_pending(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup, *stub;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	TEST_CHECK(test_pending_reply(dedup, stub, buffer, sizeof(buffer)));
	TEST_CHECK(test_pending_reply(dedup, stub, buffer, sizeof(buffer)));

	TEST_CASE("a flush reports that writes are still blocked, and keeps the pending replies");
	TEST_CHECK_RET((int) fr_bio_write(dedup, NULL, NULL, SIZE_MAX), (int) fr_bio_error(IO_WOULD_BLOCK));
	TEST_CHECK_RET((int) stub_bytes, 0);

	TEST_CASE("a flush sends both pending replies");
	stub->write = stub_write_all;
	TEST_CHECK_RET((int) fr_bio_write(dedup, NULL, NULL, SIZE_MAX), 0);
	TEST_CHECK_RET((int) stub_bytes, (int) (2 * sizeof(reply)));

	TEST_CASE("another flush has nothing to send");
	TEST_CHECK_RET((int) fr_bio_write(dedup, NULL, NULL, SIZE_MAX), 0);
	TEST_CHECK_RET((int) stub_bytes, (int) (2 * sizeof(reply)));

	TEST_CASE("the dedup entries then expire once the lifetime is over");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 2);

done:
	talloc_free(ctx);
}

/** When the next bio blocks again part way through a flush, the rest of the replies stay pending.
 */
static void test_flush_blocks_again(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup, *stub;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);
	stub_waiting = 0;

	TEST_CHECK(test_pending_reply(dedup, stub, buffer, sizeof(buffer)));
	TEST_CHECK(test_pending_reply(dedup, stub, buffer, sizeof(buffer)));

	TEST_CASE("the stub transport accepts one reply, so the flush reports that writes are still blocked");
	stub->write = stub_write_buffered;
	TEST_CHECK_RET((int) fr_bio_write(dedup, NULL, NULL, SIZE_MAX), (int) fr_bio_error(IO_WOULD_BLOCK));
	TEST_CHECK_RET((int) stub_waiting, (int) sizeof(reply));

	TEST_CASE("the next flush sends both replies, and leaves nothing waiting in the stub transport");
	TEST_CHECK_RET((int) fr_bio_write(dedup, NULL, NULL, SIZE_MAX), 0);
	TEST_CHECK_RET((int) stub_bytes, (int) (2 * sizeof(reply)));
	TEST_CHECK_RET((int) stub_waiting, 0);

done:
	talloc_free(ctx);
}

/** When the stub transport writes only part of a pending reply, the next resume writes the rest.
 */
static void test_resume_partial(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup, *stub;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	TEST_CHECK(test_pending_reply(dedup, stub, buffer, sizeof(buffer)));

	TEST_CASE("the stub transport accepts one byte, so write_resume reports that writes are still blocked");
	stub->write = stub_write_one;
	TEST_CHECK_RET(test_write_resume(dedup), 0);
	TEST_CHECK_RET((int) stub_bytes, 1);

	TEST_CASE("the next write_resume call sends the rest of the reply exactly once");
	stub->write = stub_write_all;
	TEST_CHECK_RET(test_write_resume(dedup), 1);
	TEST_CHECK_RET((int) stub_bytes, (int) sizeof(reply));

done:
	talloc_free(ctx);
}

/** Read a request, and leave the reply partially written, i.e. the stub transport accepted one byte.
 */
static bool test_partial_reply(fr_bio_t *dedup, fr_bio_t *stub, uint8_t *buffer, size_t size)
{
	if (!test_pending_reply(dedup, stub, buffer, size)) return false;

	stub->write = stub_write_one;
	return (test_write_resume(dedup) == 0) && (stub_bytes == 1);
}

/** Flush a four byte write, when the stub transport has accepted one byte, and accepts one byte at a time.
 */
static void test_flush_one_byte(fr_bio_t *dedup)
{
	TEST_CASE("a flush which writes only part of the remaining data reports that writes are still blocked");
	TEST_CHECK_RET((int) fr_bio_write(dedup, NULL, NULL, SIZE_MAX), (int) fr_bio_error(IO_WOULD_BLOCK));
	TEST_CHECK_RET((int) stub_bytes, 2);
	TEST_CHECK_RET((int) fr_bio_write(dedup, NULL, NULL, SIZE_MAX), (int) fr_bio_error(IO_WOULD_BLOCK));
	TEST_CHECK_RET((int) stub_bytes, 3);

	TEST_CASE("the flush which writes the last byte reports that nothing is left to write");
	TEST_CHECK_RET((int) fr_bio_write(dedup, NULL, NULL, SIZE_MAX), 0);
	TEST_CHECK_RET((int) stub_bytes, 4);
}

/** A flush returns 0 only after all of a partially written reply has been written.
 */
static void test_flush_partial(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup, *stub;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;

	stub->write = stub_write_one;
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), 1);
	test_flush_one_byte(dedup);

	TEST_CASE("the dedup entry then expires once the lifetime is over");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 1);

done:
	talloc_free(ctx);
}

/** A flush returns 0 only after all of some partially written data, which has no dedup entry, has been written.
 */
static void test_flush_partial_untracked(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	fr_bio_next(dedup)->write = stub_write_one;
	TEST_CHECK(fr_bio_write(dedup, &packet_ctx, reply, sizeof(reply)) > 0);
	test_flush_one_byte(dedup);

done:
	talloc_free(ctx);
}

/** fr_bio_dedup_respond() writes no reply for an entry marked with fr_bio_dedup_no_reply(), and the entry
 *  expires with reason FR_BIO_DEDUP_NO_REPLY.
 */
static void test_no_reply_expires(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;

	TEST_CASE("fr_bio_dedup_no_reply() marks an active entry as \"no reply\"");
	TEST_CHECK_RET(fr_bio_dedup_no_reply(dedup, saved_item), 0);

	TEST_CASE("fr_bio_dedup_respond() writes nothing");
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), 0);
	TEST_CHECK_RET((int) stub_bytes, 0);

	TEST_CASE("the entry is kept until the lifetime is over, and then expires with reason NO_REPLY");
	TEST_CHECK_RET(no_reply_count, 0);
	test_run_timers(&cfg);
	TEST_CHECK_RET(no_reply_count, 1);
	TEST_CHECK_RET(expired_count, 0);

done:
	talloc_free(ctx);
}

/** fr_bio_write() discards the reply for an entry marked with fr_bio_dedup_no_reply(), and reports
 *  that the reply has been written.
 */
static void test_no_reply_write(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;

	TEST_CHECK_RET(fr_bio_dedup_no_reply(dedup, saved_item), 0);

	TEST_CASE("fr_bio_write() returns the full size, and writes nothing");
	TEST_CHECK_RET((int) fr_bio_write(dedup, &packet_ctx, reply, sizeof(reply)), (int) sizeof(reply));
	TEST_CHECK_RET((int) stub_bytes, 0);

	TEST_CASE("the entry expires with reason NO_REPLY");
	test_run_timers(&cfg);
	TEST_CHECK_RET(no_reply_count, 1);

done:
	talloc_free(ctx);
}

/** fr_bio_dedup_conflict() on an active entry.  The reply is never written, and fr_bio_dedup_respond()
 *  releases the entry.
 */
static void test_conflict_active(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;

	TEST_CASE("fr_bio_dedup_conflict() marks an active entry as conflicting, and does not release the entry");
	TEST_CHECK_RET(fr_bio_dedup_conflict(dedup, saved_item), 0);
	TEST_CHECK_RET(cancelled_count, 0);

	TEST_CASE("fr_bio_dedup_respond() writes nothing, and releases the entry");
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), 0);
	TEST_CHECK_RET((int) stub_bytes, 0);
	TEST_CHECK_RET(cancelled_count, 1);

	TEST_CASE("no entry is left to expire");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 0);

done:
	talloc_free(ctx);
}

/** fr_bio_write() for an entry marked with fr_bio_dedup_conflict() discards the stale reply.
 */
static void test_conflict_active_write(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;

	TEST_CHECK_RET(fr_bio_dedup_conflict(dedup, saved_item), 0);

	TEST_CASE("fr_bio_write() returns the full size, writes nothing, and releases the entry");
	TEST_CHECK_RET((int) fr_bio_write(dedup, &packet_ctx, reply, sizeof(reply)), (int) sizeof(reply));
	TEST_CHECK_RET((int) stub_bytes, 0);
	TEST_CHECK_RET(cancelled_count, 1);

done:
	talloc_free(ctx);
}

/** A conflict and "no reply" can happen in either order, and fr_bio_dedup_respond() releases the entry.
 */
static void test_conflict_and_no_reply(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	TEST_CASE("fr_bio_dedup_no_reply(), then fr_bio_dedup_conflict()");
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;
	TEST_CHECK_RET(fr_bio_dedup_no_reply(dedup, saved_item), 0);
	TEST_CHECK_RET(fr_bio_dedup_conflict(dedup, saved_item), 0);
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), 0);
	TEST_CHECK_RET(cancelled_count, 1);

	TEST_CASE("fr_bio_dedup_conflict(), then fr_bio_dedup_no_reply()");
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;
	TEST_CHECK_RET(fr_bio_dedup_conflict(dedup, saved_item), 0);
	TEST_CHECK_RET(fr_bio_dedup_no_reply(dedup, saved_item), 0);
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), 0);
	TEST_CHECK_RET(cancelled_count, 2);

	TEST_CASE("no reply was written, and no entry is left to expire");
	TEST_CHECK_RET((int) stub_bytes, 0);
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count + no_reply_count, 0);

done:
	talloc_free(ctx);
}

/** fr_bio_dedup_conflict() releases an entry which already has a reply, or which is waiting to expire
 *  after fr_bio_dedup_no_reply().
 */
static void test_conflict_finished(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	TEST_CASE("a replied entry is released immediately");
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), (int) sizeof(reply));
	TEST_CHECK_RET(fr_bio_dedup_conflict(dedup, saved_item), 0);
	TEST_CHECK_RET(cancelled_count, 1);

	TEST_CASE("a \"no reply\" entry in the expiry tree is released immediately");
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;
	TEST_CHECK_RET(fr_bio_dedup_no_reply(dedup, saved_item), 0);
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), 0);
	TEST_CHECK_RET(fr_bio_dedup_conflict(dedup, saved_item), 0);
	TEST_CHECK_RET(cancelled_count, 2);

	TEST_CASE("no entry is left to expire");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count + no_reply_count, 0);

done:
	talloc_free(ctx);
}

/** fr_bio_dedup_conflict() removes a pending reply from the pending list, and releases the entry.
 */
static void test_conflict_pending(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup, *stub;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	TEST_CHECK(test_pending_reply(dedup, stub, buffer, sizeof(buffer)));

	TEST_CASE("fr_bio_dedup_conflict() releases the pending entry");
	TEST_CHECK_RET(fr_bio_dedup_conflict(dedup, saved_item), 0);
	TEST_CHECK_RET(cancelled_count, 1);

	TEST_CASE("write_resume has nothing to write");
	stub->write = stub_write_all;
	TEST_CHECK_RET(test_write_resume(dedup), 1);
	TEST_CHECK_RET((int) stub_bytes, 0);

done:
	talloc_free(ctx);
}

/** fr_bio_dedup_conflict() on a partially written reply lets the rest of the reply be written, and the
 *  entry then goes back to the free list.
 */
static void test_conflict_partial(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup, *stub;
	fr_bio_dedup_entry_t	*item;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	TEST_CHECK(test_partial_reply(dedup, stub, buffer, sizeof(buffer)));
	item = saved_item;
	if (!item) goto done;

	TEST_CASE("fr_bio_dedup_conflict() cancels the partially written entry");
	TEST_CHECK_RET(fr_bio_dedup_conflict(dedup, item), 0);
	TEST_CHECK_RET(cancelled_count, 1);

	TEST_CASE("fr_bio_dedup_respond() on the cancelled entry reports the full reply as written");
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, item), (int) sizeof(reply));
	TEST_CHECK_RET((int) stub_bytes, 1);

	TEST_CASE("write_resume writes the rest of the reply exactly once");
	stub->write = stub_write_all;
	TEST_CHECK_RET(test_write_resume(dedup), 1);
	TEST_CHECK_RET((int) stub_bytes, (int) sizeof(reply));

	TEST_CASE("the entry is back on the free list, so both entries can be used again");
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));

done:
	talloc_free(ctx);
}

/** fr_bio_shutdown_discard() releases an entry whose reply is partially written.
 *
 *  A partially written entry is in no list or tree.  fr_bio_dedup_discard() puts the entry back on the
 *  active list, so that fr_bio_dedup_shutdown() releases the entry.  If fr_bio_dedup_discard() only
 *  cleared `partial`, nothing would release the entry.
 */
static void test_discard_partial(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup, *stub;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	TEST_CHECK(test_partial_reply(dedup, stub, buffer, sizeof(buffer)));
	TEST_CHECK_RET(cancelled_count, 0);

	TEST_CASE("the discard releases the partially written entry, and writes nothing more");
	TEST_CHECK(fr_bio_shutdown_discard(dedup) == 0);
	TEST_CHECK_RET(cancelled_count, 1);
	TEST_CHECK_RET((int) stub_bytes, 1);

done:
	talloc_free(ctx);
}

/** fr_bio_shutdown_discard() does not release a cancelled, partially written entry a second time.
 */
static void test_discard_partial_cancelled(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup, *stub;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	TEST_CHECK(test_partial_reply(dedup, stub, buffer, sizeof(buffer)));
	if (!saved_item) goto done;

	TEST_CASE("fr_bio_dedup_conflict() cancels and releases the partially written entry");
	TEST_CHECK_RET(fr_bio_dedup_conflict(dedup, saved_item), 0);
	TEST_CHECK_RET(cancelled_count, 1);

	TEST_CASE("the discard does not release the entry again, and writes nothing more");
	TEST_CHECK(fr_bio_shutdown_discard(dedup) == 0);
	TEST_CHECK_RET(cancelled_count, 1);
	TEST_CHECK_RET((int) stub_bytes, 1);

done:
	talloc_free(ctx);
}

/** A partially written reply gets its lifetime from when the write finishes, not from when the reply was
 *  queued.
 */
static void test_partial_lifetime_from_write(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup, *stub;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	TEST_CHECK(test_partial_reply(dedup, stub, buffer, sizeof(buffer)));
	if (!saved_item) goto done;

	TEST_CASE("fr_bio_dedup_entry_extend() moves the expiry time of the partial entry to now");
	TEST_CHECK_RET(fr_bio_dedup_entry_extend(dedup, saved_item, fr_time()), 0);

	TEST_CASE("finishing the write keeps the entry, with a new lifetime");
	stub->write = stub_write_all;
	TEST_CHECK_RET(test_write_resume(dedup), 1);
	TEST_CHECK_RET((int) stub_bytes, (int) sizeof(reply));
	TEST_CHECK_RET(expired_count, 0);

	TEST_CASE("the entry expires once the new lifetime is over");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 1);

done:
	talloc_free(ctx);
}

/** Calling fr_bio_dedup_respond() again for a replied entry writes the cached reply again, and the entry
 *  still expires once.
 */
static void test_duplicate_reply(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;

	TEST_CASE("fr_bio_dedup_respond() writes the reply, and then writes the duplicate reply");
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), (int) sizeof(reply));
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), (int) sizeof(reply));
	TEST_CHECK_RET((int) stub_bytes, (int) (2 * sizeof(reply)));

	TEST_CASE("the entry expires once");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 1);

done:
	talloc_free(ctx);
}

/** A duplicate reply keeps a later expiry time which was set by fr_bio_dedup_entry_extend().
 */
static void test_duplicate_keeps_extended(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	fr_time_t		when;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;

	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), (int) sizeof(reply));

	TEST_CASE("fr_bio_dedup_entry_extend() moves the expiry time three seconds from now");
	TEST_CHECK_RET(fr_bio_dedup_entry_extend(dedup, saved_item,
						 fr_time_add(fr_time(), fr_time_delta_from_sec(3))), 0);

	TEST_CASE("a duplicate reply does not move the expiry time back to the one second lifetime");
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), (int) sizeof(reply));

	when = fr_time_add(fr_time(), fr_time_delta_from_sec(2));
	(void) fr_timer_list_run(cfg.el->tl, &when);
	TEST_CHECK_RET(expired_count, 0);

	TEST_CASE("the entry expires at the extended expiry time");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 1);

done:
	talloc_free(ctx);
}

/** fr_bio_write() with no dedup entry writes the data as un-tracked data.
 */
static void test_write_untracked(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	TEST_CASE("get_item returns NULL, and fr_bio_write() still writes the data");
	TEST_CHECK_RET((int) fr_bio_write(dedup, &packet_ctx, reply, sizeof(reply)), (int) sizeof(reply));
	TEST_CHECK_RET((int) stub_bytes, (int) sizeof(reply));

	TEST_CASE("nothing expires");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 0);

done:
	talloc_free(ctx);
}

/** A pending reply expires while the stub transport is still blocked, and the reply is never written.
 */
static void test_pending_expires(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup, *stub;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	TEST_CHECK(test_pending_reply(dedup, stub, buffer, sizeof(buffer)));

	TEST_CASE("the pending entry expires when the lifetime is over, while writes are still blocked");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 1);

	TEST_CASE("write_resume has nothing to write");
	stub->write = stub_write_all;
	TEST_CHECK_RET(test_write_resume(dedup), 1);
	TEST_CHECK_RET((int) stub_bytes, 0);

done:
	talloc_free(ctx);
}

/** A duplicate reply which goes on the pending list expires while the stub transport is still blocked.
 */
static void test_pending_duplicate_expires(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup, *stub;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;

	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), (int) sizeof(reply));

	TEST_CASE("a duplicate reply written while the stub transport is blocked goes on the pending list");
	stub->write = stub_write_block;
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), (int) sizeof(reply));
	TEST_CHECK_RET((int) stub_bytes, (int) sizeof(reply));

	TEST_CASE("the entry expires exactly once, while writes are still blocked");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 1);

	TEST_CASE("write_resume does not write the duplicate reply");
	stub->write = stub_write_all;
	TEST_CHECK_RET(test_write_resume(dedup), 1);
	TEST_CHECK_RET((int) stub_bytes, (int) sizeof(reply));

done:
	talloc_free(ctx);
}

/** fr_bio_dedup_entry_extend() changes the expiry time of a pending entry.
 */
static void test_pending_extend(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup, *stub;
	fr_time_t		when;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	TEST_CHECK(test_pending_reply(dedup, stub, buffer, sizeof(buffer)));
	if (!saved_item) goto done;

	TEST_CASE("fr_bio_dedup_entry_extend() moves the expiry time of the pending entry three seconds from now");
	TEST_CHECK_RET(fr_bio_dedup_entry_extend(dedup, saved_item,
						 fr_time_add(fr_time(), fr_time_delta_from_sec(3))), 0);

	TEST_CASE("the pending entry does not expire at the one second lifetime");
	when = fr_time_add(fr_time(), fr_time_delta_from_sec(2));
	(void) fr_timer_list_run(cfg.el->tl, &when);
	TEST_CHECK_RET(expired_count, 0);

	TEST_CASE("the pending entry expires at the extended expiry time");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 1);

done:
	talloc_free(ctx);
}

/** Because an expired pending entry goes back to the free list, the dedup bio does not run out of entries
 *  while the stub transport is blocked.
 */
static void test_pending_entries_reused(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup, *stub;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	TEST_CASE("both entries of the dedup bio hold pending replies");
	TEST_CHECK(test_pending_reply(dedup, stub, buffer, sizeof(buffer)));
	TEST_CHECK(test_pending_reply(dedup, stub, buffer, sizeof(buffer)));

	TEST_CASE("the dedup bio has no free entry for a third request, so reads are paused");
	TEST_CHECK_RET((int) fr_bio_read(dedup, &packet_ctx, buffer, sizeof(buffer)), -2);

	TEST_CASE("both pending entries expire while writes are still blocked");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 2);

	TEST_CASE("both entries can be used again");
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));

done:
	talloc_free(ctx);
}

/** A replied entry with an extended expiry time keeps that time when a duplicate reply goes on the pending
 *  list, and after the duplicate reply has been written.
 */
static void test_pending_keeps_extended(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup, *stub;
	fr_time_t		when;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;

	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), (int) sizeof(reply));

	TEST_CASE("fr_bio_dedup_entry_extend() moves the expiry time three seconds from now");
	TEST_CHECK_RET(fr_bio_dedup_entry_extend(dedup, saved_item,
						 fr_time_add(fr_time(), fr_time_delta_from_sec(3))), 0);

	TEST_CASE("a duplicate reply goes on the pending list, and the entry keeps the extended expiry time");
	stub->write = stub_write_block;
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), (int) sizeof(reply));

	when = fr_time_add(fr_time(), fr_time_delta_from_sec(2));
	(void) fr_timer_list_run(cfg.el->tl, &when);
	TEST_CHECK_RET(expired_count, 0);

	TEST_CASE("writing the duplicate reply does not move the expiry time back to the one second lifetime");
	stub->write = stub_write_all;
	TEST_CHECK_RET(test_write_resume(dedup), 1);
	TEST_CHECK_RET((int) stub_bytes, (int) (2 * sizeof(reply)));

	when = fr_time_add(fr_time(), fr_time_delta_from_sec(2));
	(void) fr_timer_list_run(cfg.el->tl, &when);
	TEST_CHECK_RET(expired_count, 0);

	TEST_CASE("the entry expires at the extended expiry time");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 1);

done:
	talloc_free(ctx);
}

/** Freeing the dedup bio calls the release callback exactly once for a pending entry, with reason
 *  FR_BIO_DEDUP_CANCELLED.
 */
static void test_pending_shutdown(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup, *stub;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	TEST_CHECK(test_pending_reply(dedup, stub, buffer, sizeof(buffer)));

	TEST_CASE("freeing the dedup bio cancels the pending entry exactly once");
	talloc_free(dedup);
	TEST_CHECK_RET(cancelled_count, 1);
	TEST_CHECK_RET(expired_count, 0);

done:
	talloc_free(ctx);
}

/** Freeing the dedup bio calls the release callback exactly once for a partially written entry.
 */
static void test_partial_shutdown(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup, *stub;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	TEST_CHECK(test_partial_reply(dedup, stub, buffer, sizeof(buffer)));

	TEST_CASE("freeing the dedup bio cancels the partially written entry exactly once");
	talloc_free(dedup);
	TEST_CHECK_RET(cancelled_count, 1);
	TEST_CHECK_RET(expired_count, 0);

done:
	talloc_free(ctx);
}

/** Freeing the dedup bio does not call the release callback again for a partially written entry which
 *  fr_bio_dedup_conflict() has already cancelled.
 */
static void test_cancelled_partial_shutdown(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup, *stub;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	TEST_CHECK(test_partial_reply(dedup, stub, buffer, sizeof(buffer)));
	if (!saved_item) goto done;

	TEST_CASE("fr_bio_dedup_conflict() cancels the partially written entry, and calls the release callback");
	TEST_CHECK_RET(fr_bio_dedup_conflict(dedup, saved_item), 0);
	TEST_CHECK_RET(cancelled_count, 1);

	TEST_CASE("freeing the dedup bio does not call the release callback again");
	talloc_free(dedup);
	TEST_CHECK_RET(cancelled_count, 1);

done:
	talloc_free(ctx);
}

/** The dedup bio starts with no entries, allocates an entry when the free list is empty, and reuses an
 *  entry from the free list.
 */
static void test_entries_on_demand(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	fr_bio_dedup_entry_t	*first;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	TEST_CASE("a new dedup bio has no entries");
	TEST_CHECK_RET(test_count_entries(dedup), 0);

	TEST_CASE("reading a request allocates one entry");
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	first = saved_item;
	if (!first) goto done;
	TEST_CHECK_RET(test_count_entries(dedup), 1);

	TEST_CASE("an expired entry goes into the free list, and is not freed");
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, first), (int) sizeof(reply));
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 1);
	TEST_CHECK_RET(test_count_entries(dedup), 1);

	TEST_CASE("the next request reuses the entry from the free list");
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	TEST_CHECK(saved_item == first);
	TEST_CHECK_RET(test_count_entries(dedup), 1);

done:
	talloc_free(ctx);
}

/** With max_free set to zero, the free list holds at most 1024 entries.  The dedup bio frees each
 *  released entry after that.
 */
#define TEST_NUM_ENTRIES (1100)
static void test_free_list_max(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	uint8_t			buffer[64];
	int			i;

	dedup = test_dedup_alloc_max(ctx, &cfg, TEST_NUM_ENTRIES);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	TEST_CASE("each request which is in use has its own entry");
	for (i = 0; i < TEST_NUM_ENTRIES; i++) {
		if (!test_read_request(dedup, buffer, sizeof(buffer))) break;
		if (fr_bio_dedup_respond(dedup, saved_item) != (ssize_t) sizeof(reply)) break;
	}
	TEST_CHECK_RET(i, TEST_NUM_ENTRIES);
	TEST_CHECK_RET(test_count_entries(dedup), TEST_NUM_ENTRIES);

	TEST_CASE("when all of the entries expire, the free list keeps 1024 entries, and the rest are freed");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, TEST_NUM_ENTRIES);
	TEST_CHECK_RET(test_count_entries(dedup), 1024);

	TEST_CASE("the dedup bio can still allocate entries up to max_active");
	for (i = 0; i < TEST_NUM_ENTRIES; i++) {
		if (!test_read_request(dedup, buffer, sizeof(buffer))) break;
	}
	TEST_CHECK_RET(i, TEST_NUM_ENTRIES);
	TEST_CHECK_RET(test_count_entries(dedup), TEST_NUM_ENTRIES);

done:
	talloc_free(ctx);
}

/** The free list holds at most max_free entries.
 */
static void test_free_list_configured(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = { .max_free = 3 };
	fr_bio_t		*dedup;
	uint8_t			buffer[64];
	int			i;

	dedup = test_dedup_alloc_max(ctx, &cfg, 10);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	TEST_CASE("each request which is in use has its own entry");
	for (i = 0; i < 10; i++) {
		if (!test_read_request(dedup, buffer, sizeof(buffer))) break;
		if (fr_bio_dedup_respond(dedup, saved_item) != (ssize_t) sizeof(reply)) break;
	}
	TEST_CHECK_RET(i, 10);
	TEST_CHECK_RET(test_count_entries(dedup), 10);

	TEST_CASE("when all of the entries expire, the free list keeps max_free entries");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 10);
	TEST_CHECK_RET(test_count_entries(dedup), 3);

done:
	talloc_free(ctx);
}

/** The dedup bio removes entries from the application's dedup tree.
 *
 *  Two requests have the same key.  The dedup bio calls fr_bio_dedup_conflict() on the older entry,
 *  which removes the older entry from the dedup tree.  The dedup bio then inserts the newer entry.
 *  When the older request finishes, the dedup bio releases the older entry, and the newer entry stays in
 *  the dedup tree.  The newer entry leaves the dedup tree when the newer entry expires.
 */
static void test_conflict_tree(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	fr_bio_dedup_entry_t	*older, *newer;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	same_key = true;

	TEST_CASE("the older request is in the dedup tree");
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	older = saved_item;
	if (!older) goto done;
	TEST_CHECK(fr_rb_node_inline_in_tree(&older->dedup));

	TEST_CASE("a newer request with the same key replaces the older entry in the dedup tree");
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	newer = saved_item;
	if (!newer || (newer == older)) goto done;
	TEST_CHECK(!fr_rb_node_inline_in_tree(&older->dedup));
	TEST_CHECK(fr_rb_node_inline_in_tree(&newer->dedup));
	TEST_CHECK_RET(cancelled_count, 0);

	TEST_CASE("the older request finishes, and the dedup bio releases the older entry without writing");
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, older), 0);
	TEST_CHECK_RET(cancelled_count, 1);
	TEST_CHECK_RET((int) stub_bytes, 0);

	TEST_CASE("the newer entry is still in the dedup tree");
	TEST_CHECK(fr_rb_node_inline_in_tree(&newer->dedup));

	TEST_CASE("the newer entry leaves the dedup tree when the newer entry expires");
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, newer), (int) sizeof(reply));
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 1);
	TEST_CHECK(!fr_rb_node_inline_in_tree(&newer->dedup));

done:
	talloc_free(ctx);
}

/** Freeing the dedup bio releases every entry.  The release callback checks that the dedup bio has
 *  removed each entry from the dedup tree.
 */
static void test_shutdown_tree(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	TEST_CASE("one replied entry and one active entry are in the dedup tree");
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), (int) sizeof(reply));
	TEST_CHECK(fr_rb_node_inline_in_tree(&saved_item->dedup));
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	TEST_CHECK(fr_rb_node_inline_in_tree(&saved_item->dedup));

	TEST_CASE("freeing the dedup bio releases both entries");
	talloc_free(dedup);
	TEST_CHECK_RET(cancelled_count, 2);

done:
	talloc_free(ctx);
}

/** Read a request which the dedup bio discards.  fr_bio_read() returns 0, and the dedup bio does not call
 *  the receive callback.
 */
static bool test_read_discarded(fr_bio_t *dedup, uint8_t *buffer, size_t size)
{
	int count = receive_count;

	saved_item = NULL;

	if (fr_bio_read(dedup, &packet_ctx, buffer, size) != 0) return false;

	return (receive_count == count) && !saved_item;
}

/** When the `dedup_ctx` callback returns NULL, the dedup bio discards the packet, and the entry goes back to
 *  the free list.
 */
static void test_dedup_ctx_discard(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	TEST_CASE("the dedup bio discards a packet with no dedup context, and does not call receive");
	discard_packet = true;
	TEST_CHECK(test_read_discarded(dedup, buffer, sizeof(buffer)));
	TEST_CHECK_RET(receive_count, 0);

	TEST_CASE("the entry is on the free list, and the next read uses the same entry");
	TEST_CHECK_RET(test_count_entries(dedup), 1);
	discard_packet = false;
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	TEST_CHECK_RET(test_count_entries(dedup), 1);
	TEST_CHECK_RET(receive_count, 1);

done:
	talloc_free(ctx);
}

/** The dedup bio discards a duplicate of an entry which the application has not replied to.  The dedup bio
 *  does not write the reply, even when the application has set the `reply` field of the entry.
 */
static void test_duplicate_active(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	fr_bio_dedup_entry_t	*item;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	same_key = true;
	same_contents = true;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	item = saved_item;
	if (!item) goto done;

	TEST_CASE("the duplicate is discarded, and the reply is not written");
	TEST_CHECK(test_read_discarded(dedup, buffer, sizeof(buffer)));
	TEST_CHECK_RET(receive_count, 1);
	TEST_CHECK_RET((int) stub_bytes, 0);

	TEST_CASE("the dedup context of the duplicate is freed with the discarded entry");
	TEST_CHECK(dedup_ctx_parent != item);
	TEST_CHECK_RET((int) talloc_total_blocks(dedup_ctx_parent), 1);

	TEST_CASE("the original entry is still in the dedup tree, and is still active");
	TEST_CHECK(fr_rb_node_inline_in_tree(&item->dedup));
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, item), (int) sizeof(reply));
	TEST_CHECK_RET((int) stub_bytes, (int) sizeof(reply));

done:
	talloc_free(ctx);
}

/** The dedup bio discards a duplicate of an entry in #FR_BIO_DEDUP_STATE_ACTIVE_NO_REPLY, and the entry
 *  stays in the active list.
 */
static void test_duplicate_no_reply(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	fr_bio_dedup_entry_t	*item;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	same_key = true;
	same_contents = true;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	item = saved_item;
	if (!item) goto done;
	TEST_CHECK_RET(fr_bio_dedup_no_reply(dedup, item), 0);

	TEST_CASE("the duplicate is discarded, and nothing is written");
	TEST_CHECK(test_read_discarded(dedup, buffer, sizeof(buffer)));
	TEST_CHECK_RET((int) stub_bytes, 0);

	TEST_CASE("the entry is still active, so the entry does not expire");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count + no_reply_count, 0);

	TEST_CASE("the entry expires after the application finishes the request");
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, item), 0);
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count + no_reply_count, 1);
	TEST_CHECK_RET((int) stub_bytes, 0);

done:
	talloc_free(ctx);
}

/** The dedup bio discards a duplicate of a replied entry, and writes the reply again.
 */
static void test_duplicate_replied(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	same_key = true;
	same_contents = true;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), (int) sizeof(reply));

	TEST_CASE("the duplicate is discarded, and the reply is written again");
	TEST_CHECK(test_read_discarded(dedup, buffer, sizeof(buffer)));
	TEST_CHECK_RET((int) stub_bytes, (int) (2 * sizeof(reply)));
	TEST_CHECK_RET(receive_count, 1);

	TEST_CASE("the entry expires once");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 1);

done:
	talloc_free(ctx);
}

/** Run every timer which is due within `msec` milliseconds from now.
 */
static void test_run_timers_msec(fr_bio_dedup_config_t *cfg, int64_t msec)
{
	fr_time_t when = fr_time_add(fr_time(), fr_time_delta_from_msec(msec));

	(void) fr_timer_list_run(cfg->el->tl, &when);
}

/** fr_bio_dedup_entry_extend() resets the timer when the entry becomes the first entry to expire.
 */
static void test_extend_before_first(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	fr_bio_dedup_entry_t	*second;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), (int) sizeof(reply));

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	second = saved_item;
	if (!second) goto done;
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, second), (int) sizeof(reply));

	TEST_CASE("fr_bio_dedup_entry_extend() moves the second entry before the first entry");
	TEST_CHECK_RET(fr_bio_dedup_entry_extend(dedup, second,
						 fr_time_add(fr_time(), fr_time_delta_from_msec(100))), 0);

	TEST_CASE("the second entry expires at its new expiry time, before the first entry");
	test_run_timers_msec(&cfg, 500);
	TEST_CHECK_RET(expired_count, 1);

	TEST_CASE("the first entry expires at its own expiry time");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 2);

done:
	talloc_free(ctx);
}

/** A duplicate of a "no reply" entry which is waiting to expire keeps the entry for at least another second.
 */
static void test_duplicate_extends_no_reply(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = { .lifetime = fr_time_delta_from_msec(100) };
	fr_bio_t		*dedup;
	fr_bio_dedup_entry_t	*item;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	same_key = true;
	same_contents = true;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	item = saved_item;
	if (!item) goto done;
	TEST_CHECK_RET(fr_bio_dedup_no_reply(dedup, item), 0);
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, item), 0);

	TEST_CASE("the duplicate is discarded, and nothing is written");
	TEST_CHECK(test_read_discarded(dedup, buffer, sizeof(buffer)));
	TEST_CHECK_RET((int) stub_bytes, 0);

	TEST_CASE("the entry does not expire at the 100ms lifetime");
	test_run_timers_msec(&cfg, 500);
	TEST_CHECK_RET(no_reply_count, 0);

	TEST_CASE("the entry expires one second after the duplicate");
	test_run_timers(&cfg);
	TEST_CHECK_RET(no_reply_count, 1);

done:
	talloc_free(ctx);
}

/** A duplicate of a replied entry keeps the entry for at least another second, even when the lifetime is
 *  shorter.
 */
static void test_duplicate_extends_replied(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = { .lifetime = fr_time_delta_from_msec(100) };
	fr_bio_t		*dedup;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	same_key = true;
	same_contents = true;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), (int) sizeof(reply));

	TEST_CASE("the duplicate is discarded, and the reply is written again");
	TEST_CHECK(test_read_discarded(dedup, buffer, sizeof(buffer)));
	TEST_CHECK_RET((int) stub_bytes, (int) (2 * sizeof(reply)));

	TEST_CASE("the entry does not expire at the 100ms lifetime");
	test_run_timers_msec(&cfg, 500);
	TEST_CHECK_RET(expired_count, 0);

	TEST_CASE("the entry expires one second after the duplicate");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 1);

done:
	talloc_free(ctx);
}

/** A duplicate which arrives while writes are blocked keeps the entry for at least another second, so the
 *  duplicate reply is written when writes resume.
 */
static void test_duplicate_extends_pending(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = { .lifetime = fr_time_delta_from_msec(100) };
	fr_bio_t		*dedup, *stub;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	same_key = true;
	same_contents = true;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), (int) sizeof(reply));

	TEST_CASE("a duplicate which arrives while the stub transport is blocked puts the reply on the pending list");
	stub->write = stub_write_block;
	TEST_CHECK(test_read_discarded(dedup, buffer, sizeof(buffer)));
	TEST_CHECK_RET((int) stub_bytes, (int) sizeof(reply));

	TEST_CASE("the pending entry does not expire at the 100ms lifetime");
	test_run_timers_msec(&cfg, 500);
	TEST_CHECK_RET(expired_count, 0);

	TEST_CASE("write_resume writes the duplicate reply");
	stub->write = stub_write_all;
	TEST_CHECK_RET(test_write_resume(dedup), 1);
	TEST_CHECK_RET((int) stub_bytes, (int) (2 * sizeof(reply)));

done:
	talloc_free(ctx);
}

/** A duplicate of an active entry keeps the entry for at least one second after the duplicate, even when
 *  the reply arrives later and the lifetime is shorter.
 */
static void test_duplicate_extends_active(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = { .lifetime = fr_time_delta_from_msec(100) };
	fr_bio_t		*dedup;
	fr_bio_dedup_entry_t	*item;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	same_key = true;
	same_contents = true;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	item = saved_item;
	if (!item) goto done;

	TEST_CASE("the duplicate of the active entry is discarded");
	TEST_CHECK(test_read_discarded(dedup, buffer, sizeof(buffer)));

	TEST_CASE("the entry does not expire at the 100ms lifetime after the reply");
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, item), (int) sizeof(reply));
	test_run_timers_msec(&cfg, 500);
	TEST_CHECK_RET(expired_count, 0);

	TEST_CASE("the entry expires one second after the duplicate");
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 1);

done:
	talloc_free(ctx);
}

/** A duplicate of an active entry keeps the entry for at least one second after the duplicate, when the
 *  reply goes on the pending list because writes are blocked.
 */
static void test_duplicate_extends_active_pending(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = { .lifetime = fr_time_delta_from_msec(100) };
	fr_bio_t		*dedup, *stub;
	fr_bio_dedup_entry_t	*item;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	same_key = true;
	same_contents = true;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	item = saved_item;
	if (!item) goto done;

	TEST_CASE("the duplicate of the active entry is discarded");
	TEST_CHECK(test_read_discarded(dedup, buffer, sizeof(buffer)));

	TEST_CASE("the reply goes on the pending list, and does not expire at the 100ms lifetime");
	stub->write = stub_write_block;
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, item), (int) sizeof(reply));
	test_run_timers_msec(&cfg, 500);
	TEST_CHECK_RET(expired_count, 0);

	TEST_CASE("write_resume writes the reply");
	stub->write = stub_write_all;
	TEST_CHECK_RET(test_write_resume(dedup), 1);
	TEST_CHECK_RET((int) stub_bytes, (int) sizeof(reply));

done:
	talloc_free(ctx);
}

/** An active entry which received a duplicate can still be marked as "no reply".  The entry keeps the time
 *  which the duplicate saved, and expires one second after the duplicate, even though the lifetime is
 *  shorter.
 */
static void test_duplicate_active_then_no_reply(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = { .lifetime = fr_time_delta_from_msec(100) };
	fr_bio_t		*dedup;
	fr_bio_dedup_entry_t	*item;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	same_key = true;
	same_contents = true;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	item = saved_item;
	if (!item) goto done;

	TEST_CASE("the duplicate of the active entry is discarded");
	TEST_CHECK(test_read_discarded(dedup, buffer, sizeof(buffer)));

	TEST_CASE("the application marks the entry as 'no reply', and the entry does not expire yet");
	TEST_CHECK_RET(fr_bio_dedup_no_reply(dedup, item), 0);
	test_run_timers(&cfg);
	TEST_CHECK_RET(no_reply_count, 0);

	TEST_CASE("the entry does not expire at the 100ms lifetime after the application finishes");
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, item), 0);
	test_run_timers_msec(&cfg, 500);
	TEST_CHECK_RET(no_reply_count, 0);

	TEST_CASE("the entry expires one second after the duplicate, and nothing is written");
	test_run_timers(&cfg);
	TEST_CHECK_RET(no_reply_count, 1);
	TEST_CHECK_RET((int) stub_bytes, 0);

done:
	talloc_free(ctx);
}

/** A duplicate of an entry in #FR_BIO_DEDUP_STATE_ACTIVE_NO_REPLY keeps the entry for at least one second
 *  after the duplicate, once the application finishes.
 */
static void test_duplicate_extends_active_no_reply(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = { .lifetime = fr_time_delta_from_msec(100) };
	fr_bio_t		*dedup;
	fr_bio_dedup_entry_t	*item;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	same_key = true;
	same_contents = true;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	item = saved_item;
	if (!item) goto done;
	TEST_CHECK_RET(fr_bio_dedup_no_reply(dedup, item), 0);

	TEST_CASE("the duplicate of the 'no reply' entry is discarded");
	TEST_CHECK(test_read_discarded(dedup, buffer, sizeof(buffer)));

	TEST_CASE("the entry does not expire at the 100ms lifetime after the application finishes");
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, item), 0);
	test_run_timers_msec(&cfg, 500);
	TEST_CHECK_RET(no_reply_count, 0);

	TEST_CASE("the entry expires one second after the duplicate, and nothing is written");
	test_run_timers(&cfg);
	TEST_CHECK_RET(no_reply_count, 1);
	TEST_CHECK_RET((int) stub_bytes, 0);

done:
	talloc_free(ctx);
}

/** A duplicate which arrives after a conflict is a duplicate of the newer entry.  The older entry is in
 *  #FR_BIO_DEDUP_STATE_CLEANUP, and is not in the dedup tree, so the duplicate does not change the older entry.
 */
static void test_duplicate_skips_cleanup(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	fr_bio_dedup_entry_t	*older, *newer;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc_max(ctx, &cfg, 4);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	same_key = true;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	older = saved_item;
	if (!older) goto done;

	TEST_CASE("a newer request with the same key and different contents conflicts with the older request");
	same_contents = true;
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	newer = saved_item;
	if (!newer || (newer == older)) goto done;
	TEST_CHECK(!fr_rb_node_inline_in_tree(&older->dedup));

	TEST_CASE("a duplicate of the newer request is discarded, and nothing is written");
	TEST_CHECK(test_read_discarded(dedup, buffer, sizeof(buffer)));
	TEST_CHECK_RET(receive_count, 2);
	TEST_CHECK_RET((int) stub_bytes, 0);

	TEST_CASE("the older request finishes, and the dedup bio releases the older entry without writing");
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, older), 0);
	TEST_CHECK_RET(cancelled_count, 1);
	TEST_CHECK_RET((int) stub_bytes, 0);

	TEST_CASE("only the newer entry expires");
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, newer), (int) sizeof(reply));
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 1);

done:
	talloc_free(ctx);
}

/** A duplicate which arrives after a conflict with a partially written entry is a duplicate of the newer
 *  entry.  The older entry is in #FR_BIO_DEDUP_STATE_CANCELLED, and is not in the dedup tree, so the
 *  duplicate does not change the older entry.
 */
static void test_duplicate_skips_cancelled(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup, *stub;
	fr_bio_dedup_entry_t	*older, *newer;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc_max(ctx, &cfg, 4);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	same_key = true;

	TEST_CHECK(test_partial_reply(dedup, stub, buffer, sizeof(buffer)));
	older = saved_item;
	if (!older) goto done;

	TEST_CASE("a newer request with the same key and different contents cancels the partially written entry");
	same_contents = true;
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	newer = saved_item;
	if (!newer || (newer == older)) goto done;
	TEST_CHECK_RET(cancelled_count, 1);

	TEST_CASE("a duplicate of the newer request is discarded, and nothing more is written");
	TEST_CHECK(test_read_discarded(dedup, buffer, sizeof(buffer)));
	TEST_CHECK_RET(receive_count, 2);
	TEST_CHECK_RET((int) stub_bytes, 1);

	TEST_CASE("write_resume writes the rest of the older reply exactly once");
	stub->write = stub_write_all;
	TEST_CHECK_RET(test_write_resume(dedup), 1);
	TEST_CHECK_RET((int) stub_bytes, (int) sizeof(reply));

	TEST_CASE("only the newer entry expires");
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, newer), (int) sizeof(reply));
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 1);

done:
	talloc_free(ctx);
}

/** A duplicate of a request which the application is still processing signals FR_SIGNAL_DUP, for the
 *  entry of the original request.  This is true whether or not the application has marked the entry as
 *  "no reply".
 */
static void test_signal_duplicate_active(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	fr_bio_dedup_entry_t	*item;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	same_key = true;
	same_contents = true;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	item = saved_item;
	if (!item) goto done;

	TEST_CASE("a duplicate of the active entry signals FR_SIGNAL_DUP for the active entry");
	TEST_CHECK(test_read_discarded(dedup, buffer, sizeof(buffer)));
	TEST_CHECK_RET(dup_signal_count, 1);
	TEST_CHECK_RET(cancel_signal_count, 0);
	TEST_CHECK(signal_item == item);

	TEST_CASE("a duplicate of the entry after fr_bio_dedup_no_reply() also signals FR_SIGNAL_DUP");
	TEST_CHECK_RET(fr_bio_dedup_no_reply(dedup, item), 0);
	TEST_CHECK(test_read_discarded(dedup, buffer, sizeof(buffer)));
	TEST_CHECK_RET(dup_signal_count, 2);
	TEST_CHECK(signal_item == item);

	TEST_CASE("a duplicate after the application finishes does not signal");
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, item), 0);
	TEST_CHECK(test_read_discarded(dedup, buffer, sizeof(buffer)));
	TEST_CHECK_RET(dup_signal_count, 2);

done:
	talloc_free(ctx);
}

/** A duplicate of a request which has a reply does not signal, because the application has finished the
 *  request.  The dedup bio writes the reply again instead.
 */
static void test_signal_duplicate_replied(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup, *stub;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;
	stub = fr_bio_next(dedup);

	same_key = true;
	same_contents = true;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), (int) sizeof(reply));

	TEST_CASE("a duplicate of the replied entry writes the reply again, and does not signal");
	TEST_CHECK(test_read_discarded(dedup, buffer, sizeof(buffer)));
	TEST_CHECK_RET((int) stub_bytes, (int) (2 * sizeof(reply)));
	TEST_CHECK_RET(dup_signal_count + cancel_signal_count, 0);

	TEST_CASE("a duplicate of the pending entry does not signal");
	stub->write = stub_write_block;
	TEST_CHECK(test_read_discarded(dedup, buffer, sizeof(buffer)));
	TEST_CHECK_RET(dup_signal_count + cancel_signal_count, 0);

done:
	talloc_free(ctx);
}

/** A newer request which conflicts with a request that the application is still processing signals
 *  FR_SIGNAL_CANCEL, for the entry of the older request.  The older entry is still valid after the signal,
 *  and the application then calls fr_bio_dedup_respond(), which releases the older entry.
 */
static void test_signal_conflict_active(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	fr_bio_dedup_entry_t	*older, *newer;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	same_key = true;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	older = saved_item;
	if (!older) goto done;

	TEST_CASE("a conflicting request signals FR_SIGNAL_CANCEL for the older entry");
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	newer = saved_item;
	if (!newer || (newer == older)) goto done;
	TEST_CHECK_RET(cancel_signal_count, 1);
	TEST_CHECK_RET(dup_signal_count, 0);
	TEST_CHECK(signal_item == older);

	TEST_CASE("the older request finishes, and the dedup bio releases the older entry without writing");
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, older), 0);
	TEST_CHECK_RET(cancelled_count, 1);
	TEST_CHECK_RET((int) stub_bytes, 0);

done:
	talloc_free(ctx);
}

/** A newer request which conflicts with an older request does not signal when the application has finished
 *  the older request, or when the application calls fr_bio_dedup_conflict() itself.
 */
static void test_signal_conflict_finished(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	fr_bio_dedup_entry_t	*item;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc_max(ctx, &cfg, 4);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	same_key = true;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	if (!saved_item) goto done;
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, saved_item), (int) sizeof(reply));

	TEST_CASE("a request which conflicts with a replied entry releases the entry, and does not signal");
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	item = saved_item;
	if (!item) goto done;
	TEST_CHECK_RET(cancelled_count, 1);
	TEST_CHECK_RET(dup_signal_count + cancel_signal_count, 0);

	TEST_CASE("a request which conflicts with a finished 'no reply' entry does not signal");
	TEST_CHECK_RET(fr_bio_dedup_no_reply(dedup, item), 0);
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, item), 0);
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	item = saved_item;
	if (!item) goto done;
	TEST_CHECK_RET(cancelled_count, 2);
	TEST_CHECK_RET(dup_signal_count + cancel_signal_count, 0);

	TEST_CASE("fr_bio_dedup_conflict() called by the application does not signal");
	TEST_CHECK_RET(fr_bio_dedup_conflict(dedup, item), 0);
	TEST_CHECK_RET(dup_signal_count + cancel_signal_count, 0);

done:
	talloc_free(ctx);
}

/** A newer request with the same key, for which the `duplicate_cmp` callback returns non-zero, conflicts
 *  with the older request.  The dedup bio releases an older entry which has a reply immediately.
 */
static void test_conflict_replied(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	fr_bio_dedup_entry_t	*older;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	same_key = true;

	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	older = saved_item;
	if (!older) goto done;
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, older), (int) sizeof(reply));

	TEST_CASE("the newer request is received, and the older entry is released");
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	TEST_CHECK_RET(receive_count, 2);
	TEST_CHECK_RET(cancelled_count, 1);
	TEST_CHECK_RET((int) stub_bytes, (int) sizeof(reply));
	TEST_CHECK(saved_item != older);
	TEST_CHECK(fr_rb_node_inline_in_tree(&saved_item->dedup));
	TEST_CHECK(!fr_rb_node_inline_in_tree(&older->dedup));

done:
	talloc_free(ctx);
}

/*
 *	The `packet_ctx` of the reads in the unconnected tests.  The #fr_bio_fd_packet_ctx_t is not at the
 *	start of the structure, so that the tests check that the dedup bio uses `offset`.
 */
typedef struct {
	int			other;		//!< application data before the fd packet ctx
	fr_bio_fd_packet_ctx_t	fd;		//!< what the fd bio would fill in
} test_packet_ctx_t;

static test_packet_ctx_t	unconnected_ctx;

/** Allocate a dedup bio for an unconnected socket, with at most two entries in use.
 */
static fr_bio_t *test_dedup_alloc_unconnected(TALLOC_CTX *ctx, fr_bio_dedup_config_t *cfg)
{
	return test_dedup_alloc_offset(ctx, cfg, 2, offsetof(test_packet_ctx_t, fd));
}

/** Set the source address of the next read in the unconnected tests.
 */
static void test_set_src(char const *src, uint16_t src_port)
{
	unconnected_ctx.fd.socket = (fr_socket_t) {
		.af = AF_INET,
		.type = SOCK_DGRAM,
		.fd = -1,
	};

	TEST_CHECK(fr_inet_pton(&unconnected_ctx.fd.socket.inet.src_ipaddr, src, -1, AF_INET, false, false) == 0);
	TEST_CHECK(fr_inet_pton(&unconnected_ctx.fd.socket.inet.dst_ipaddr, "192.0.2.100", -1, AF_INET,
				false, false) == 0);
	unconnected_ctx.fd.socket.inet.src_port = src_port;
	unconnected_ctx.fd.socket.inet.dst_port = 1812;
}

/** Read one request with the `packet_ctx` of the unconnected tests.
 */
static ssize_t test_read_unconnected(fr_bio_t *dedup, uint8_t *buffer, size_t size)
{
	saved_item = NULL;

	return fr_bio_read(dedup, &unconnected_ctx, buffer, size);
}

/** For an unconnected socket, two packets with the same key from different addresses have two entries.
 */
static void test_unconnected_different_addr(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	fr_bio_dedup_entry_t	*first;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc_unconnected(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	same_key = true;
	same_contents = true;

	TEST_CASE("the first packet is received");
	test_set_src("192.0.2.1", 1000);
	TEST_CHECK_RET((int) test_read_unconnected(dedup, buffer, sizeof(buffer)), (int) sizeof(request));
	first = saved_item;
	if (!first) goto done;

	TEST_CASE("the same key from a different source port is a new request, and does not conflict");
	test_set_src("192.0.2.1", 1001);
	TEST_CHECK_RET((int) test_read_unconnected(dedup, buffer, sizeof(buffer)), (int) sizeof(request));
	TEST_CHECK(saved_item != NULL);
	TEST_CHECK(saved_item != first);
	TEST_CHECK_RET(receive_count, 2);
	TEST_CHECK_RET(cancelled_count, 0);
	TEST_CHECK(fr_rb_node_inline_in_tree(&first->dedup));

done:
	talloc_free(ctx);
}

/** For an unconnected socket, two packets with the same key from the same address are duplicates.
 */
static void test_unconnected_same_addr(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	uint8_t			buffer[64];

	dedup = test_dedup_alloc_unconnected(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	same_key = true;
	same_contents = true;

	TEST_CASE("the first packet is received");
	test_set_src("192.0.2.1", 1000);
	TEST_CHECK_RET((int) test_read_unconnected(dedup, buffer, sizeof(buffer)), (int) sizeof(request));
	if (!saved_item) goto done;

	TEST_CASE("the same key from the same address is a duplicate, even when the caller changes other fields");
	unconnected_ctx.other++;
	unconnected_ctx.fd.socket.fd = 7;
	TEST_CHECK_RET((int) test_read_unconnected(dedup, buffer, sizeof(buffer)), 0);
	TEST_CHECK(saved_item == NULL);
	TEST_CHECK_RET(receive_count, 1);
	TEST_CHECK_RET(cancelled_count, 0);

done:
	talloc_free(ctx);
}

static int read_blocked_count;
static int read_resume_count;

static int test_read_blocked(UNUSED fr_bio_t *bio)
{
	read_blocked_count++;
	return 1;
}

static ssize_t read_resume_rcode;	//!< what a read from inside the read_resume callback returned

/** Count the calls to the `read_resume` callback, and call fr_bio_read() from inside the callback
 *
 *  Because reads stay paused until the `read_resume` callback returns, fr_bio_read() returns
 *  `IO_WOULD_BLOCK`.
 */
static int test_read_resume(fr_bio_t *bio)
{
	uint8_t buffer[64];

	read_resume_count++;
	read_resume_rcode = fr_bio_read(bio, &packet_ctx, buffer, sizeof(buffer));
	return 1;
}

/** When `max_active` entries are in use, the dedup bio pauses reads, and calls the `read_blocked` callback.
 *  When an entry is freed, the dedup bio resumes reads, and calls the `read_resume` callback.
 */
static void test_max_active_pauses_reads(void)
{
	TALLOC_CTX		*ctx = talloc_init_const("test");
	fr_bio_dedup_config_t	cfg = {};
	fr_bio_t		*dedup;
	fr_bio_dedup_entry_t	*first;
	uint8_t			buffer[64];

	read_blocked_count = 0;
	read_resume_count = 0;
	read_resume_rcode = 0;

	dedup = test_dedup_alloc(ctx, &cfg);
	TEST_CHECK(dedup != NULL);
	if (!dedup) goto done;

	fr_bio_cb_set(dedup, &(fr_bio_cb_funcs_t) {
			.read_blocked = test_read_blocked,
			.read_resume = test_read_resume,
		});

	TEST_CASE("reading the first request does not pause reads");
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	first = saved_item;
	if (!first) goto done;
	TEST_CHECK_RET(read_blocked_count, 0);

	TEST_CASE("reading the second request uses the last entry, and pauses reads");
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	TEST_CHECK_RET(read_blocked_count, 1);
	TEST_CHECK_RET(read_resume_count, 0);
	TEST_CHECK_RET(stub_reads, 2);

	TEST_CASE("a read while reads are paused returns IO_WOULD_BLOCK, and does not read from the next bio");
	TEST_CHECK_RET((int) fr_bio_read(dedup, &packet_ctx, buffer, sizeof(buffer)), -2);
	TEST_CHECK_RET(stub_reads, 2);
	TEST_CHECK_RET(read_blocked_count, 1);

	TEST_CASE("freeing an entry resumes reads");
	TEST_CHECK_RET((int) fr_bio_dedup_respond(dedup, first), (int) sizeof(reply));
	TEST_CHECK_RET(read_resume_count, 0);
	test_run_timers(&cfg);
	TEST_CHECK_RET(expired_count, 1);
	TEST_CHECK_RET(read_resume_count, 1);

	TEST_CASE("a read from inside the read_resume callback returns IO_WOULD_BLOCK, and does not read from the next bio");
	TEST_CHECK_RET((int) read_resume_rcode, fr_bio_error(IO_WOULD_BLOCK));
	TEST_CHECK_RET(stub_reads, 2);

	TEST_CASE("the dedup bio reads into the freed entry, and pauses reads again");
	TEST_CHECK(test_read_request(dedup, buffer, sizeof(buffer)));
	TEST_CHECK_RET(stub_reads, 3);
	TEST_CHECK_RET(read_blocked_count, 2);

done:
	talloc_free(ctx);
}

TEST_LIST = {
	{ "respond_expires",		test_respond_expires },
	{ "write_expires",		test_write_expires },
	{ "entries_are_reused",		test_entries_are_reused },
	{ "equal_expiry",		test_equal_expiry },
	{ "resume_sends_pending",	test_resume_sends_pending },
	{ "resume_still_blocked",	test_resume_still_blocked },
	{ "resume_partial",		test_resume_partial },
	{ "flush_sends_pending",	test_flush_sends_pending },
	{ "flush_blocks_again",		test_flush_blocks_again },
	{ "flush_partial",		test_flush_partial },
	{ "flush_partial_untracked",	test_flush_partial_untracked },
	{ "no_reply_expires",		test_no_reply_expires },
	{ "no_reply_write",		test_no_reply_write },
	{ "conflict_active",		test_conflict_active },
	{ "conflict_active_write",	test_conflict_active_write },
	{ "conflict_and_no_reply",	test_conflict_and_no_reply },
	{ "conflict_finished",		test_conflict_finished },
	{ "conflict_pending",		test_conflict_pending },
	{ "conflict_partial",		test_conflict_partial },
	{ "partial_lifetime_from_write", test_partial_lifetime_from_write },
	{ "duplicate_reply",		test_duplicate_reply },
	{ "duplicate_keeps_extended",	test_duplicate_keeps_extended },
	{ "write_untracked",		test_write_untracked },
	{ "pending_expires",		test_pending_expires },
	{ "pending_duplicate_expires",	test_pending_duplicate_expires },
	{ "pending_extend",		test_pending_extend },
	{ "pending_entries_reused",	test_pending_entries_reused },
	{ "pending_keeps_extended",	test_pending_keeps_extended },
	{ "pending_shutdown",		test_pending_shutdown },
	{ "partial_shutdown",		test_partial_shutdown },
	{ "cancelled_partial_shutdown",	test_cancelled_partial_shutdown },
	{ "entries_on_demand",		test_entries_on_demand },
	{ "free_list_max",		test_free_list_max },
	{ "free_list_configured",	test_free_list_configured },
	{ "conflict_tree",		test_conflict_tree },
	{ "shutdown_tree",		test_shutdown_tree },
	{ "max_active_pauses_reads",	test_max_active_pauses_reads },
	{ "dedup_ctx_discard",		test_dedup_ctx_discard },
	{ "duplicate_active",		test_duplicate_active },
	{ "duplicate_no_reply",		test_duplicate_no_reply },
	{ "duplicate_replied",		test_duplicate_replied },
	{ "extend_before_first",	test_extend_before_first },
	{ "duplicate_extends_no_reply",	test_duplicate_extends_no_reply },
	{ "duplicate_extends_replied",	test_duplicate_extends_replied },
	{ "duplicate_extends_pending",	test_duplicate_extends_pending },
	{ "duplicate_extends_active",	test_duplicate_extends_active },
	{ "duplicate_extends_active_pending", test_duplicate_extends_active_pending },
	{ "duplicate_active_then_no_reply", test_duplicate_active_then_no_reply },
	{ "duplicate_extends_active_no_reply", test_duplicate_extends_active_no_reply },
	{ "duplicate_skips_cleanup",	test_duplicate_skips_cleanup },
	{ "duplicate_skips_cancelled",	test_duplicate_skips_cancelled },
	{ "conflict_replied",		test_conflict_replied },
	{ "signal_duplicate_active",	test_signal_duplicate_active },
	{ "signal_duplicate_replied",	test_signal_duplicate_replied },
	{ "signal_conflict_active",	test_signal_conflict_active },
	{ "signal_conflict_finished",	test_signal_conflict_finished },
	{ "unconnected_different_addr",	test_unconnected_different_addr },
	{ "unconnected_same_addr",	test_unconnected_same_addr },
	{ "discard_partial",		test_discard_partial },
	{ "discard_partial_cancelled",	test_discard_partial_cancelled },
	TEST_TERMINATOR
};
