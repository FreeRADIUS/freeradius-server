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

/** Tests for suspending, resuming, and marking file descriptors as readable in the event loop
 *
 * @file src/lib/util/test/event_tests.c
 *
 * @copyright 2026 Network RADIUS SAS (legal@networkradius.com)
 */
#include "acutest_common_init.h"
#include "acutest_helpers.h"

#include <freeradius-devel/util/event.h>
#include <freeradius-devel/util/misc.h>
#include <freeradius-devel/util/time.h>
#include <freeradius-devel/util/timer.h>

#include <sys/socket.h>
#include <unistd.h>

/** Stop a callback from marking its file descriptor forever, if the event loop does not limit the callbacks
 */
#define MAX_READS	(100)

typedef struct test_fd_s test_fd_t;

struct test_fd_s {
	int		fd;		//!< the event loop reads from this file descriptor.
	int		peer;		//!< the other end of the socket pair or pipe.

	int		reads;		//!< how many times the read callback was run.
	int		errors;		//!< how many times the error callback was run.

	bool		mark_again;	//!< the read callback marks its own file descriptor as readable.
	test_fd_t	*to_delete;	//!< the read callback deletes this file descriptor.
	test_fd_t	*to_pause;	//!< the read callback suspends reads on this file descriptor.
};

static fr_event_update_t const pause_read[] = {
	FR_EVENT_SUSPEND(fr_event_io_func_t, read),
	{ 0 }
};

static fr_event_update_t const resume_read[] = {
	FR_EVENT_RESUME(fr_event_io_func_t, read),
	{ 0 }
};

static int mark(fr_event_list_t *el, test_fd_t *t)
{
	return fr_event_fd_mark_readable(el, t->fd, FR_EVENT_FILTER_IO);
}

static int update(fr_event_list_t *el, test_fd_t *t, fr_event_update_t const *updates)
{
	return fr_event_filter_update(el, t->fd, FR_EVENT_FILTER_IO, updates);
}

static void test_read(fr_event_list_t *el, int fd, UNUSED int flags, void *uctx)
{
	test_fd_t	*t = uctx;
	uint8_t		buffer[16];

	t->reads++;

	/*
	 *	There may be no data, if the file descriptor was only marked as readable.
	 */
	if (read(fd, buffer, sizeof(buffer)) < 0) TEST_CHECK((errno == EAGAIN) || (errno == EWOULDBLOCK));

	if (t->mark_again && (t->reads < MAX_READS)) TEST_CHECK(mark(el, t) == 0);

	if (t->to_delete) {
		TEST_CHECK(fr_event_fd_delete(el, t->to_delete->fd, FR_EVENT_FILTER_IO) == 0);
		t->to_delete = NULL;
	}

	if (t->to_pause) {
		TEST_CHECK(update(el, t->to_pause, pause_read) == 0);
		t->to_pause = NULL;
	}
}

static void test_write(UNUSED fr_event_list_t *el, UNUSED int fd, UNUSED int flags, UNUSED void *uctx)
{
}

static void test_error(UNUSED fr_event_list_t *el, UNUSED int fd, UNUSED int flags, UNUSED int fd_errno, void *uctx)
{
	test_fd_t	*t = uctx;

	t->errors++;
}

static void test_timer(UNUSED fr_timer_list_t *tl, UNUSED fr_time_t now, void *uctx)
{
	bool		*fired = uctx;

	*fired = true;
}

static fr_event_list_t *test_event_list_alloc(void)
{
	fr_event_list_t *el;

	TEST_ASSERT(fr_time_start() == 0);

	el = fr_event_list_alloc(NULL, NULL, NULL);
	TEST_ASSERT(el != NULL);

	return el;
}

static void test_fd_insert(fr_event_list_t *el, test_fd_t *t, int const fds[2])
{
	*t = (test_fd_t) {
		.fd = fds[0],
		.peer = fds[1],
	};

	TEST_ASSERT(fr_nonblock(t->fd) >= 0);
	TEST_ASSERT(fr_event_fd_insert(el, NULL, el, t->fd, test_read, NULL, test_error, t) == 0);
}

static void test_socket_open(fr_event_list_t *el, test_fd_t *t)
{
	int		fds[2];

	TEST_ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
	test_fd_insert(el, t, fds);
}

/** Close both ends.  The event must already be deleted.
 */
static void test_fd_close(test_fd_t *t)
{
	close(t->fd);
	if (t->peer >= 0) close(t->peer);
}

/** Run the event loop once, in the same way as the network and worker threads
 *
 *  Those threads only service the events if fr_event_corral() says that there are events.
 */
static int test_run(fr_event_list_t *el, bool wait)
{
	int		num_events;

	num_events = fr_event_corral(el, fr_time(), wait);
	if (num_events > 0) fr_event_service(el);

	return num_events;
}

#define CHECK_INT(_got, _expected) \
do { \
	int _our_got = (_got), _our_expected = (_expected); \
	TEST_CHECK(_our_got == _our_expected); \
	TEST_MSG("%s: expected %d, got %d", #_got, _our_expected, _our_got); \
} while (0)

#define CHECK_EVENTS(_el) TEST_CHECK_(test_run(_el, false) > 0, "there are events to service")
#define CHECK_IDLE(_el) CHECK_INT(test_run(_el, false), 0)

/** One mark runs the read callback once, even if there is no data in the kernel
 */
static void mark_once(void)
{
	fr_event_list_t	*el = test_event_list_alloc();
	test_fd_t	a;

	test_socket_open(el, &a);
	CHECK_IDLE(el);

	/*
	 *	The second mark does nothing.
	 */
	CHECK_INT(mark(el, &a), 0);
	CHECK_INT(mark(el, &a), 0);

	CHECK_EVENTS(el);
	CHECK_INT(a.reads, 1);

	CHECK_IDLE(el);
	CHECK_INT(a.reads, 1);

	CHECK_INT(mark(el, &a), 0);
	CHECK_EVENTS(el);
	CHECK_INT(a.reads, 2);

	talloc_free(el);
	test_fd_close(&a);
}

/** The event loop does not wait for a timer when a file descriptor is marked as readable
 */
static void mark_no_wait(void)
{
	fr_event_list_t	*el = test_event_list_alloc();
	fr_timer_t	*ev = NULL;
	bool		fired = false;
	test_fd_t	a;

	test_socket_open(el, &a);
	TEST_ASSERT(fr_timer_in(el, el->tl, &ev, fr_time_delta_from_sec(2), false, test_timer, &fired) == 0);

	CHECK_INT(mark(el, &a), 0);
	TEST_CHECK(test_run(el, true) > 0);
	CHECK_INT(a.reads, 1);
	TEST_CHECK(!fired);

	talloc_free(el);
	test_fd_close(&a);
}

/** Data in the kernel and a mark result in one read, not two
 */
static void mark_with_kernel_data(void)
{
	fr_event_list_t	*el = test_event_list_alloc();
	test_fd_t	a;

	test_socket_open(el, &a);

	CHECK_INT(mark(el, &a), 0);
	TEST_ASSERT(write(a.peer, "x", 1) == 1);

	CHECK_EVENTS(el);
	CHECK_INT(a.reads, 1);
	CHECK_IDLE(el);

	talloc_free(el);
	test_fd_close(&a);
}

/** Pipes can be marked, too
 */
static void mark_pipe(void)
{
	fr_event_list_t	*el = test_event_list_alloc();
	test_fd_t	a;
	int		fds[2];

	TEST_ASSERT(pipe(fds) == 0);
	test_fd_insert(el, &a, fds);
	CHECK_IDLE(el);

	CHECK_INT(mark(el, &a), 0);
	CHECK_EVENTS(el);
	CHECK_INT(a.reads, 1);
	CHECK_IDLE(el);

	talloc_free(el);
	test_fd_close(&a);
}

/** A callback which always marks its file descriptor runs once each time around the event loop
 */
static void mark_again_in_callback(void)
{
	fr_event_list_t	*el = test_event_list_alloc();
	test_fd_t	a, b;
	int		i;

	test_socket_open(el, &a);
	test_socket_open(el, &b);

	a.mark_again = true;
	CHECK_INT(mark(el, &a), 0);
	CHECK_INT(mark(el, &b), 0);

	for (i = 1; i <= 5; i++) {
		CHECK_EVENTS(el);
		CHECK_INT(a.reads, i);
	}
	CHECK_INT(b.reads, 1);

	a.mark_again = false;
	CHECK_EVENTS(el);
	CHECK_INT(a.reads, 6);
	CHECK_IDLE(el);

	talloc_free(el);
	test_fd_close(&a);
	test_fd_close(&b);
}

/** Delete a marked file descriptor when the event loop is not running callbacks
 */
static void mark_then_delete(void)
{
	fr_event_list_t	*el = test_event_list_alloc();
	test_fd_t	a, b;

	test_socket_open(el, &a);
	test_socket_open(el, &b);

	CHECK_INT(mark(el, &a), 0);
	CHECK_INT(mark(el, &b), 0);
	CHECK_INT(fr_event_fd_delete(el, a.fd, FR_EVENT_FILTER_IO), 0);

	CHECK_EVENTS(el);
	CHECK_INT(a.reads, 0);
	CHECK_INT(b.reads, 1);
	CHECK_IDLE(el);

	talloc_free(el);
	test_fd_close(&a);
	test_fd_close(&b);
}

/** Delete a marked file descriptor from a read callback
 */
static void mark_then_delete_in_callback(void)
{
	fr_event_list_t	*el = test_event_list_alloc();
	test_fd_t	a, b;

	test_socket_open(el, &a);
	test_socket_open(el, &b);

	/*
	 *	Marks are run in order, so "a" deletes "b" before "b" is read.
	 */
	CHECK_INT(mark(el, &a), 0);
	CHECK_INT(mark(el, &b), 0);
	a.to_delete = &b;

	CHECK_EVENTS(el);
	CHECK_INT(a.reads, 1);
	CHECK_INT(b.reads, 0);
	CHECK_INT(fr_event_list_num_fds(el), 1);
	CHECK_IDLE(el);

	/*
	 *	Mark, and then delete, its own file descriptor.
	 */
	CHECK_INT(mark(el, &a), 0);
	a.mark_again = true;
	a.to_delete = &a;

	CHECK_EVENTS(el);
	CHECK_INT(a.reads, 2);
	CHECK_INT(fr_event_list_num_fds(el), 0);
	CHECK_IDLE(el);

	talloc_free(el);
	test_fd_close(&a);
	test_fd_close(&b);
}

/** A mark is kept while reads are suspended, and does not wake up the event loop
 */
static void mark_paused(void)
{
	fr_event_list_t	*el = test_event_list_alloc();
	test_fd_t	a;

	test_socket_open(el, &a);

	/*
	 *	Mark, and then pause.
	 */
	CHECK_INT(mark(el, &a), 0);
	CHECK_INT(update(el, &a, pause_read), 0);
	CHECK_IDLE(el);
	CHECK_INT(a.reads, 0);

	CHECK_INT(update(el, &a, resume_read), 0);
	CHECK_EVENTS(el);
	CHECK_INT(a.reads, 1);
	CHECK_IDLE(el);

	/*
	 *	Pause, and then mark.
	 */
	CHECK_INT(update(el, &a, pause_read), 0);
	CHECK_INT(mark(el, &a), 0);
	CHECK_IDLE(el);
	CHECK_INT(a.reads, 1);

	CHECK_INT(update(el, &a, resume_read), 0);
	CHECK_EVENTS(el);
	CHECK_INT(a.reads, 2);
	CHECK_IDLE(el);

	talloc_free(el);
	test_fd_close(&a);
}

/** A mark is kept when a callback suspends a file descriptor which already has a pending read event
 */
static void mark_paused_in_callback(void)
{
	fr_event_list_t	*el = test_event_list_alloc();
	test_fd_t	a, b, *paused;
	uint8_t		buffer[4];

	test_socket_open(el, &a);
	test_socket_open(el, &b);

	/*
	 *	The kernel can return the events in any order.  Whichever callback runs first pauses the
	 *	other file descriptor.
	 */
	a.to_pause = &b;
	b.to_pause = &a;
	CHECK_INT(mark(el, &a), 0);
	CHECK_INT(mark(el, &b), 0);
	TEST_ASSERT(write(a.peer, "x", 1) == 1);
	TEST_ASSERT(write(b.peer, "x", 1) == 1);

	CHECK_EVENTS(el);
	CHECK_INT(a.reads + b.reads, 1);

	/*
	 *	Discard the data in the kernel, so that only the mark is left.
	 */
	paused = a.reads ? &b : &a;
	paused->to_pause = NULL;
	TEST_ASSERT(read(paused->fd, buffer, sizeof(buffer)) == 1);
	CHECK_IDLE(el);

	CHECK_INT(update(el, paused, resume_read), 0);
	CHECK_EVENTS(el);
	CHECK_INT(paused->reads, 1);
	CHECK_IDLE(el);

	talloc_free(el);
	test_fd_close(&a);
	test_fd_close(&b);
}

/** Suspending or resuming reads twice is the same as doing it once
 */
static void update_twice(void)
{
	fr_event_list_t	*el = test_event_list_alloc();
	test_fd_t	a;

	test_socket_open(el, &a);

	/*
	 *	Reads aren't suspended, so there's nothing to resume.
	 */
	CHECK_INT(update(el, &a, resume_read), 0);
	TEST_ASSERT(write(a.peer, "x", 1) == 1);
	CHECK_EVENTS(el);
	CHECK_INT(a.reads, 1);

	CHECK_INT(update(el, &a, pause_read), 0);
	CHECK_INT(update(el, &a, pause_read), 0);
	TEST_ASSERT(write(a.peer, "x", 1) == 1);
	CHECK_IDLE(el);
	CHECK_INT(a.reads, 1);

	CHECK_INT(update(el, &a, resume_read), 0);
	CHECK_INT(update(el, &a, resume_read), 0);
	CHECK_EVENTS(el);
	CHECK_INT(a.reads, 2);
	CHECK_IDLE(el);

	talloc_free(el);
	test_fd_close(&a);
}

/** When the peer closes the socket, the read callback is run before the error callback
 */
static void mark_eof(void)
{
	fr_event_list_t	*el = test_event_list_alloc();
	test_fd_t	a;

	test_socket_open(el, &a);

	CHECK_INT(mark(el, &a), 0);
	close(a.peer);
	a.peer = -1;

	CHECK_EVENTS(el);
	CHECK_INT(a.reads, 1);
	CHECK_INT(a.errors, 1);
	CHECK_INT(fr_event_list_num_fds(el), 0);
	CHECK_IDLE(el);

	talloc_free(el);
	test_fd_close(&a);
}

/** File descriptors which cannot be marked
 */
static void mark_invalid(void)
{
	fr_event_list_t	*el = test_event_list_alloc();
	test_fd_t	a;
	int		fds[2];

	test_socket_open(el, &a);

	/*
	 *	The peer is open, but is not in the event list.
	 */
	CHECK_INT(fr_event_fd_mark_readable(el, a.peer, FR_EVENT_FILTER_IO), -1);
	CHECK_INT(fr_event_fd_mark_readable(el, a.fd, FR_EVENT_FILTER_VNODE), -1);

	/*
	 *	There is no read callback.
	 */
	TEST_ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
	TEST_ASSERT(fr_event_fd_insert(el, NULL, el, fds[0], NULL, test_write, test_error, &a) == 0);
	CHECK_INT(fr_event_fd_mark_readable(el, fds[0], FR_EVENT_FILTER_IO), -1);

	talloc_free(el);
	test_fd_close(&a);
	close(fds[0]);
	close(fds[1]);
}

TEST_LIST = {
	{ "mark_once",				mark_once },
	{ "mark_no_wait",			mark_no_wait },
	{ "mark_with_kernel_data",		mark_with_kernel_data },
	{ "mark_pipe",				mark_pipe },
	{ "mark_again_in_callback",		mark_again_in_callback },
	{ "mark_then_delete",			mark_then_delete },
	{ "mark_then_delete_in_callback",	mark_then_delete_in_callback },
	{ "mark_paused",			mark_paused },
	{ "mark_paused_in_callback",		mark_paused_in_callback },
	{ "update_twice",			update_twice },
	{ "mark_eof",				mark_eof },
	{ "mark_invalid",			mark_invalid },

	TEST_TERMINATOR
};
