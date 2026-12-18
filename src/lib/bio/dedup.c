/*
 *   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation; either version 2 of the License, or (at
 *   your option) any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program; if not, write to the Free Software
 *   Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

/**
 * $Id$
 * @file lib/bio/dedup.c
 * @brief Binary IO abstractions for deduping packets.
 *
 * The dedup BIO receives packets from the network, and allows for deduplication of requests, so that
 * duplicate requests are only processed once.  In addition, if a reply is available, a duplicate request will
 * result in a duplicate reply.
 *
 * The dedup bio creates the dedup tree.  The application sets the `dedup_cmp` function, which compares the
 * `dedup_ctx` of two #fr_bio_dedup_entry_t.  Each protocol has its own requirements for dedup :( For an
 * unconnected socket, the dedup bio compares the addresses of the two entries before calling
 * `dedup_cmp`.  Only the dedup bio inserts entries into the dedup tree, or removes entries from the dedup
 * tree.
 *
 * After a packet is read() from the next bio, the `dedup_ctx` callback is run to create a dedup context for
 * this packet.  If the callback fails, the packet is discarded.  The dedup bio then looks the dedup_ctx up on
 * the dedup tree.  If it finds an existing request, it checks what to do:
 *
 * - if the packet is an exact duplicate (duplicate_cmp() == 0), then check for a reply.
 *   - If there is no reply, the dedup bio discards the packet.  If the application is still processing the
 *     request, the dedup bio calls the `signal` callback with #FR_SIGNAL_DUP.
 *   - If there is a cached reply, we try to resend that reply.  If the socket is blocked, the reply goes on the
 *     pending list.
 *   - The client is still retransmitting, so the entry expires no earlier than one second after the duplicate.
 * - If the new packet is different (duplicate_cmp() != 0), then the new packet conflicts with the old packet.
 *   The dedup bio calls fr_bio_dedup_conflict() on the old entry.  fr_bio_dedup_conflict() marks an old
 *   entry which the application is still processing for cleanup, and releases an old entry which the
 *   application has finished.  If the application is still processing the old request, the dedup bio then
 *   calls the `signal` callback with #FR_SIGNAL_CANCEL.  Finally, the dedup bio inserts the new entry into
 *   the dedup tree, and receives the new packet.
 *
 * For a new request, the dedup bio inserts the entry into the dedup tree and the active list, and then calls
 * the #fr_bio_dedup_receive_t callback.  The application's receive callback should store the
 * #fr_bio_dedup_entry_t pointer in the `packet_ctx` of the read.  The application can then use the entry to
 * correlate requests and replies.
 *
 * When packets are write() to the network, the #fr_bio_dedup_get_item_t callback is called to get the
 * previously cached #fr_bio_dedup_entry_t pointer.  This is because there is no generic way to get an
 * additional context to this BIO via the write() routine.  i.e. the packet_ctx for write() may include things
 * like src/dst ip/port, and therefore can't always be an #fr_bio_dedup_entry_t.  The caller should associate
 * the #fr_bio_dedup_entry_t with the packet_ctx for the reply.  The get_item() routine can then return the entry.
 *
 * For simplicity, the next bio should be a memory one.  That way the read() can read more than one packet if
 * necessary.  And the write() can cache a partial packet if it blocks.
 *
 * The entry needs to be cached in order to maintain the internal tracking used by the dedup BIO.
 *
 * When a client retransmits a request, the dedup bio finds the older entry in the dedup tree, and the
 * `duplicate_cmp` callback returns 0.  The dedup bio writes the cached reply directly to the next bio, and
 * does not go through the write() function of the dedup bio.  The dedup bio does not call the
 * #fr_bio_dedup_receive_t callback for a duplicate request.
 *
 * The calling application can also call fr_bio_dedup_respond() as soon as it has a reply.  i.e. skip the BIO
 * write() call.  That works, and is safe.
 *
 * The dedup BIO tracks a number of lists / trees internally.  Packets which are received but which have no
 * reply are in an "active" list.  Packets which have a reply are in an "expired" RB tree, where a timer is
 * set to expire packets.  If a write() call results in a partial write, that packet is put into a "partially
 * written" state.  If multiple calls to write() are done when writing is blocked, the replies are put into a
 * "pending" state.  A pending reply is added to the expiry tree, so that it's cleaned up if it expires before
 * the socket becomes writable again.
 *
 * The calling application can always call fr_bio_dedup_entry_cancel() to cancel or expire a packet.  This
 * call is safe, and can be made at any time, no matter what state the packet is in.
 *
 * In some cases, the application doesn't reply to the client.  These are:
 *
 * 1. The application decided that it doesn't need to reply.  It calls fr_bio_dedup_no_reply(), which
 *    marks the entry #FR_BIO_DEDUP_STATE_ACTIVE_NO_REPLY.  When the application finishes, it calls
 *    fr_bio_dedup_respond(), which marks the entry #FR_BIO_DEDUP_STATE_NO_REPLY, and adds the entry to the
 *    expiry tree.  The entry stays in the dedup BIO until it expires.  Retransmitted requests see the cached
 *    entry, and don't send a reply.
 *
 * 2. A newer request conflicts with an older request.  The dedup bio calls fr_bio_dedup_conflict() for the
 *    older entry, but the application is likely to still be running the older request.  When the older
 *    request finishes, the application calls fr_bio_dedup_respond(), which sees that the entry is in
 *    #FR_BIO_DEDUP_STATE_CLEANUP, and releases the entry without writing the reply.
 *
 * @copyright 2026 Network RADIUS SAS (legal@networkradius.com)
 */

#include <freeradius-devel/bio/bio_priv.h>
#include <freeradius-devel/bio/null.h>
#include <freeradius-devel/bio/buf.h>
#include <freeradius-devel/bio/fd.h>

#define _BIO_DEDUP_PRIVATE
#include <freeradius-devel/bio/dedup.h>

typedef struct fr_bio_dedup_list_s	fr_bio_dedup_list_t;
typedef struct fr_bio_dedup_s	fr_bio_dedup_t;

/*
 *	There is substantial similarity between this code and the
 *	"retry" bio.  Any fixes which are done here should be checked
 *	there, and vice versa.
 */

/*
 *	Define type-safe wrappers for head and entry definitions.
 */
FR_DLIST_TYPES(fr_bio_dedup_list)
FR_DLIST_TYPES(fr_bio_dedup_pending_list)

/** How long an entry lives after the dedup bio receives a duplicate of the request
 */
#define FR_BIO_DEDUP_DUPLICATE_DELAY	fr_time_delta_from_sec(1)

typedef enum : uint8_t {
	FR_BIO_DEDUP_STATE_FREE,
	FR_BIO_DEDUP_STATE_ACTIVE,		//!< Received, but not replied.
	FR_BIO_DEDUP_STATE_ACTIVE_NO_REPLY,	//!< Received, but we won't reply.  The < application is still
						///< processing the request, so the entry is still in the
						///< active list.
	FR_BIO_DEDUP_STATE_PENDING,		//!< Have a reply, but we're can't (yet) write it out.  The entry
						///< is in the expiry tree. and the pending list.
	FR_BIO_DEDUP_STATE_REPLIED,		//!< Replied, and waiting for it to expire.
	FR_BIO_DEDUP_STATE_PARTIAL,		//!< Partially written
	FR_BIO_DEDUP_STATE_CANCELLED,		//!< Partially written, and then cancelled.
	FR_BIO_DEDUP_STATE_NO_REPLY,		//!< The application finished without replying.  The entry is
						///< in the expiry tree.
	FR_BIO_DEDUP_STATE_CLEANUP,		//!< Active, but conflicting request.  Don't reply, and clean
						///< up immediately when responding.
} fr_bio_dedup_state_t;

struct fr_bio_dedup_entry_s {
	void		*uctx;
	void		*dedup_ctx;
	uint8_t		*packet;	       	//!< cached packet data, which the dedup bio copies and owns.
	size_t		packet_size;		//!< size of the cached packet data
	void		*reply_ctx;		//!< reply ctx
	uint8_t		*reply;			//!< reply cached by the application
	size_t		reply_size;		//!< size of the cached reply

	fr_rb_node_t	dedup;			//!< node in #fr_bio_dedup_t.dedup

	/*
	 *	The address of the packet, copied from the #fr_bio_fd_packet_ctx_t of the read.  The dedup bio
	 *	allocates `addr` as a child of the entry, and only when #fr_bio_dedup_config_t.connected is false.
	 */
	fr_socket_t	*addr;

	union {
		struct {
			fr_rb_node_t	node;		//!< for the expiry timers
		};
		FR_DLIST_ENTRY(fr_bio_dedup_list) entry; //!< for the free list
	};

	/*
	 *	A pending entry is in the expiry tree through `node`, and in the pending list.  Because `entry`
	 *	shares memory with `node`, the pending list needs a separate link.
	 */
	FR_DLIST_ENTRY(fr_bio_dedup_pending_list) pending_entry; //!< for the pending list

	fr_bio_dedup_t	*my;			//!< so we can get to it from the event timer callback

	fr_time_t	expires;		//!< when this entry expires
	fr_bio_dedup_state_t state;		//!< which tree or list this item is in
};

FR_DLIST_FUNCS(fr_bio_dedup_list, fr_bio_dedup_entry_t, entry)
FR_DLIST_FUNCS(fr_bio_dedup_pending_list, fr_bio_dedup_entry_t, pending_entry)

struct fr_bio_dedup_s {
	FR_BIO_COMMON;

	fr_event_list_t		*el;

	fr_rb_tree_t		dedup;		//!< dedup tree, using the inline #fr_bio_dedup_entry_t.dedup node

	fr_rb_tree_t		rb;		//!< expire list

	fr_bio_dedup_config_t	config;

	fr_timer_t		*ev;

	/*
	 *	The "first" entry is cached here so that we can detect when it changes.  The insert / delete
	 *	code can just do its work without worrying about timers.  And then when the tree manipulation
	 *	is done, call the fr_bio_dedup_timer_reset() function to reset (or not) the timer.
	 *
	 *	The timer is set for is when the first packet expires.
	 */
	fr_bio_dedup_entry_t	*first;

	/*
	 *	Cache a partial write when IO is blocked.
	 *
	 *	When the IO is blocked, we can still expire old entries, unlike the "retry" BIOs.  This is
	 *	because we're not resending packets, we're just cleaning up *sent* packets when they expire.
	 */
	fr_bio_dedup_entry_t	*partial;

	fr_bio_buf_t		buffer;

	FR_DLIST_HEAD(fr_bio_dedup_list) active; //!< received but not yet replied
	FR_DLIST_HEAD(fr_bio_dedup_pending_list) pending; //!< trying to write when the socket is blocked.
	FR_DLIST_HEAD(fr_bio_dedup_list) free;	//!< free list, at most #fr_bio_dedup_config_t.max_free entries

	size_t			num_used;	//!< number of entries in use, i.e. not in the free list
	bool			read_paused;	//!< reads are paused because #fr_bio_dedup_config_t.max_active entries are in use
};

static void fr_bio_dedup_timer(UNUSED fr_timer_list_t *el, fr_time_t now, void *uctx);
static ssize_t fr_bio_dedup_write(fr_bio_t *bio, void *packet_ctx, void const *buffer, size_t size);
static ssize_t fr_bio_dedup_blocked(fr_bio_dedup_t *my, fr_bio_dedup_entry_t *item, ssize_t rcode);
static void fr_bio_dedup_release(fr_bio_dedup_t *my, fr_bio_dedup_entry_t *item, fr_bio_dedup_release_reason_t reason);
static int fr_bio_dedup_timer_reset(fr_bio_dedup_t *my);
static void fr_bio_dedup_entry_free(fr_bio_dedup_t *my, fr_bio_dedup_entry_t *item);

static inline void fr_bio_dedup_timer_reset_item(fr_bio_dedup_t *my, fr_bio_dedup_entry_t *item)
{
	if (my->first != item) return;

	my->first = NULL;
	(void) fr_bio_dedup_timer_reset(my);
}

/** Add an entry to the expiry tree once the reply has been written, or once a "no reply" entry is done
 *
 *  The expiry time is set from now, i.e. from when the reply was written (or for a "no reply" entry, from
 *  when the application called fr_bio_dedup_respond()), and not from when the reply was queued.
 *
 *  Expiration for an entry is the maximum of now + expiry, or now + lifetime.  i.e. The continued reception
 *  of duplicate requests indicates that we should extend the expiry time.
 *
 *  Also updates the timers, because otherwise all callers have to do that.
 */
static void fr_bio_dedup_replied(fr_bio_dedup_t *my, fr_bio_dedup_entry_t *item)
{
	fr_time_t expires;

	if (!item) return;

	switch (item->state) {
	case FR_BIO_DEDUP_STATE_ACTIVE_NO_REPLY:
		(void) fr_bio_dedup_list_remove(&my->active, item);
		item->state = FR_BIO_DEDUP_STATE_NO_REPLY;
		goto keep_later;

	case FR_BIO_DEDUP_STATE_ACTIVE:
		(void) fr_bio_dedup_list_remove(&my->active, item);
		item->state = FR_BIO_DEDUP_STATE_REPLIED;
		goto keep_later;

		/*
		 *	The partial reply has now been fully written.  fr_bio_dedup_write_partial() has
		 *	already cleared my->partial.  The entry is not in any list or tree.
		 */
	case FR_BIO_DEDUP_STATE_PARTIAL:
		item->state = FR_BIO_DEDUP_STATE_REPLIED;
		goto keep_later;

		/*
		 *	The partial reply has now been fully written.  fr_bio_dedup_flush_pending() has
		 *	already removed the entry from the pending list, but the entry is still in the expiry
		 *	tree.  We remove and re-insert the entry, because we extend its expiry time.
		 */
	case FR_BIO_DEDUP_STATE_PENDING:
		item->state = FR_BIO_DEDUP_STATE_REPLIED;
		FALL_THROUGH;

		/*
		 *	We wrote a duplicate reply.  If the entry is the first one in the tree, then the timer
		 *	has to be moved, even if the entry is still the first one after the change.
		 */
	case FR_BIO_DEDUP_STATE_REPLIED:
		(void) fr_rb_remove_by_inline_node(&my->rb, &item->node);
		if (my->first == item) my->first = NULL;

	keep_later:
		expires = fr_time_add_time_delta(fr_time(), my->config.lifetime);
		if (fr_time_gt(expires, item->expires)) item->expires = expires;

		/*
		 *	This should never fail.
		 */
		(void) fr_rb_insert(&my->rb, item);
		(void) fr_bio_dedup_timer_reset(my);
		break;

	default:
		fr_assert(0);
		return;
	}
}

/** Add an entry to the pending list, because writes are blocked.
 *
 *  A pending entry is also in the expiry tree.  If the next bio stays blocked until the entry expires, the
 *  expiry timer releases the entry, and the reply is never written.
 *
 *  - An active entry moves from the active list to the expiry tree, with an expiry time of now plus the
 *    configured lifetime, or the expiry time which a duplicate saved in the entry, whichever is later.
 *  - A replied entry is already in the expiry tree, and keeps the expiry time which the entry has.
 */
static void fr_bio_dedup_pending_add(fr_bio_dedup_t *my, fr_bio_dedup_entry_t *item)
{
	fr_time_t expires;

	switch (item->state) {
	case FR_BIO_DEDUP_STATE_ACTIVE:
		(void) fr_bio_dedup_list_remove(&my->active, item);

		expires = fr_time_add_time_delta(fr_time(), my->config.lifetime);
		if (fr_time_gt(expires, item->expires)) item->expires = expires;
		(void) fr_rb_insert(&my->rb, item);
		(void) fr_bio_dedup_timer_reset(my);
		break;

	case FR_BIO_DEDUP_STATE_REPLIED:
		break;

	default:
		fr_assert(0);
		return;
	}

	fr_bio_dedup_pending_list_insert_tail(&my->pending, item);
	item->state = FR_BIO_DEDUP_STATE_PENDING;
}

/**  Resend a reply when we receive a duplicate request.
 *
 *  This function should be called by the respond() callback to re-send a duplicate reply.
 *
 *  It can also be called by the application when it first has a response to the request.
 *
 *  @param bio		the binary IO handler
 *  @param item		the dedup context from #fr_bio_dedup_sent_t
 *  @return
 *	- <0 on error
 *	- 0 for "wrote no data"
 *	- >0 for "wrote data".
 */
ssize_t fr_bio_dedup_respond(fr_bio_t *bio, fr_bio_dedup_entry_t *item)
{
	ssize_t rcode;
	fr_bio_dedup_t *my = talloc_get_type_abort(bio, fr_bio_dedup_t);
	fr_bio_t *next;

	switch (item->state) {
		/*
		 *	Send a first reply if we can.
		 */
	case FR_BIO_DEDUP_STATE_ACTIVE:
		fr_assert(item->reply && item->reply_size);
		if (!item->reply || !item->reply_size) return fr_bio_error(GENERIC);

		/*
		 *	If we're not writing to the socket, just insert the packet into the pending list.
		 */
		if (my->bio.write != fr_bio_dedup_write) {
			fr_bio_dedup_pending_add(my, item);
			return item->reply_size;
		}

		/*
		 *	The socket is writable, go do that.
		 */
		break;

		/*
		 *	Send a duplicate reply.
		 */
	case FR_BIO_DEDUP_STATE_REPLIED:
		fr_assert(item->reply && item->reply_size);
		if (!item->reply || !item->reply_size) return fr_bio_error(GENERIC);

		/*
		 *	We can write it, do so.
		 */
		if (my->bio.write == fr_bio_dedup_write) break;

		/*
		 *	The socket is blocked.  Save the packet in the pending queue.
		 */
		fr_bio_dedup_pending_add(my, item);
		return item->reply_size;

		/*
		 *	The application had previously said that we shouldn't respond.  The application has
		 *	now finished processing the request, which means that we skip writing the reply, and
		 *	instead just add it to the expiry tree.
		 */
	case FR_BIO_DEDUP_STATE_ACTIVE_NO_REPLY:
		fr_bio_dedup_replied(my, item);
		return 0;

		/*
		 *	The application has already finished processing the request.
		 */
	case FR_BIO_DEDUP_STATE_NO_REPLY:
		fr_assert(0);           /* fr_bio_dedup_respond() called twice */
		return 0;

		/*
		 *	We had a previous conflicting request, so we can't reply to this (old) request.  Just
		 *	clean the old one up now.
		 */
	case FR_BIO_DEDUP_STATE_CLEANUP:
		fr_bio_dedup_release(my, item, FR_BIO_DEDUP_CANCELLED);
		return 0;

		/*
		 *	We're already trying to write this entry, don't do anything else.
		 */
	case FR_BIO_DEDUP_STATE_PENDING:
	case FR_BIO_DEDUP_STATE_PARTIAL:
		return fr_bio_error(IO_WOULD_BLOCK);

		/*
		 *	The entry was cancelled, e.g. by fr_bio_dedup_conflict(), while the reply was partially
		 *	written.  fr_bio_dedup_write_partial() writes the rest of the reply on the next write or
		 *	write_resume, so we tell the caller that the whole reply has been written.
		 */
	case FR_BIO_DEDUP_STATE_CANCELLED:
		return item->reply_size;

	case FR_BIO_DEDUP_STATE_FREE:
		fr_assert(0);
		return fr_bio_error(GENERIC);
	}

	/*
	 *	There must be a next bio.
	 */
	next = fr_bio_next(&my->bio);
	fr_assert(next != NULL);

	/*
	 *	Write out the packet, if everything is OK, return.
	 */
	rcode = next->write(next, item->reply_ctx, item->reply, item->reply_size);
	if ((size_t) rcode == item->reply_size) {
		fr_bio_dedup_replied(my, item);
		return rcode;
	}

	/*
	 *	Can't write anything, be sad.
	 */
	if ((rcode == 0) || (rcode == fr_bio_error(IO_WOULD_BLOCK))) {
		fr_assert((item->state == FR_BIO_DEDUP_STATE_ACTIVE) || (item->state == FR_BIO_DEDUP_STATE_REPLIED));

		fr_bio_dedup_pending_add(my, item);
		return item->reply_size;
	}

	/*
	 *	There's an error writing the packet.  Release it, and move the item to the free list.
	 *
	 *	Note that we don't bother resetting the timer.  There's no point in changing the timer when
	 *	the bio is likely dead.
	 */
	if (rcode < 0) {
		fr_bio_dedup_release(my, item, FR_BIO_DEDUP_WRITE_ERROR);
		return rcode;
	}

	/*
	 *	We are writing item->reply, and that's blocked.  Save the partial packet for later.
	 */
	return fr_bio_dedup_blocked(my, item, rcode);
}

/** Reset the timer after changing the rb tree.
 *
 */
static int fr_bio_dedup_timer_reset(fr_bio_dedup_t *my)
{
	fr_bio_dedup_entry_t *first;

	/*
	 *	Nothing to do, don't set any timers.
	 */
	first = fr_rb_first(&my->rb);
	if (!first) {
		talloc_const_free(my->ev);
		my->ev = NULL;
		my->first = NULL;
		return 0;
	}

	/*
	 *	We don't care about partially written packets.  The timer remains set even when we have a
	 *	partial outgoing packet, because we can expire entries which aren't partially written.
	 *
	 *	However, the partially written packet MUST NOT be in the expiry tree.
	 *
	 *	A pending entry is in the expiry tree, and can be the first entry.
	 */
	fr_assert(first != my->partial);

	/*
	 *	The timer is already set correctly, we're done.
	 */
	if (first == my->first) return 0;

	/*
	 *	Update the timer.  This should never fail.
	 */
	if (fr_timer_at(my, my->el->tl, &my->ev, first->expires, false, fr_bio_dedup_timer, my) < 0) return -1;

	my->first = first;
	return 0;
}

/** Release an entry back to the free list.
 *
 */
static void fr_bio_dedup_release(fr_bio_dedup_t *my, fr_bio_dedup_entry_t *item, fr_bio_dedup_release_reason_t reason)
{
	/*
	 *	Remove the entry from the dedup tree by node, and not by key.  After
	 *	fr_bio_dedup_conflict(), a newer entry with the same key may be in the dedup tree.
	 */
	(void) fr_rb_remove_by_inline_node(&my->dedup, &item->dedup);

	my->config.release((fr_bio_t *) my, item, reason);

	switch (item->state) {
		/*
		 *	Cancel an active item, just nuke it.
		 */
	case FR_BIO_DEDUP_STATE_ACTIVE:
	case FR_BIO_DEDUP_STATE_ACTIVE_NO_REPLY:
	case FR_BIO_DEDUP_STATE_CLEANUP:
		fr_bio_dedup_list_remove(&my->active, item);
		break;

		/*
		 *	We already replied, or the application finished without replying.  Remove the entry
		 *	from the expiry tree.
		 *
		 *	When reason is #FR_BIO_DEDUP_EXPIRED, we do not reset the timer.  Instead,
		 *	fr_bio_dedup_timer() and fr_bio_dedup_flush_pending() will release expired entries in
		 *	a loop, and then reset the timer after the loop has finished.  Clearing my->first
		 *	ensures that they will reset the timer after the loop.
		 */
	case FR_BIO_DEDUP_STATE_REPLIED:
	case FR_BIO_DEDUP_STATE_NO_REPLY:
	expiry_tree:
		(void) fr_rb_remove_by_inline_node(&my->rb, &item->node);

		if (reason != FR_BIO_DEDUP_EXPIRED) {
			fr_bio_dedup_timer_reset_item(my, item);

		} else if (my->first == item) {
			my->first = NULL;
		}
		break;

		/*
		 *	It was pending another write, so we just discard the write.  The entry is also in the
		 *	expiry tree.  When fr_bio_dedup_flush_pending() has already popped the entry from the
		 *	pending list, fr_bio_dedup_pending_list_remove() does nothing.
		 */
	case FR_BIO_DEDUP_STATE_PENDING:
		(void) fr_bio_dedup_pending_list_remove(&my->pending, item);
		goto expiry_tree;

		/*
		 *	Don't free it.  Just set its state to cancelled.
		 */
	case FR_BIO_DEDUP_STATE_PARTIAL:
		fr_assert(my->partial == item);
		item->state = FR_BIO_DEDUP_STATE_CANCELLED;
		return;

	case FR_BIO_DEDUP_STATE_CANCELLED:
	case FR_BIO_DEDUP_STATE_FREE:
		fr_assert(0);
		return;
	}

	fr_assert(my->first != item);
	fr_bio_dedup_entry_free(my, item);
}

/** Put an entry which is no longer in use into the free list, or free the entry if the free list is full.
 *
 *  The caller must not use the entry after this function returns.
 */
static void fr_bio_dedup_entry_free(fr_bio_dedup_t *my, fr_bio_dedup_entry_t *item)
{
	fr_assert(my->num_used > 0);
	my->num_used--;

	if (fr_bio_dedup_list_num_elements(&my->free) >= my->config.max_free) {
		talloc_free(item);

	} else {
#ifndef NDEBUG
		item->packet = NULL;
#endif
		item->uctx = NULL;

		/*
		 *	The dedup bio passes the entry as the talloc ctx of the `dedup_ctx` callback, so that
		 *	the application can allocate things off of the `item`, such as the dedup_ctx.
		 *	However, there is no requirement that dedup_ctx is talloc'd.
		 */
		talloc_free_children(item);
		item->dedup_ctx = NULL;

		item->state = FR_BIO_DEDUP_STATE_FREE;
		fr_bio_dedup_list_insert_head(&my->free, item);
	}

	/*
	 *	If reads are paused, then tell the application to resume reads after freeing an entry, but
	 *	don't allow reads to resume until this function returns.  The `read_resume` callback should
	 *	only mark the file descriptor (FD) as readable.
	 */
	if (my->read_paused) {
		fr_assert(my->num_used < my->config.max_active);

		if (my->cb.read_resume) (void) my->cb.read_resume(&my->bio);

		my->read_paused = false;
	}
}

/** Flush any packets in the pending queue.
 *
 */
static ssize_t fr_bio_dedup_flush_pending(fr_bio_dedup_t *my)
{
	ssize_t rcode, out_rcode;
	fr_bio_dedup_entry_t *item;
	fr_bio_t *next;
	fr_time_t now;

	/*
	 *	We can only flush the pending list when any previous partial packet has been written.
	 */
	fr_assert(!my->partial);

	/*
	 *	Nothing in the list, we're done.
	 */
	if (fr_bio_dedup_pending_list_num_elements(&my->pending) == 0) return 0;

	/*
	 *	There must be a next bio.
	 */
	next = fr_bio_next(&my->bio);
	fr_assert(next != NULL);

	now = fr_time();
	out_rcode = 0;

	/*
	 *	Write out any pending packets.
	 */
	while ((item = fr_bio_dedup_pending_list_pop_head(&my->pending)) != NULL) {
		fr_assert(item->state == FR_BIO_DEDUP_STATE_PENDING);

		/*
		 *	It's already expired, don't bother replying.
		 */
		if (fr_time_lteq(item->expires, now)) {
			fr_bio_dedup_release(my, item, FR_BIO_DEDUP_EXPIRED);
			continue;
		}

		/*
		 *	Write the entry to the next bio.
		 */
		rcode = next->write(next, item->reply_ctx, item->reply, item->reply_size);

		/*
		 *	The next bio is blocked.  Put the entry back at the head of the pending list, so that we write
		 *	the entry first when writes resume.
		 */
		if ((rcode == 0) || (rcode == fr_bio_error(IO_WOULD_BLOCK))) {
			fr_bio_dedup_pending_list_insert_head(&my->pending, item);
			out_rcode = fr_bio_error(IO_WOULD_BLOCK);
			break;
		}

		/*
		 *	The next bio returned an error other than IO_WOULD_BLOCK.  Release the entry, and return the
		 *	error.  The next bio has already decided whether the error is fatal, and has shut the chain
		 *	down if the error is fatal.
		 */
		if (rcode < 0) {
			fr_bio_dedup_release(my, item, FR_BIO_DEDUP_WRITE_ERROR);
			out_rcode = rcode;
			break;
		}

		/*
		 *	We've written the entire packet, move it to the expiry list.
		 */
		if ((size_t) rcode == item->reply_size) {
			fr_bio_dedup_replied(my, item);
			continue;
		}

		fr_bio_dedup_blocked(my, item, rcode);

		out_rcode = fr_bio_error(IO_WOULD_BLOCK);
		break;
	}

	/*
	 *	We may need to update the timer if we've removed the first entry from the tree, or added a new
	 *	first entry.
	 */
	if (!my->first || (my->first != fr_rb_first(&my->rb))) {
		my->first = NULL;
		(void) fr_bio_dedup_timer_reset(my);
	}

	return out_rcode;
}

/** Save partially written data to our local buffer.
 *
 */
static int fr_bio_dedup_buffer_save(fr_bio_dedup_t *my, uint8_t const *buffer, size_t size, ssize_t rcode)
{
	/*
	 *	(re)-alloc the buffer for partial writes.
	 */
	if (!my->buffer.start ||
	    (size > fr_bio_buf_size(&my->buffer))) {
		if (fr_bio_buf_alloc(my, &my->buffer, size) < 0) return -1;
	}

	fr_assert(fr_bio_buf_used(&my->buffer) == 0);
	fr_assert(my->buffer.read == my->buffer.start);

	fr_bio_buf_write(&my->buffer, buffer + rcode, size - rcode);

	return 0;
}

/** Write data from our local buffer to the next bio.
 *
 * @return
 *	- >0 all of the buffered data has been written
 *	- 0 the next bio returned 0, and wrote nothing
 *	- IO_WOULD_BLOCK there is still data in the buffer
 *	- <0 on any other error
 */
static ssize_t fr_bio_dedup_buffer_write(fr_bio_dedup_t *my)
{
	size_t used;
	ssize_t rcode;
	fr_bio_t *next;

	fr_assert(my->buffer.start);

	used = fr_bio_buf_used(&my->buffer);
	fr_assert(used > 0);

	/*
	 *	There must be a next bio.
	 */
	next = fr_bio_next(&my->bio);
	fr_assert(next != NULL);

	rcode = next->write(next, NULL, my->buffer.read, used);
	if (rcode <= 0) return rcode;

	my->buffer.read += rcode;

	/*
	 *	Still data in the buffer.  We can't send more packets until we finish writing this one.
	 *	Return that we're blocked.
	 */
	if (fr_bio_buf_used(&my->buffer) > 0) return fr_bio_error(IO_WOULD_BLOCK);

	/*
	 *	We've written all of the data.  Reset the buffer and clean up our cached partial packet.
	 */
	fr_bio_buf_reset(&my->buffer);

	return rcode;
}

/** There's a partial packet written.  Write all of that one first, before writing another packet.
 *
 *  The packet can either be cancelled, or IO blocked.  In either case, we must write this packet before
 *  we can write another one.
 */
static ssize_t fr_bio_dedup_write_partial(fr_bio_t *bio, void *packet_ctx, const void *buffer, size_t size)
{
	ssize_t rcode;
	fr_bio_dedup_t *my = talloc_get_type_abort(bio, fr_bio_dedup_t);
	fr_bio_dedup_entry_t *item = my->partial;

	fr_assert(my->partial != NULL);
	fr_assert(my->buffer.start);

	fr_assert((item->state == FR_BIO_DEDUP_STATE_PARTIAL) ||
		  (item->state == FR_BIO_DEDUP_STATE_CANCELLED));

	rcode = fr_bio_dedup_buffer_write(my);
	if (rcode <= 0) return rcode;

	my->partial = NULL;

	/*
	 *	Partial writes are removed from the expiry tree until they're fully written.  When they're
	 *	written, either add it back to the tree if it's still operational, or add it to the free list
	 *	if it has been cancelled.
	 */
	if (item->state == FR_BIO_DEDUP_STATE_PARTIAL) {
		/*
		 *	The whole reply has now been written.  Move the entry to the expiry tree, with an
		 *	expiry time set from now.
		 */
		fr_bio_dedup_replied(my, item);

	} else {
		/*
		 *	The item was cancelled, add it to the free list.
		 */
		fr_bio_dedup_entry_free(my, item);
	}

	/*
	 *	We have written all of the partial entry, so we restore fr_bio_dedup_write() as the write
	 *	function.  If the next bio writes only part of a pending reply, fr_bio_dedup_blocked() installs
	 *	fr_bio_dedup_write_partial() again.
	 */
	my->bio.write = fr_bio_dedup_write;

	/*
	 *	Flush any packets which were pending during the blocking period.
	 */
	rcode = fr_bio_dedup_flush_pending(my);
	if (rcode < 0) return rcode;

	/*
	 *	Unlike the retry BIO, we don't retry writes for items in the RB tree.  Those packets have already
	 *	been written.
	 */

	/*
	 *	Try to write the packet which we were given.
	 */
	return fr_bio_dedup_write(bio, packet_ctx, buffer, size);
}

/** The write is blocked.
 *
 *  We couldn't write out the entire packet, the bio is blocked.  Don't write anything else until we become
 *  unblocked!
 *
 *  Do NOT free the timer.  We can still expire old entries.  The partially written entry is not in the expiry
 *  tree, because expiring a partially written entry would nuke it's packet.  And then write only a partial
 *  packet to the socket.
 */
static ssize_t fr_bio_dedup_blocked(fr_bio_dedup_t *my, fr_bio_dedup_entry_t *item, ssize_t rcode)
{
	fr_assert(!my->partial);
	fr_assert(rcode > 0);
	fr_assert((size_t) rcode < item->reply_size);

	if (fr_bio_dedup_buffer_save(my, item->reply, item->reply_size, rcode) < 0) return fr_bio_error(OOM);

	switch (item->state) {
	case FR_BIO_DEDUP_STATE_ACTIVE:
		(void) fr_bio_dedup_list_remove(&my->active, item);
		break;

		/*
		 *	We cannot expire this entry, so remove it from the expiration tree.  That step lets us
		 *	expire other entries.
		 */
	case FR_BIO_DEDUP_STATE_REPLIED:
		(void) fr_rb_remove_by_inline_node(&my->rb, &item->node);
		fr_bio_dedup_timer_reset_item(my, item);
		break;

		/*
		 *	The next bio wrote only part of a pending reply.  fr_bio_dedup_flush_pending() has already
		 *	removed the entry from the pending list.  Because a partially written entry must not be
		 *	in the expiry tree (see fr_bio_dedup_timer_reset()), we remove the entry from the expiry
		 *	tree.
		 */
	case FR_BIO_DEDUP_STATE_PENDING:
		(void) fr_rb_remove_by_inline_node(&my->rb, &item->node);
		fr_bio_dedup_timer_reset_item(my, item);
		break;

		/*
		 *	None of these states should be possible.
		 */
	case FR_BIO_DEDUP_STATE_PARTIAL:
	case FR_BIO_DEDUP_STATE_CANCELLED:
	case FR_BIO_DEDUP_STATE_FREE:
	case FR_BIO_DEDUP_STATE_ACTIVE_NO_REPLY:
	case FR_BIO_DEDUP_STATE_NO_REPLY:
	case FR_BIO_DEDUP_STATE_CLEANUP:
		fr_assert(0);
		return fr_bio_error(GENERIC);
	}

	my->partial = item;
	item->state = FR_BIO_DEDUP_STATE_PARTIAL;

	/*
	 *	Reset the write routine, so that if the application tries any more writes, the partial entry
	 *	gets written first.
	 */
	my->bio.write = fr_bio_dedup_write_partial;
	return rcode;
}

/** There's a partial block of data written.  Write all of that data first, before writing another packet.
 */
static ssize_t fr_bio_dedup_write_data(fr_bio_t *bio, void *packet_ctx, const void *buffer, size_t size)
{
	ssize_t rcode;
	fr_bio_dedup_t *my = talloc_get_type_abort(bio, fr_bio_dedup_t);

	fr_assert(!my->partial);

	/*
	 *	Flush out any partly written data.
	 */
	rcode = fr_bio_dedup_buffer_write(my);
	if (rcode <= 0) return rcode;

	/*
	 *	We have written all of the partial data, so we restore fr_bio_dedup_write() as the write
	 *	function.  If the next bio writes only part of a pending reply, fr_bio_dedup_blocked() installs
	 *	fr_bio_dedup_write_partial().
	 */
	my->bio.write = fr_bio_dedup_write;

	/*
	 *	Flush any packets which were pending during the blocking period.
	 */
	rcode = fr_bio_dedup_flush_pending(my);
	if (rcode < 0) return rcode;

	/*
	 *	Try to write the packet which we were given.
	 */
	return fr_bio_dedup_write(bio, packet_ctx, buffer, size);
}


/** The write is blocked, but we don't have "item".
 *
 *  We couldn't write out the entire packet, the bio is blocked.  Don't write anything else until we become
 *  unblocked!
 *
 *  Do NOT free the timer.  We can still expire old entries.
 */
static ssize_t fr_bio_dedup_blocked_data(fr_bio_dedup_t *my, uint8_t const *buffer, size_t size, ssize_t rcode)
{
	fr_assert(!my->partial);
	fr_assert(rcode > 0);
	fr_assert((size_t) rcode < size);

	if (fr_bio_dedup_buffer_save(my, buffer, size, rcode) < 0) return fr_bio_error(OOM);

	/*
	 *	Reset the write routine, so that if the application tries any more writes, the data
	 *	gets written first.
	 */
	my->bio.write = fr_bio_dedup_write_data;
	return rcode;
}

/*
 *	There is no fr_bio_dedup_rewrite(), packets are never re-written by this bio.
 */

/** Resume writes.
 *
 *  Write the rest of any partly written reply or data, and then write the replies on the pending list.
 *
 * @return
 *	- <0 on error
 *	- 0 for "still blocked"
 *	- 1 for "can resume"
 */
static int fr_bio_dedup_write_resume(fr_bio_t *bio)
{
	ssize_t rcode;
	fr_bio_dedup_t *my = talloc_get_type_abort(bio, fr_bio_dedup_t);

	if (my->bio.write == fr_bio_dedup_write) {
		rcode = fr_bio_dedup_flush_pending(my);

	} else {
		/*
		 *	fr_bio_dedup_write_partial() or fr_bio_dedup_write_data() writes the rest of the partial
		 *	data, and then writes the replies on the pending list.  The NULL buffer tells
		 *	fr_bio_dedup_write() to flush the next bio.
		 */
		rcode = my->bio.write(bio, NULL, NULL, SIZE_MAX);
	}

	if ((rcode < 0) && (rcode != fr_bio_error(IO_WOULD_BLOCK))) return (int)rcode;	/* fr_bio_error() codes fit in an int */

	/*
	 *	We are still blocked if there is partial data, or a pending reply.  A flush of the next bio may
	 *	also return IO_WOULD_BLOCK, but the write_resume callback of the next bio resumes the next bio.
	 */
	if (my->bio.write != fr_bio_dedup_write) return 0;

	return (fr_bio_dedup_pending_list_num_elements(&my->pending) == 0);
}

/** Release every entry which expires within 10ms of now
 *
 *  Because a pending entry is in the expiry tree, the timer also releases pending entries.  Pending entries
 *  which expire mean that they were never written, so we can just clean them up.
 */
static void fr_bio_dedup_timer(UNUSED fr_timer_list_t *tl, fr_time_t now, void *uctx)
{
	fr_bio_dedup_t *my = talloc_get_type_abort(uctx, fr_bio_dedup_t);
	fr_bio_dedup_entry_t *item;
	fr_time_t expires;

	fr_assert(my->first != NULL);
	fr_assert(fr_rb_first(&my->rb) == my->first);

	my->first = NULL;

	/*
	 *	Expire all entries which are within 10ms of "now".  That way we don't reset the event many
	 *	times in short succession.
	 */
	expires = fr_time_add(now, fr_time_delta_from_msec(10));

	while ((item = fr_rb_first(&my->rb)) != NULL) {
		if (fr_time_gt(item->expires, expires)) break;

		fr_bio_dedup_release(my, item, (item->state == FR_BIO_DEDUP_STATE_NO_REPLY) ?
				     FR_BIO_DEDUP_NO_REPLY : FR_BIO_DEDUP_EXPIRED);
	}

	(void) fr_bio_dedup_timer_reset(my);
}

/** Write raw data to the bio.
 *
 *  Due to the BIO API, this function can be passed a NULL buffer (for flushing the BIOs), and it can't be
 *  passed a #fr_bio_dedup_entry_t.  Instead, it has to be passed a "void *packet_ctx", and it calls the
 *  #fr_bio_dedup_get_item_t callback to find the entry.
 *
 *  When there is an entry, the reply in the entry must be the data which is being written, and this
 *  function calls fr_bio_dedup_respond().  The one difference is that for an entry marked with
 *  fr_bio_dedup_no_reply() or fr_bio_dedup_conflict(), this function returns the full size instead of 0.
 *  When there is no entry, the data is written as un-tracked data.
 *
 *  The application can call fr_bio_dedup_respond() directly instead of calling this function.
 *
 *  A NULL buffer flushes the next bio, writes the replies on the pending list, and then flushes the next bio
 *  again.  The function returns IO_WOULD_BLOCK if this bio or the next bio still has data to write.
 */
static ssize_t fr_bio_dedup_write(fr_bio_t *bio, void *packet_ctx, void const *buffer, size_t size)
{
	ssize_t rcode;
	fr_bio_dedup_entry_t *item;
	fr_bio_dedup_t *my = talloc_get_type_abort(bio, fr_bio_dedup_t);
	fr_bio_t *next;

	fr_assert(!my->partial);

	/*
	 *	There must be a next bio.
	 */
	next = fr_bio_next(&my->bio);
	fr_assert(next != NULL);

	/*
	 *	The caller is trying to flush data.  We don't have any partial data, but the next bio might,
	 *	and that data has to be written before any pending replies.
	 */
	if (!buffer) {
		rcode = next->write(next, packet_ctx, NULL, size);
		if (rcode < 0) return rcode;

		rcode = fr_bio_dedup_flush_pending(my);
		if (rcode < 0) return rcode;

		/*
		 *	The next bio can accept a reply, but still be waiting to write it.  e.g. the TLS bio,
		 *	when the socket is blocked.  Flush it again, so that the caller knows if there's still
		 *	data to write.
		 */
		return next->write(next, packet_ctx, NULL, size);
	}

	/*
	 *	We need the item pointer to mark this entry as blocked.  If that doesn't exist, then we try
	 *	really hard to write out the un-tracked data.
	 */
	item = NULL;
	if (my->config.get_item) item = my->config.get_item(bio, packet_ctx);

	if (item) {
		switch (item->state) {
			/*
			 *	We're not replying.  Just say "we responded".  We return the full size of the
			 *	data to tell the application that everything is OK.
			 */
		case FR_BIO_DEDUP_STATE_ACTIVE_NO_REPLY:
		case FR_BIO_DEDUP_STATE_NO_REPLY:
		case FR_BIO_DEDUP_STATE_CLEANUP:
			rcode = fr_bio_dedup_respond(bio, item);
			if (rcode < 0) return rcode;
			return size;

			/*
			 *	Other cases are handled by fr_bio_dedup_respond().  The data being written
			 *	here must match the cached entry.
			 */
		case FR_BIO_DEDUP_STATE_ACTIVE:
		case FR_BIO_DEDUP_STATE_REPLIED:
		case FR_BIO_DEDUP_STATE_PENDING:
		case FR_BIO_DEDUP_STATE_PARTIAL:
		case FR_BIO_DEDUP_STATE_CANCELLED:
		case FR_BIO_DEDUP_STATE_FREE:
			fr_assert(item->reply_ctx == packet_ctx);
			fr_assert(item->reply == buffer);
			fr_assert(item->reply_size == size);
			break;
		}

		return fr_bio_dedup_respond(bio, item);
	}

	/*
	 *	Write out the un-tracked data.  If there's an error, OR we wrote nothing, return.
	 *
	 *	Note that we don't mark the socket as blocked if the next bio didn't write anything.  We want
	 *	the caller to know that the write didn't succeed, and the caller takes care of managing the
	 *	current packet.  So there's no need for us to do that.
	 */
	rcode = next->write(next, packet_ctx, buffer, size);
	if (rcode <= 0) return rcode;

	if ((size_t) rcode == size) return rcode;

	return fr_bio_dedup_blocked_data(my, buffer, size, rcode);
}

/** Compare two entries of the dedup tree for an unconnected socket
 *
 *  Sort first by address, then by dedup key.
 */
static fr_cmp_ret_t fr_bio_dedup_addr_cmp(void const *one, void const *two)
{
	fr_bio_dedup_entry_t const *a = one, *b = two;
	fr_cmp_ret_t ret;

	ret = fr_socket_cmp(a->addr, b->addr);
	if (ret != 0) return ret;

	return a->my->config.dedup_cmp(a, b);
}

/** Search the dedup tree for a new packet, and insert the entry for a new request
 *
 *  For a duplicate request, the dedup bio writes the cached reply again if the reply was already written.
 *  For a conflicting request, the dedup bio calls fr_bio_dedup_conflict() on the older entry.
 *
 *  @param my		the dedup bio
 *  @param item		the entry for the packet which was just read
 *  @param packet_ctx	the `packet_ctx` of the read
 *  @return
 *	- false - discard the packet.  The entry is not in the dedup tree.
 *	- true - the packet is a new request, and the entry is in the dedup tree.
 */
static bool fr_bio_dedup_check(fr_bio_dedup_t *my, fr_bio_dedup_entry_t *item, void *packet_ctx)
{
	fr_bio_dedup_entry_t *old;
	bool processing;

	item->dedup_ctx = my->config.dedup_ctx(item, item->packet, item->packet_size, packet_ctx);
	if (!item->dedup_ctx) return false;

	/*
	 *	There's no matching item by key, we're done.
	 */
	if (fr_rb_find((void **) &old, &my->dedup, item) < 0) return false;

	/*
	 *	There is a pre-existing item by key.  It could be the same packet, or a different one.
	 *
	 *	Do a more complete packet comparison.  If it's the same packet, then reply (or not), depending
	 *	on if we had a reply.
	 *
	 *	Otherwise, mark the old packet as conflicting, and accept the new packet.
	 */
	if (old) {
		/*
		 *	The dedup bio calls the `signal` callback only while the application is still processing
		 *	the old request, i.e. before the application calls fr_bio_dedup_respond() for `old`.
		 */
		processing = (old->state == FR_BIO_DEDUP_STATE_ACTIVE) ||
			     (old->state == FR_BIO_DEDUP_STATE_ACTIVE_NO_REPLY);

		if (my->config.duplicate_cmp(old, item) == 0) {
			fr_time_t expires;

			/*
			 *	If the old request is still (somewhat) alive, then extend the expiry timer by
			 *	one second.  Then, if we have a reply, send it.  Any write error releases the entry,
			 *	so we have to extend the timer before writing.
			 */
			switch (old->state) {
			case FR_BIO_DEDUP_STATE_REPLIED:
			case FR_BIO_DEDUP_STATE_PENDING:
			case FR_BIO_DEDUP_STATE_NO_REPLY:
			case FR_BIO_DEDUP_STATE_PARTIAL:
			case FR_BIO_DEDUP_STATE_ACTIVE:
			case FR_BIO_DEDUP_STATE_ACTIVE_NO_REPLY:
				expires = fr_time_add_time_delta(fr_time(), FR_BIO_DEDUP_DUPLICATE_DELAY);
				if (fr_time_gt(expires, old->expires)) (void) fr_bio_dedup_entry_extend(&my->bio, old, expires);

				if (old->state == FR_BIO_DEDUP_STATE_REPLIED) (void) fr_bio_dedup_respond(&my->bio, old);
				break;

			default:
				/*
				 *	Entries are always out of the dedup tree before they move to
				 *	CANCELLED, CLEANUP, or FREE.
				 */
				fr_assert(0);
				break;
			}

			if (processing && my->config.signal) my->config.signal(&my->bio, old, FR_SIGNAL_DUP);
			return false;
		}

		/*
		 *	fr_bio_dedup_conflict() releases an old entry which the application has finished processing,
		 *	and the release can free the entry.  Because `old` can then point to freed memory, we check
		 *	`processing`, and not `old->state`.  fr_bio_dedup_conflict() marks an old entry which the
		 *	application is still processing as #FR_BIO_DEDUP_STATE_CLEANUP, and that entry stays valid for
		 *	the `signal` callback.
		 */
		if (fr_bio_dedup_conflict(&my->bio, old) < 0) return false;

		if (processing && my->config.signal) my->config.signal(&my->bio, old, FR_SIGNAL_CANCEL);
	}

	return (fr_rb_insert(&my->dedup, item) == 0);
}

static ssize_t fr_bio_dedup_read(fr_bio_t *bio, void *packet_ctx, void *buffer, size_t size)
{
	ssize_t rcode;
	fr_bio_dedup_entry_t *item;
	fr_bio_dedup_t *my = talloc_get_type_abort(bio, fr_bio_dedup_t);
	fr_bio_t *next;

	/*
	 *	Be safe if reads are paused.  The application shouldn't call us.
	 */
	if (my->read_paused) return fr_bio_error(IO_WOULD_BLOCK);

	fr_assert(my->num_used < my->config.max_active);

	/*
	 *	There must be a next bio.
	 */
	next = fr_bio_next(&my->bio);
	fr_assert(next != NULL);

	/*
	 *	Read the packet.  If error or nothing, return immediately.
	 */
	rcode = next->read(next, packet_ctx, buffer, size);
	if (rcode <= 0) return rcode;

	/*
	 *	Get an entry from the free list, or allocate a new entry if the free list is empty.
	 */
	item = fr_bio_dedup_list_pop_head(&my->free);
	if (!item) {
		item = talloc_zero(my, fr_bio_dedup_entry_t);
		if (!item) return fr_bio_error(OOM);
	}
	my->num_used++;

	*item = (fr_bio_dedup_entry_t) {
		.my = my,
		.packet = buffer,
		.packet_size = (size_t) rcode,
		.state = FR_BIO_DEDUP_STATE_ACTIVE,
	};

	/*
	 *	Unconnected sockets track and compare addresses.  Since the addresses may go away, we need to keep a local copy.
	 */
	if (!my->config.connected) {
		fr_bio_fd_packet_ctx_t *fd_ctx;

		fd_ctx = (fr_bio_fd_packet_ctx_t *) (((uint8_t *) packet_ctx) + my->config.offset);

		fr_assert((fd_ctx->socket.af == AF_INET) || (fd_ctx->socket.af == AF_INET6));

		item->addr = talloc(item, fr_socket_t);
		if (!item->addr) {
			fr_bio_dedup_entry_free(my, item);
			return fr_bio_error(OOM);
		}
		*item->addr = fd_ctx->socket;
	}

	/*
	 *	Do we receive this packet?  If not, put it back into the free list.
	 */
	if (!fr_bio_dedup_check(my, item, packet_ctx)) {
		fr_assert(!fr_rb_node_inline_in_tree(&item->dedup));
		fr_bio_dedup_entry_free(my, item);
		return 0;
	}

	/*
	 *	The caller owns `buffer`, and may reuse `buffer` for the next read.  Because the entry needs
	 *	the packet until the entry is freed, we keep a local copy.  We copy the packet only after
	 *	fr_bio_dedup_check(), so that duplicates are not copied.
	 *
	 *	fr_bio_dedup_check() has put the entry into the dedup tree, and fr_bio_dedup_entry_free() does
	 *	not remove the entry from the dedup tree.  We therefore remove the entry before freeing it.
	 */
	item->packet = talloc_memdup(item, buffer, (size_t) rcode);
	if (!item->packet) {
		(void) fr_rb_remove_by_inline_node(&my->dedup, &item->dedup);
		fr_bio_dedup_entry_free(my, item);
		return fr_bio_error(OOM);
	}

	fr_bio_dedup_list_insert_tail(&my->active, item);

	/*
	 *	Tell the application that we've received a packet.
	 */
	my->config.receive(bio, item, packet_ctx);

	/*
	 *	We've hit our limit of packets to process.  Pause reads until an entry is freed.
	 *
	 *	fr_bio_dedup_entry_free() then resumes reads.
	 */
	if (my->num_used >= my->config.max_active) {
		my->read_paused = true;

		if (my->cb.read_blocked) (void) my->cb.read_blocked(&my->bio);
	}

	return rcode;
}

static fr_cmp_ret_t _entry_cmp(void const *one, void const *two)
{
	fr_bio_dedup_entry_t const *a = one;
	fr_bio_dedup_entry_t const *b = two;
	int ret;

	fr_assert(a->packet);
	fr_assert(b->packet);

	ret = fr_time_cmp(a->expires, b->expires);
	if (ret != 0) return ret;

	/*
	 *	Technically two timestamps can be equal, even at nanosecond resolution.  We pick something
	 *	else to make the entries unique.  All we care is that (a) the entries are ordered, and (b)
	 *	that they are unique.
	 */
	return CMP(a, b);
}

/** Cancel one item.
 *
 *  @param bio		the binary IO handler
 *  @param item		the dedup context from #fr_bio_dedup_respond_t
 */
void fr_bio_dedup_entry_cancel(fr_bio_t *bio, fr_bio_dedup_entry_t *item)
{
	fr_bio_dedup_t *my = talloc_get_type_abort(bio, fr_bio_dedup_t);

	fr_assert(item->state != FR_BIO_DEDUP_STATE_FREE);

	fr_bio_dedup_release(my, item, FR_BIO_DEDUP_CANCELLED);
}

/** Extend the expiry time for an entry
 *
 *  @param bio		the binary IO handler
 *  @param item		the dedup context from #fr_bio_dedup_respond_t
 *  @param expires     	the new expiry time
 *  @return
 *	- <0 error
 *	- 0 success
 */
int fr_bio_dedup_entry_extend(fr_bio_t *bio, fr_bio_dedup_entry_t *item, fr_time_t expires)
{
	fr_bio_dedup_t *my = talloc_get_type_abort(bio, fr_bio_dedup_t);

	switch (item->state) {
		/*
		 *	An active entry is not in the expiry tree, so we only save the expiry time.  When the
		 *	application finishes, the entry keeps the later of this time, and now plus the lifetime.
		 */
	case FR_BIO_DEDUP_STATE_ACTIVE:
	case FR_BIO_DEDUP_STATE_ACTIVE_NO_REPLY:
		item->expires = expires;
		return 0;

	case FR_BIO_DEDUP_STATE_CLEANUP:
		return 0;

	case FR_BIO_DEDUP_STATE_NO_REPLY:
	case FR_BIO_DEDUP_STATE_REPLIED:
	case FR_BIO_DEDUP_STATE_PENDING:
		break;

		/*
		 *	A partially written reply is not in the expiry tree, so we can change the expiry time
		 *	without moving the entry.  When the write finishes, it's added to the expiry tree.
		 */
	case FR_BIO_DEDUP_STATE_PARTIAL:
		item->expires = expires;
		return 0;

	case FR_BIO_DEDUP_STATE_CANCELLED:
	case FR_BIO_DEDUP_STATE_FREE:
		fr_assert(0);
		return fr_bio_error(GENERIC);
	}

	/*
	 *	Change places in the tree.
	 */
	item->expires = expires;
	(void) fr_rb_remove_by_inline_node(&my->rb, &item->node);
	(void) fr_rb_insert(&my->rb, item);

	/*
	 *	If the entry was not the first entry, and is still not the first entry, we don't need to
	 *	change the timers.
	 *
	 *	Otherwise we clear the "first" flag, so that the reset timer function will change the timer
	 *	value.  An entry which moves earlier can become the first entry.
	 */
	if ((my->first != item) && (fr_rb_first(&my->rb) != item)) return 0;

	my->first = NULL;

	return fr_bio_dedup_timer_reset(my);
}

/** Mark an entry as "we intend to never reply"
 *
 *  The application calls this function while it is processing the request, and then later calls
 *  fr_bio_dedup_respond() once, when it has finished processing the request.  fr_bio_dedup_respond() does
 *  not write a reply, and moves the entry to the expiry tree.  The entry is cleaned up when it expires,
 *  with reason #FR_BIO_DEDUP_NO_REPLY.  Calling fr_bio_dedup_respond() a second time is an error.
 *
 *  The entry must still be active, i.e. received, but not replied.  Or, it must be in the
 *  #FR_BIO_DEDUP_STATE_CLEANUP, as we can mark a request as conflicting before the application has finished
 *  processing it.
 *
 *  Any other state is an application error.
 *
 *  @param bio		the binary IO handler
 *  @param item		the dedup context from #fr_bio_dedup_receive_t
 *  @return
 *	- <0 error, the entry is unchanged
 *	- 0 success
 */
int fr_bio_dedup_no_reply(UNUSED fr_bio_t *bio, fr_bio_dedup_entry_t *item)
{
	switch (item->state) {
		/*
		 *	The entry keeps any expiry time which a duplicate saved in the entry.
		 */
	case FR_BIO_DEDUP_STATE_ACTIVE:
		item->state = FR_BIO_DEDUP_STATE_ACTIVE_NO_REPLY;
		return 0;

		/*
		 *	A newer request conflicted with this request while the application was processing this
		 *	request.  We don't release the entry here, as the application then calls
		 *	fr_bio_dedup_respond(), which releases the entry.
		 *
		 *	We could require that the application call _either_ fr_bio_dedup_no_reply(), or
		 *	fr_bio_dedup_respond().  But doing that means that every call to
		 *	fr_bio_dedup_respond() has to check for "we don't reply".  Doing it this way means
		 *	that the application can call fr_bio_dedup_no_reply() at any point.  Which means that
		 *	the normal "request / reply" state machine doesn't have to change.
		 */
	case FR_BIO_DEDUP_STATE_CLEANUP:
		return 0;

	case FR_BIO_DEDUP_STATE_ACTIVE_NO_REPLY:
	case FR_BIO_DEDUP_STATE_NO_REPLY:
	case FR_BIO_DEDUP_STATE_PENDING:
	case FR_BIO_DEDUP_STATE_REPLIED:
	case FR_BIO_DEDUP_STATE_PARTIAL:
	case FR_BIO_DEDUP_STATE_CANCELLED:
	case FR_BIO_DEDUP_STATE_FREE:
		break;
	}

	fr_assert(0);
	return fr_bio_error(GENERIC);
}

/** Mark an entry as conflicting with a newer request
 *
 *  The dedup bio calls this function when a newer request is found to conflict with an older request which
 *  the application may still be processing.  The old entry stays in the active list, but is marked as
 *  #FR_BIO_DEDUP_STATE_CLEANUP.  The entry is then released when the application finishes processing the
 *  older request, and calls fr_bio_dedup_respond().
 *
 *  If the application has already finished processing the older request, the entry is released now, with
 *  reason #FR_BIO_DEDUP_CANCELLED.
 *
 *  - Replied, or "no reply" and waiting to expire.  The entry is released.
 *  - Pending reply.  The dedup bio removes the entry from the pending list, and releases the entry.
 *  - Reply partially written.  The rest of the reply is still written, as the next bio has already
 *    started writing the reply.  The entry is marked #FR_BIO_DEDUP_STATE_CANCELLED, and goes back to the
 *    free list once the write finishes.
 *
 *  Any other state is a programming error.  Because the dedup bio has already removed a cancelled,
 *  cleanup, or free entry from the dedup tree, neither fr_bio_dedup_check() nor the application can find
 *  the entry to pass to this function.
 *
 *  @param bio		the binary IO handler
 *  @param item		the older entry, which conflicts with a newer request
 *  @return
 *	- <0 error, the entry is unchanged
 *	- 0 success
 */
int fr_bio_dedup_conflict(fr_bio_t *bio, fr_bio_dedup_entry_t *item)
{
	fr_bio_dedup_t *my = talloc_get_type_abort(bio, fr_bio_dedup_t);

	/*
	 *	Remove the older entry from the dedup tree, so that fr_bio_dedup_check() can insert the
	 *	newer entry, which has the same key.  An entry marked #FR_BIO_DEDUP_STATE_CLEANUP stays in the
	 *	active list, but is no longer in the dedup tree.
	 */
	(void) fr_rb_remove_by_inline_node(&my->dedup, &item->dedup);

	switch (item->state) {
	case FR_BIO_DEDUP_STATE_ACTIVE:
	case FR_BIO_DEDUP_STATE_ACTIVE_NO_REPLY:
		item->state = FR_BIO_DEDUP_STATE_CLEANUP;
		return 0;

		/*
		 *	fr_bio_dedup_release() removes the entry from the expiry tree, removes a pending entry
		 *	from the pending list, and puts the entry on the free list.  For a partially written
		 *	entry, fr_bio_dedup_release() only sets the state to #FR_BIO_DEDUP_STATE_CANCELLED.
		 *	fr_bio_dedup_write_partial() then puts the entry on the free list when the write finishes.
		 */
	case FR_BIO_DEDUP_STATE_REPLIED:
	case FR_BIO_DEDUP_STATE_NO_REPLY:
	case FR_BIO_DEDUP_STATE_PENDING:
	case FR_BIO_DEDUP_STATE_PARTIAL:
		fr_bio_dedup_release(my, item, FR_BIO_DEDUP_CANCELLED);
		return 0;

	case FR_BIO_DEDUP_STATE_CANCELLED:
	case FR_BIO_DEDUP_STATE_CLEANUP:
	case FR_BIO_DEDUP_STATE_FREE:
		break;
	}

	fr_assert(0);
	return fr_bio_error(GENERIC);
}


/** Discard all outstanding data.
 *
 *  Throw away the rest of a partially written reply, and forget the partially written entry.
 *
 *  A partially written entry is not currently in list or tree, so we have to put the entry back where it can
 *  be cleaned up:
 *
 *  - #FR_BIO_DEDUP_STATE_PARTIAL: the reply was never fully written.  The entry goes back on the active
 *    list, as an entry which has not been replied to.  fr_bio_dedup_shutdown() then releases the entry
 *    with the other active entries.
 *
 *  - #FR_BIO_DEDUP_STATE_CANCELLED: fr_bio_dedup_release() has already called the release callback.  The
 *    entry goes on the free list, as fr_bio_dedup_write_partial() does once the rest of the reply has
 *    been written.
 */
static int fr_bio_dedup_discard(fr_bio_t *bio)
{
	fr_bio_dedup_t *my = talloc_get_type_abort(bio, fr_bio_dedup_t);
	fr_bio_dedup_entry_t *item = my->partial;

	if (my->buffer.start) fr_bio_buf_reset(&my->buffer);
	my->partial = NULL;

	if (!item) return 0;

	switch (item->state) {
	case FR_BIO_DEDUP_STATE_PARTIAL:
		item->state = FR_BIO_DEDUP_STATE_ACTIVE;
		fr_bio_dedup_list_insert_tail(&my->active, item);
		break;

	case FR_BIO_DEDUP_STATE_CANCELLED:
		fr_bio_dedup_entry_free(my, item);
		break;

	default:
		fr_assert(0);
		break;
	}

	return 0;
}

/**  Remove the dedup cache
 *
 */
static int fr_bio_dedup_shutdown(fr_bio_t *bio)
{
	fr_rb_iter_inorder_t iter;
	fr_bio_dedup_entry_t *item;
	fr_bio_dedup_t *my = talloc_get_type_abort(bio, fr_bio_dedup_t);

	talloc_const_free(my->ev);

	/*
	 *	Cancel all outgoing packets.  Don't bother updating the tree or the free list, as all of the
	 *	entries will be deleted when the memory is freed.
	 *
	 *	Because every pending entry is also in the expiry tree, the loop below removes all pending
	 *	entries.
	 */
	while ((item = fr_rb_iter_init_inorder(&my->rb, &iter)) != NULL) {
		fr_rb_iter_delete_inorder(&my->rb, &iter);
		if (item->state == FR_BIO_DEDUP_STATE_PENDING) {
			(void) fr_bio_dedup_pending_list_remove(&my->pending, item);
		}
		(void) fr_rb_remove_by_inline_node(&my->dedup, &item->dedup);
		my->config.release((fr_bio_t *) my, item, FR_BIO_DEDUP_CANCELLED);
	}

	fr_assert(fr_bio_dedup_pending_list_num_elements(&my->pending) == 0);

	while ((item = fr_bio_dedup_list_pop_head(&my->active)) != NULL) {
		(void) fr_rb_remove_by_inline_node(&my->dedup, &item->dedup);
		my->config.release((fr_bio_t *) my, item, FR_BIO_DEDUP_CANCELLED);
	}

	/*
	 *	A partially written entry isn't in any tree or list..  For an entry in
	 *	#FR_BIO_DEDUP_STATE_CANCELLED, fr_bio_dedup_release() has already called the release callback,
	 *	so we only call the release callback for an entry in #FR_BIO_DEDUP_STATE_PARTIAL.
	 */
	if (my->partial) {
		if (my->partial->state == FR_BIO_DEDUP_STATE_PARTIAL) {
			(void) fr_rb_remove_by_inline_node(&my->dedup, &my->partial->dedup);
			my->config.release((fr_bio_t *) my, my->partial, FR_BIO_DEDUP_CANCELLED);
		}
		my->partial = NULL;
	}

#ifndef NDEBUG
	my->ev = NULL;
	my->first = NULL;
#endif

	return 0;
}

/**  Allocate a #fr_bio_dedup_t
 *
 */
fr_bio_t *fr_bio_dedup_alloc(TALLOC_CTX *ctx, fr_bio_dedup_config_t const *cfg, fr_bio_t *next)
{
	fr_bio_dedup_t *my;

	fr_assert(cfg->el);

	fr_assert(cfg->dedup_ctx);
	fr_assert(cfg->dedup_cmp);
	fr_assert(cfg->duplicate_cmp);
	fr_assert(cfg->receive);
	fr_assert(cfg->release);
	if (!cfg->dedup_ctx || !cfg->dedup_cmp || !cfg->duplicate_cmp || !cfg->receive || !cfg->release) return NULL;

	my = talloc_zero(ctx, fr_bio_dedup_t);
	if (!my) return NULL;

	/*
	 *	The dedup bio starts with no entries.  fr_bio_dedup_read() allocates each entry with
	 *	talloc_zero() when the free list is empty.
	 */
	fr_bio_dedup_list_init(&my->free);

	fr_bio_dedup_list_init(&my->active);
	fr_bio_dedup_pending_list_init(&my->pending);

	(void) fr_rb_inline_init(&my->rb, fr_bio_dedup_entry_t, node, _entry_cmp, NULL);

	/*
	 *	For connected sockets, we compare by packet keys only.  For connected sockets, we compare by
	 *	addresses, too.
	 */
	(void) fr_rb_inline_init(&my->dedup, fr_bio_dedup_entry_t, dedup,
				 cfg->connected ? cfg->dedup_cmp : fr_bio_dedup_addr_cmp, NULL);

	my->el = cfg->el;
	my->config = *cfg;

	/*
	 *	Limit to reasonable values.
	 */
	if (!my->config.max_active || (my->config.max_active > (1 << 18))) my->config.max_active = (1 << 18);

	if (!my->config.max_free) my->config.max_free = 1024;
	if (my->config.max_free > (1 << 18)) my->config.max_free = (1 << 18);

	my->bio.write = fr_bio_dedup_write;
	my->bio.read = fr_bio_dedup_read;

	fr_bio_chain(&my->bio, next);

	my->priv_cb.shutdown = fr_bio_dedup_shutdown;
	my->priv_cb.discard = fr_bio_dedup_discard;
	my->priv_cb.write_resume = fr_bio_dedup_write_resume;

	talloc_set_destructor((fr_bio_t *) my, fr_bio_destructor); /* always use a common destructor */

	return (fr_bio_t *) my;
}
