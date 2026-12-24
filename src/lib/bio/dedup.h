#pragma once
/*
 *   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation; either version 2 of the License, or
 *   (at your option) any later version.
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
 * @file lib/bio/dedup.h
 * @brief Binary IO abstractions for deduping of raw packets
 *
 * Read packets from a dedup bio.  Once a packet is read, it is checked
 * against a dedup tree.  Duplicate packets are suppressed.
 *
 * The dedup bio creates the dedup tree.  The application sets the `dedup_cmp` function, which compares the
 * `dedup_ctx` of two #fr_bio_dedup_entry_t.  Each protocol has its own requirements for dedup.  For an
 * unconnected socket, the dedup bio compares the addresses of the two entries before calling `dedup_cmp`.
 *
 * The dedup bio creates the dedup context of each packet with the `dedup_ctx` callback, searches the dedup
 * tree, and inserts new entries.  Only the dedup bio inserts entries into the dedup tree, or removes
 * entries from the dedup tree.
 *
 * When `max_active` entries are in use, the dedup bio pauses reads, and calls the `read_blocked` callback.
 * While reads are paused, fr_bio_read() on the dedup bio returns IO_WOULD_BLOCK, and any unread packet
 * stays in the next bio.  When an entry stops being in use, the dedup bio resumes reads, and calls the
 * `read_resume` callback.  The application sets the callbacks on the dedup bio with fr_bio_cb_set().
 * Because reads stay paused until the `read_resume` callback returns, a read from inside the
 * `read_resume` callback returns IO_WOULD_BLOCK.  The `read_resume` callback should only mark the file
 * descriptor (FD) as readable, and should not read from the dedup bio.
 *
 * @copyright 2024 Network RADIUS SAS (legal@networkradius.com)
 */
RCSIDH(lib_bio_dedup_h, "$Id$")

#include <freeradius-devel/util/event.h>
#include <freeradius-devel/util/rb.h>
#include <freeradius-devel/bio/protocol.h>
#include <freeradius-devel/server/signal.h>

typedef struct fr_bio_dedup_entry_s fr_bio_dedup_entry_t;

#ifndef _BIO_DEDUP_PRIVATE
struct  fr_bio_dedup_entry_s {
	void		*uctx;			//!< user-writable context
	void		*dedup_ctx;		//!< context for dedup purposes
	uint8_t		*packet;	       	//!< cached packet data, which the dedup bio copies and owns.
	size_t		packet_size;		//!< size of the cached packet data
	void		*reply_ctx;		//!< reply ctx
	uint8_t		*reply;			//!< reply cached by the application
	size_t		reply_size;		//!< size of the cached reply

	fr_rb_node_t	dedup;			//!< node in the dedup tree of the dedup bio
};
#endif

typedef enum : uint8_t {
	FR_BIO_DEDUP_EXPIRED = 0,		//!< it's expired, and we have to delete it
	FR_BIO_DEDUP_CANCELLED,			//!< it was cancelled
	FR_BIO_DEDUP_WRITE_ERROR,		//!< IO error
	FR_BIO_DEDUP_INTERNAL_ERROR,		//!< something something, error.
	FR_BIO_DEDUP_NO_REPLY,			//!< We're not replying to this item.
} fr_bio_dedup_release_reason_t;

/** Tell the application that the packet of the current read has the entry `item`
 *
 *  The dedup bio calls `receive` for a new packet only, and after the dedup bio has put `item` into the dedup
 *  tree and the active list.  The application should store `item` in a field of `packet_ctx`, so that it can
 *  find the entry later.  The callback MUST NOT call any other dedup function.
 *
 *  @param bio		the binary IO handler
 *  @param item		the entry for the packet
 *  @param packet_ctx	the `packet_ctx` passed to fr_bio_read()
 */
typedef void (*fr_bio_dedup_receive_t)(fr_bio_t *bio, fr_bio_dedup_entry_t *item, void *packet_ctx);

/** Callback on release the packet (timeout, or cancelled by the application)
 *
 *  The dedup bio has already removed the entry from the dedup tree.  The callback must not remove the
 *  entry from the dedup tree.
 *
 *  The callback function should clean up any additional resources associated with the packet.  The resources
 *  MUST NOT be released until the data is either "released" or "cancelled".
 *
 *  The packet will be cancelled after this call returns.  The cancellation callback will NOT be run.
 *
 *  @param bio		the binary IO handler
 *  @param item		the item to release
 *  @param reason	why this packet is being released
 */
typedef void	(*fr_bio_dedup_release_t)(fr_bio_t *bio, fr_bio_dedup_entry_t *item, fr_bio_dedup_release_reason_t reason);

/** Signal the application about an active request.
 *
 *  The dedup bio calls `signal` from fr_bio_read(), while the application is processing the old request
 *  (associated with `item`) i.e. before the application calls fr_bio_dedup_respond() for `item`.
 *
 *  - #FR_SIGNAL_DUP: the dedup bio read a duplicate of the old request, and discards the duplicate.
 *  - #FR_SIGNAL_CANCEL: the dedup bio read a newer request which conflicts with the old request.  The
 *    application should stop processing the old request.  `item` stays valid, and the application still
 *    should call fr_bio_dedup_respond() for `item` when it stops.  fr_bio_dedup_respond() then releases
 *    `item` without writing a reply.
 *
 *  The dedup bio does not signal when the application calls fr_bio_dedup_conflict() itself.  The callback
 *  MUST NOT call any fr_bio_dedup_*() function.
 *
 *  @param bio		the binary IO handler
 *  @param item		the entry of the old request which the application is still processing
 *  @param sig		#FR_SIGNAL_DUP or #FR_SIGNAL_CANCEL
 */
typedef void (*fr_bio_dedup_signal_cb_t)(fr_bio_t *bio, fr_bio_dedup_entry_t *item, fr_signal_t sig);

typedef fr_bio_dedup_entry_t *(*fr_bio_dedup_get_item_t)(fr_bio_t *bio, void *packet_ctx);

typedef struct {
	fr_event_list_t		*el;		//!< event list

	fr_time_delta_t		lifetime;	//!< default lifetime of dedup entry

	fr_protocol_dedup_ctx_t	dedup_ctx;	//!< create the dedup context of a packet.  It MUST be set.
						///< It MUST NOT keep a pointer to the packet.  See
						///< #fr_protocol_dedup_ctx_t.
	fr_cmp_t		dedup_cmp;	//!< compare the dedup contexts of two #fr_bio_dedup_entry_t.
						///< It MUST be set.
	fr_cmp_t		duplicate_cmp;	//!< returns 0 when two entries with the same key hold the same
						///< packet, i.e. the newer packet is a duplicate.  Non-zero
						///< means that the newer packet conflicts with the older
						///< packet.  It MUST be set.

	fr_bio_dedup_receive_t	receive;	//!< tell the application which entry the dedup bio created
						///< for a new packet.  It MUST be set.
	fr_bio_dedup_release_t	release;	//!< called to release a packet.  It MUST be set.
	fr_bio_dedup_signal_cb_t signal;	//!< tell the application about a duplicate of an old request, or
						///< a conflicting newer request.
						///< May be NULL.
	fr_bio_dedup_get_item_t	get_item;	//!< turn a packet_ctx into a #fr_bio_dedup_entry_t.
						///< May be NULL.

	bool			connected;	//!< this BIO is for a connected socket, where all packets
						///< have the same address.

	size_t			offset;		//!< where #fr_bio_fd_packet_ctx_t is stored in `packet_ctx`.
						///< MUST be the `offset` passed to fr_bio_fd_alloc().  Only used
						///< when `connected` is false.  Only used for unconnected sockets,
						///< and even then, only for AF_INET and AF_INET6.

	uint32_t		max_active;	//!< maximum number of entries in use.  At the limit, the dedup
						///< bio pauses reads.  Zero means 1024.  The maximum is (1 << 18).

	uint32_t		max_free;	//!< maximum number of entries in the free list.  The dedup bio
						///< frees any entry over the limit.  Zero means 1024.  The
						///< maximum is (1 << 18).
} fr_bio_dedup_config_t;

fr_bio_t	*fr_bio_dedup_alloc(TALLOC_CTX *ctx, fr_bio_dedup_config_t const *cfg, fr_bio_t *next) CC_HINT(nonnull);

void		fr_bio_dedup_entry_cancel(fr_bio_t *bio, fr_bio_dedup_entry_t *item) CC_HINT(nonnull);

ssize_t		fr_bio_dedup_respond(fr_bio_t *bio, fr_bio_dedup_entry_t *item) CC_HINT(nonnull);

int		fr_bio_dedup_entry_extend(fr_bio_t *bio, fr_bio_dedup_entry_t *item, fr_time_t expires) CC_HINT(nonnull);

int		fr_bio_dedup_no_reply(fr_bio_t *bio, fr_bio_dedup_entry_t *item) CC_HINT(nonnull);

int		fr_bio_dedup_conflict(fr_bio_t *bio, fr_bio_dedup_entry_t *item) CC_HINT(nonnull);
