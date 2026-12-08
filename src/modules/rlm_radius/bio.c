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
 * @file src/modules/rlm_radius/bio.c
 * @brief RADIUS BIO transport
 *
 * @copyright 2017 Network RADIUS SAS
 * @copyright 2020 Arran Cudbard-Bell (a.cudbardb@freeradius.org)
 */

#include <freeradius-devel/io/application.h>
#include <freeradius-devel/io/listen.h>
#include <freeradius-devel/io/pair.h>
#include <freeradius-devel/server/connection.h>
#include <freeradius-devel/unlang/function.h>
#include <freeradius-devel/unlang/load_balance_priv.h>
#include <freeradius-devel/unlang/subrequest.h>
#include <freeradius-devel/util/heap.h>
#include <freeradius-devel/util/rb_expire.h>


//#include "rlm_radius.h"
#include "track.h"

typedef enum : uint8_t {
	LIMIT_PORTS_NONE = 0,			//!< Source port not restricted
	LIMIT_PORTS_STATIC,			//!< Limited source ports for static home servers
	LIMIT_PORTS_DYNAMIC			//!< Limited source ports for dynamic home servers
} bio_limit_ports_t;

typedef struct {
	char const		*module_name;	//!< the module that opened the connection
	rlm_radius_t const	*inst;		//!< our instance
	fr_event_list_t		*el;	       	//!< Event list.
	trunk_t			*trunk;	       	//!< trunk handler
	fr_bio_fd_config_t	fd_config;	//!< for threads or sockets
	fr_bio_fd_info_t const	*fd_info;	//!< status of the FD.
	fr_radius_ctx_t		radius_ctx;	//!< for signing packets
	bio_limit_ports_t	limit_source_ports;	//!< What type of port limit is in use.
	bool			dynamic;	//!< is this a dynamic home server.
#ifdef WITH_TLS
	SSL_CTX			*ssl_ctx;	//!< TLS context for this thread, NULL if we don't use TLS.
#endif
} bio_handle_ctx_t;

typedef struct {
	bio_handle_ctx_t	ctx;		//!< common struct for home servers and BIO handles

	struct {
		fr_bio_t *fd;			//!< writing
		uint32_t id;			//!< for replication
		fr_rb_expire_t	expires;       	//!< for proxying / client sending
	} bio;

	int			num_ports;
	connection_t		**connections;
} bio_thread_t;

typedef struct bio_request_s bio_request_t;

/** Track the handle, which is tightly correlated with the FD
 *
 */
typedef struct bio_handle_s {
	bio_handle_ctx_t	ctx;		//!< common struct for home servers and BIO handles

	int			fd;			//!< File descriptor.

	bool			eof;			//!< The BIO chain is at EOF, see bio_eof().

	bool			radius_1_1;		//!< RADIUS/1.1 has been negotiated for this connection

	bool			write_blocked;		//!< A stream write blocked, and has not yet resumed.  See
							///< bio_write_blocked() and bio_write_resume().

	struct {
		fr_bio_t		*main;     	//!< what we use for IO
		fr_bio_t		*fd;		//!< raw FD
		fr_bio_t		*mem;		//!< memory wrappers for stream sockets
#ifdef WITH_TLS
		fr_bio_tls_t		*tls;		//!< TLS BIO.
#endif
	} bio;

	connection_t		*conn;

	uint8_t			last_id;		//!< Used when replicating to ensure IDs are distributed
							///< evenly.

	uint32_t		max_packet_size;	//!< Our max packet size. may be different from the parent.

	uint8_t			*buffer;		//!< Receive buffer.
	size_t			buflen;			//!< Receive buffer length.

	radius_track_t		*tt;			//!< RADIUS ID tracking structure.

	fr_time_t		last_reply;		//!< When we last received a reply.
	fr_time_t		last_sent;		//!< last time we wrote a request.
	fr_time_t		first_unanswered;	//!< When the current run of unanswered requests started.  Zero
							///< when no request is waiting for a reply since last_reply.
	uint32_t		timeouts;		//!< Requests which timed out without a reply since the last reply.
							///< Compared with `response_timeouts`.

	fr_timer_list_t		*tl;			//!< Timers for this connection

	fr_timer_t		*zombie_ev;		//!< Zombie timeout.  Only used when `status_check = no`.
	unlang_t const		*instruction;		//!< Instruction which triggered the start of the zombie period.

	bool			status_checking;       	//!< whether we're doing status checks
	bio_request_t		*status_u;		//!< for sending status check packets
	request_t		*status_request;

#ifdef WITH_TLS
	request_t		*conn_request;		//!< owns the TLS bio, and runs the handshake.  This is
							///< separate from status_request.
	struct bio_handle_s    	**p_self;		//!< Tells the handle when the worker frees conn_request.
							///< parented from conn_request.
	bool			tls_starting;		//!< Are we inside of fr_bio_tls_connect() ?
	bool			tls_started;		//!< The connection request has run, and the TLS start is scheduled.
	fr_timer_t		*tls_ev;		//!< Starts the TLS connection.
	fr_timer_t		*tls_failed_ev;		//!< Signals the connection after the TLS connection failed.
#endif

	trunk_connection_t	*tconn;			//!< The trunk connection.  Set by thread_conn_notify(), so it
							///< is NULL until the trunk has started to use the connection.
	trunk_connection_event_t notify_on;		//!< The events which the trunk last asked for.
} bio_handle_t;

/** Is the connection at EOF?
 *
 *  Either the whole BIO chain is at EOF, or the fd is at EOF.
 */
static inline CC_HINT(always_inline) bool bio_at_eof(bio_handle_t const *h)
{
	return h->eof || h->ctx.fd_info->eof;
}


/** Connect request_t to local tracking structure
 *
 */
struct bio_request_s {
	trunk_request_t		*treq;
	rlm_rcode_t		rcode;			//!< from the transport

	uint32_t		priority;		//!< copied from request->async->priority
	fr_time_t		recv_time;		//!< copied from request->async->recv_time

	uint32_t		num_replies;		//!< number of reply packets, sent is in retry.count

	bool			status_check;		//!< is this packet a status check?
	bool			proxied;		//!< is this request being proxied

	fr_pair_list_t		extra;			//!< VPs for debugging, like Proxy-State.

	uint8_t			code;			//!< Packet code.
	uint8_t			id;			//!< Last ID assigned to this packet.
	uint32_t		token;			//!< Last Token assigned to this packet.  Only for RADIUS/1.1.
	uint8_t			*packet;		//!< Packet we write to the network.
	size_t			packet_len;		//!< Length of the packet.
	size_t			partial;		//!< partially sent data

	fr_time_t		last_written;		//!< when the last whole packet was last written.
							///< Suppresses fast / duplicate NAS retransmissions

	radius_track_entry_t	*rr;			//!< ID tracking, resend count, etc.
	fr_timer_t		*ev;			//!< timer for retransmissions
	fr_retry_t		retry;			//!< retransmission timers
};

typedef struct {
	bio_handle_ctx_t	ctx;		//!< for copying to bio_handle_t

	fr_rb_expire_node_t	expire;

	int			num_ports;
	connection_t		*connections[];	//!< for tracking outbound connections
} home_server_t;

/*
 *	Due to RFC 3539 requirements that a proxy doesn't do retransmits itself, the proxy is just a "wire",
 *	and retransmits when the NAS retransmits.  However, many NASes ignore the RFC 5080 Section 2.2.1
 *	requirements on retransmissions, and send packets very quickly.
 *
 *	We therefore limit retransmissions on the proxy to no more than once per second.
 */
#define DUP_INTERVAL fr_time_delta_from_sec(1)


/** Turn a reply code into a module rcode;
 *
 */
static rlm_rcode_t radius_code_to_rcode[FR_RADIUS_CODE_MAX] = {
	[FR_RADIUS_CODE_ACCESS_ACCEPT]		= RLM_MODULE_OK,
	[FR_RADIUS_CODE_ACCESS_CHALLENGE]	= RLM_MODULE_UPDATED,
	[FR_RADIUS_CODE_ACCESS_REJECT]		= RLM_MODULE_REJECT,

	[FR_RADIUS_CODE_ACCOUNTING_RESPONSE]	= RLM_MODULE_OK,

	[FR_RADIUS_CODE_COA_ACK]		= RLM_MODULE_OK,
	[FR_RADIUS_CODE_COA_NAK]		= RLM_MODULE_REJECT,

	[FR_RADIUS_CODE_DISCONNECT_ACK]	= RLM_MODULE_OK,
	[FR_RADIUS_CODE_DISCONNECT_NAK]	= RLM_MODULE_REJECT,

	[FR_RADIUS_CODE_PROTOCOL_ERROR]	= RLM_MODULE_HANDLED,
};

static void		conn_init_writable(UNUSED fr_event_list_t *el, UNUSED int fd,
					   UNUSED int flags, void *uctx);

static int 		encode(bio_handle_t *h, request_t *request, bio_request_t *u, uint8_t id);

static fr_radius_decode_fail_t	decode(TALLOC_CTX *ctx, fr_pair_list_t *reply, uint8_t *response_code,
			       bio_handle_t *h, request_t *request, bio_request_t *u,
			       uint8_t const request_authenticator[static RADIUS_AUTH_VECTOR_LENGTH],
			       uint8_t *data, size_t data_len);

static void		protocol_error_reply(bio_request_t *u, bio_handle_t *h);

static void mod_write(request_t *request, trunk_request_t *treq, bio_handle_t *h);

static void thread_conn_notify(trunk_connection_t *tconn, connection_t *conn, fr_event_list_t *el,
			       trunk_connection_event_t notify_on, void *uctx);

static int _bio_request_free(bio_request_t *u);

static fr_cmp_ret_t home_server_cmp(void const *one, void const *two);

#ifndef NDEBUG
/** Log additional information about a tracking entry
 *
 * @param[in] te	Tracking entry we're logging information for.
 * @param[in] log	destination.
 * @param[in] log_type	Type of log message.
 * @param[in] file	the logging request was made in.
 * @param[in] line 	logging request was made on.
 */
static void bio_tracking_entry_log(fr_log_t const *log, fr_log_type_t log_type, char const *file, int line,
				   radius_track_entry_t *te)
{
	request_t			*request;

	if (!te->request) return;	/* Free entry */

	request = talloc_get_type_abort(te->request, request_t);

	fr_log(log, log_type, file, line, "request %s, allocated %s:%d", request->name,
	       request->alloc_file, request->alloc_line);

	trunk_request_state_log(log, log_type, file, line, talloc_get_type_abort(te->uctx, trunk_request_t));
}
#endif

/** Clear out any connection specific resources from a udp request
 *
 */
static void bio_request_reset(bio_request_t *u)
{
	TALLOC_FREE(u->packet);
	fr_pair_list_free(&u->extra);

	/*
	 *	Can have packet put no u->rr
	 *	if this is part of a pre-trunk status check.
	 */
	if (u->rr) radius_track_entry_release(&u->rr);

	fr_assert(!fr_timer_armed(u->ev));
}

/** Reset a status_check packet, ready to reuse
 *
 */
static void status_check_reset(bio_handle_t *h, bio_request_t *u)
{
	fr_assert(u->status_check == true);

	h->status_checking = false;
	u->num_replies = 0;	/* Reset */
	u->retry.start = fr_time_wrap(0);

	FR_TIMER_DISARM(u->ev);

	bio_request_reset(u);
}

/*
 *	Status-Server checks.  Manually build the packet, and
 *	all of its associated glue.
 */
static void CC_HINT(nonnull) status_check_alloc(bio_handle_t *h)
{
	bio_request_t		*u;
	request_t		*request;
	fr_pair_t		*vp;
	rlm_radius_t const	*inst = h->ctx.inst;

	fr_assert(!h->status_u && !h->status_request);

	MEM(request = request_local_alloc_external(h, (&(request_init_args_t){ .namespace = dict_radius })));
	MEM(u = talloc_zero(request, bio_request_t));
	talloc_set_destructor(u, _bio_request_free);

	h->status_u = u;

	h->status_request = request;
	fr_pair_list_init(&u->extra);

	/*
	 *	Status checks are prioritized over any other packet
	 */
	u->priority = ~(uint32_t) 0;
	u->status_check = true;

	/*
	 *	Allocate outside of the free list.
	 *	There appears to be an issue where
	 *	the thread destructor runs too
	 *	early, and frees the freelist's
	 *	head before the module destructor
	 *      runs.
	 */
	request->async = talloc_zero(request, fr_async_t);
	request->async->request = request;
	talloc_const_free(request->name);
	request->name = talloc_strdup(request, h->ctx.module_name);

	request->packet = fr_packet_alloc(request, false);
	request->reply = fr_packet_alloc(request, false);

	/*
	 *	Create the VPs, and ignore any errors creating them.
	 */
	if (map_list_num_elements(&inst->status_check_map) > 0) {
		map_t *map = NULL;

		while ((map = map_list_next(&inst->status_check_map, map))) {
			(void) map_to_request(request, map, map_to_vp, NULL);
		}
	} else {
		/*
		 *	Ensure that there's a NAS-Identifier with a value.
		 *
		 *	Arguably if there's no status-check map, then the request_pairs are empty.  But
		 *	whatever...
		 */
		if (!fr_pair_find_by_da(&request->request_pairs, NULL, attr_nas_identifier)) {
			MEM(pair_append_request(&vp, attr_nas_identifier) >= 0);
			fr_pair_value_strdup(vp, "status check - are you alive?", false);
		}
	}

	/*
	 *	Always add an Event-Timestamp, and update its value every time we send a packet.
	 *
	 *	The retry code will later update the timestamp, too, but updating it here means that the debug
	 *	output doesn't show a zero-value Event-Timstamp.
	 */
	vp = fr_pair_find_by_da(&request->request_pairs, NULL, attr_event_timestamp);
	if (!vp) {
		MEM(pair_append_request(&vp, attr_event_timestamp) >= 0);
	}
	vp->vp_date = fr_time_to_unix_time(fr_time());

	/*
	 *	Initialize the request IO ctx.  Note that we don't set
	 *	destructors.
	 */
	u->code = inst->status_check;
	request->packet->code = u->code;

	DEBUG3("%s - Status check packet type will be %s", h->ctx.module_name, fr_radius_packet_name[u->code]);
	log_request_proto_pair_list(L_DBG_LVL_3, request, NULL, &request->request_pairs, NULL);
}

/** Connection errored
 *
 * We were signalled by the event loop that a fatal error occurred on this connection.
 *
 * @param[in] el	The event list signalling.
 * @param[in] fd	that errored.
 * @param[in] flags	El flags.
 * @param[in] fd_errno	The nature of the error.
 * @param[in] uctx	The trunk connection handle (tconn).
 */
static void conn_init_error(UNUSED fr_event_list_t *el, UNUSED int fd, UNUSED int flags, int fd_errno, void *uctx)
{
	connection_t		*conn = talloc_get_type_abort(uctx, connection_t);
	bio_handle_t		*h;

	/*
	 *	Connection must be in the connecting state when this fires
	 */
	fr_assert(conn->state == CONNECTION_STATE_CONNECTING);

	h = talloc_get_type_abort(conn->h, bio_handle_t);

	ERROR("%s - Connection %s failed: %s", h->ctx.module_name, h->ctx.fd_info->name, fr_syserror(fd_errno));

	connection_signal_reconnect(conn, CONNECTION_FAILED);
}

/** Status check timer when opening the connection for the first time.
 *
 * Setup retries, or fail the connection.
 */
static void conn_init_timeout(UNUSED fr_timer_list_t *tl, fr_time_t now, void *uctx)
{
	connection_t		*conn = talloc_get_type_abort(uctx, connection_t);
	bio_handle_t		*h;
	bio_request_t		*u;

	/*
	 *	Connection must be in the connecting state when this fires
	 */
	fr_assert(conn->state == CONNECTION_STATE_CONNECTING);

	h = talloc_get_type_abort(conn->h, bio_handle_t);
	u = h->status_u;

	/*
	 *	We're only interested in contiguous, good, replies.
	 */
	u->num_replies = 0;

	switch (fr_retry_next(&u->retry, now)) {
	case FR_RETRY_MRD:
		DEBUG("%s - Reached maximum_retransmit_duration (%pVs > %pVs), failing status checks",
		      h->ctx.module_name, fr_box_time_delta(fr_time_sub(now, u->retry.start)),
		      fr_box_time_delta(u->retry.config->mrd));
		goto fail;

	case FR_RETRY_MRC:
		DEBUG("%s - Reached maximum_retransmit_count (%u > %u), failing status checks",
		      h->ctx.module_name, u->retry.count, u->retry.config->mrc);
	fail:
		connection_signal_reconnect(conn, CONNECTION_FAILED);
		return;

	case FR_RETRY_CONTINUE:
		if (fr_event_fd_insert(h, NULL, conn->el, h->fd, NULL, conn_init_writable,
				       conn_init_error, conn) < 0) {
			PERROR("%s - Failed inserting FD event", h->ctx.module_name);
			connection_signal_reconnect(conn, CONNECTION_FAILED);
		}
		return;
	}

	fr_assert(0);
}

/** Perform the next step of init and negotiation.
 *
 */
static void conn_init_next(UNUSED fr_timer_list_t *tl, UNUSED fr_time_t now, void *uctx)
{
	connection_t		*conn = talloc_get_type_abort(uctx, connection_t);
	bio_handle_t		*h = talloc_get_type_abort(conn->h, bio_handle_t);
	bio_request_t		*u = h->status_u;

	/*
	 *	The previous status check was answered, so start the retries again.  Unlike conn_init_timeout(),
	 *	we do not reset u->num_replies, as we want contiguous good replies.
	 */
	fr_retry_init(&u->retry, fr_time(), &h->ctx.inst->retry[FR_RADIUS_CODE_STATUS_SERVER]);

	if (fr_event_fd_insert(h, NULL, conn->el, h->fd, NULL, conn_init_writable, conn_init_error, conn) < 0) {
		PERROR("%s - Failed inserting FD event", h->ctx.module_name);
		connection_signal_reconnect(conn, CONNECTION_FAILED);
	}
}

/** Read the connection during the init and negotiation stage.
 *
 */
static void conn_init_readable(UNUSED fr_event_list_t *el, UNUSED int fd, UNUSED int flags, void *uctx)
{
	connection_t		*conn = talloc_get_type_abort(uctx, connection_t);
	bio_handle_t		*h = talloc_get_type_abort(conn->h, bio_handle_t);
	trunk_t			*trunk = h->ctx.trunk;
	rlm_radius_t const 	*inst = h->ctx.inst;
	bio_request_t		*u = h->status_u;
	ssize_t			slen;
	fr_pair_list_t		reply;
	uint8_t			code = 0;

	fr_pair_list_init(&reply);
	slen = fr_bio_read(h->bio.main, NULL, h->buffer, h->buflen);
	if (slen == 0) {
		if (bio_at_eof(h)) goto failed;
		return;
	}

	/*
	 *	We're done reading, return.
	 */
	if (slen == fr_bio_error(IO_WOULD_BLOCK)) return;

	if (slen < 0) {
		switch (errno) {
		case ECONNREFUSED:
			ERROR("%s - Failed reading response from socket: there is no server listening on outgoing connection %s",
			      h->ctx.module_name, h->ctx.fd_info->name);
			break;

		default:
			ERROR("%s - Failed reading response from socket: %s",
			      h->ctx.module_name, fr_syserror(errno));
			break;
		}

	failed:
		connection_signal_reconnect(conn, CONNECTION_FAILED);
		return;
	}

	/*
	 *	Where we just return in this function, we're letting
	 *	the response timer take care of progressing the
	 *	connection attempt.
	 */
	fr_assert(slen >= RADIUS_HEADER_LENGTH); /* checked in verify */

	if (!u->packet) {
		ERROR("%s - Received response to expired status check packet",
		       h->ctx.module_name);
		return;
	}

	/*
	 *	Just manually do the Token checks for RADIUS/1.1.
	 */
	if (h->radius_1_1) {
		if (u->token != fr_nbo_to_uint32(h->buffer + 4)) {
			ERROR("%s - Received response with incorrect or expired Token.  Expected %u, got %u",
			      h->ctx.module_name, u->token, fr_nbo_to_uint32(h->buffer + 4));
			return;
		}

	} else if (u->id != h->buffer[1]) {
		ERROR("%s - Received response with incorrect or expired ID.  Expected %u, got %u",
		      h->ctx.module_name, u->id, h->buffer[1]);
		return;
	}

	if (decode(h, &reply, &code,
		   h, h->status_request, h->status_u, u->packet + RADIUS_AUTH_VECTOR_OFFSET,
		   h->buffer, slen) != FR_RADIUS_FAIL_NONE) {
		fr_pair_list_free(&reply);
		return;
	}

	fr_pair_list_free(&reply);	/* FIXME - Do something with these... */

	/*
	 *	Process the error, and count this as a success.
	 *	This is usually used for dynamic configuration
	 *	on startup.
	 */
	if (code == FR_RADIUS_CODE_PROTOCOL_ERROR) protocol_error_reply(u, h);

	/*
	 *	Last trunk event was a failure, be more careful about
	 *	bringing up the connection (require multiple responses).
	 */
	if ((fr_time_gt(trunk->last_failed, fr_time_wrap(0)) && (fr_time_gt(trunk->last_failed, trunk->last_connected))) &&
	    (u->num_replies < inst->num_answers_to_alive)) {
		/*
		 *	Leave the timer in place.  This timer is BOTH when we
		 *	give up on the current status check, AND when we send
		 *	the next status check.
		 */
		DEBUG("%s - Received %u / %u replies for status check, on connection - %s",
		      h->ctx.module_name, u->num_replies, inst->num_answers_to_alive, h->ctx.fd_info->name);
		DEBUG("%s - Next status check packet will be in %pVs",
		      h->ctx.module_name, fr_box_time_delta(fr_time_sub(u->retry.next, fr_time())));

		/*
		 *	Set the timer for the next retransmit.
		 */
		if (fr_timer_at(h, h->tl, &u->ev, u->retry.next, false, conn_init_next, conn) < 0) {
			connection_signal_reconnect(conn, CONNECTION_FAILED);
		}
		return;
	}

	/*
	 *	It's alive!
	 */
	status_check_reset(h, u);

	DEBUG("%s - Connection open - %s", h->ctx.module_name, h->ctx.fd_info->name);

	connection_signal_connected(conn);
}

/** Send initial negotiation.
 *
 */
static void conn_init_writable(UNUSED fr_event_list_t *el, UNUSED int fd, UNUSED int flags, void *uctx)
{
	connection_t		*conn = talloc_get_type_abort(uctx, connection_t);
	bio_handle_t		*h = talloc_get_type_abort(conn->h, bio_handle_t);
	bio_request_t		*u = h->status_u;
	ssize_t			slen;

	if (fr_time_eq(u->retry.start, fr_time_wrap(0))) {
		u->token = fr_rand();
		u->id = u->token & 0xff;	/* We don't care what the value is here */
		h->status_checking = true;	/* Ensure this is valid */
		fr_retry_init(&u->retry, fr_time(), &h->ctx.inst->retry[FR_RADIUS_CODE_STATUS_SERVER]);

	/*
	 *	Status checks can never be retransmitted
	 *	So increment the ID here.
	 */
	} else {
		bio_request_reset(u);
		u->token++;
		u->id = u->token & 0xff;
	}

	DEBUG("%s - Sending %s ID %d over connection %s",
	      h->ctx.module_name, fr_radius_packet_name[u->code], u->id, h->ctx.fd_info->name);

	if (encode(h, h->status_request, u, u->id) < 0) {
	fail:
		connection_signal_reconnect(conn, CONNECTION_FAILED);
		return;
	}
	DEBUG3("Encoded packet");
	HEXDUMP3(u->packet, u->packet_len, NULL);

	fr_assert(u->packet != NULL);
	fr_assert(u->packet_len >= RADIUS_HEADER_LENGTH);

	slen = fr_bio_write(h->bio.main, NULL, u->packet, u->packet_len);

	if (slen == fr_bio_error(IO_WOULD_BLOCK)) goto blocked;

	if (slen < 0) {
		ERROR("%s - Failed sending %s ID %d length %zu over connection %s: %s",
		      h->ctx.module_name, fr_radius_packet_name[u->code], u->id, u->packet_len, h->ctx.fd_info->name, fr_syserror(errno));
		goto fail;
	}

	/*
	 *	@todo - handle partial packets and blocked writes.
	 */
	if ((size_t)slen < u->packet_len) {
	blocked:
		ERROR("%s - Failed sending %s ID %d length %zu over connection %s: writing is blocked",
		      h->ctx.module_name, fr_radius_packet_name[u->code], u->id, u->packet_len, h->ctx.fd_info->name);
		goto fail;
	}

	/*
	 *	Switch to waiting on read and insert the event
	 *	for the response timeout.
	 */
	if (fr_event_fd_insert(h, NULL, conn->el, h->fd, conn_init_readable, NULL, conn_init_error, conn) < 0) {
		PERROR("%s - Failed inserting FD event", h->ctx.module_name);
		goto fail;
	}

	DEBUG("%s - %s request.  Expecting response within %pVs",
	      h->ctx.module_name, (u->retry.count == 1) ? "Originated" : "Retransmitted",
	      fr_box_time_delta(u->retry.rt));

	if (fr_timer_at(h, h->tl, &u->ev, u->retry.next, false, conn_init_timeout, conn) < 0) {
		PERROR("%s - Failed inserting timer event", h->ctx.module_name);
		goto fail;
	}
}

/** Pause the connection when a stream BIO is blocked on write
 *
 * @return
 *	- 1 for "writes are blocked".
 */
static int bio_write_blocked(fr_bio_t *bio)
{
	bio_handle_t		*h = bio->uctx;

	/*
	 *	@todo - the FD BIO runs the write_blocked callbacks only when the FD BIO changes from "not
	 *	blocked" to "blocked".  If the FD BIO is already flagged as blocked, then a write which
	 *	returns IO_WOULD_BLOCK doesn't run the callback, and h->write_blocked stays false.  That
	 *	shouldn't happen, but there's no test for it.
	 *
	 *	The solution is likely to hoist the `write_blocked` flag into a public flag in fr_bio_t.  That
	 *	lets us get rid of `h->write_blocked`.  i.e. having multiple different flags for the same
	 *	state is a source of issues.
	 */
	h->write_blocked = true;

	/*
	 *	The trunk has not started to use the connection, e.g. the TCP connect or the TLS handshake is
	 *	still running.  The BIOs track their own blocked state.
	 */
	if (!h->tconn) return 1;

	DEBUG("%s - Writing is blocked on connection %s", h->ctx.module_name, h->ctx.fd_info->name);

	/*
	 *	Don't requeue the pending requests at this point.  Partial writes will be signaled once
	 *	mod_write() checks the status of the connection.
	 */
	trunk_connection_signal_inactive(h->tconn);
	thread_conn_notify(h->tconn, h->conn, h->conn->el, h->notify_on, NULL);

	return 1;
}

/** Resume the connection when a stream BIO can write again.
 *
 * @return
 *	- 1 for "writes can resume".
 */
static int bio_write_resume(fr_bio_t *bio)
{
	bio_handle_t		*h = bio->uctx;

	h->write_blocked = false;

	if (!h->tconn) return 1;

	DEBUG("%s - Writing is resumed on connection %s", h->ctx.module_name, h->ctx.fd_info->name);

	trunk_connection_signal_active(h->tconn);

	/*
	 *	bio_write_blocked() registered conn_writable_flush() as the write handler.
	 *	The fd is almost always writable, so the handler would run in a loop.  Register the events
	 *	which the trunk wants.
	 */
	thread_conn_notify(h->tconn, h->conn, h->conn->el, h->notify_on, NULL);

	return 1;
}

#ifdef WITH_TLS
/** Start the TLS connection
 *
 * The TLS bio needs to run the interpreter on the connection request.  When the request is added to the
 * worker, the worker runs the request function.  Which is this one.

 * fr_bio_tls_connect() runs the interpreter on the connection request.  The interpreter asserts that the
 * request is not in the runnable heap of the worker, and the worker adds a new request to the heap.  The
 * worker has therefore to run the request once, before the TLS connection can start.  conn_request_hold() adds
 * the timer which calls this function, and the timer runs only after the worker has finished with the request.
 */
static void conn_tls_start(UNUSED fr_timer_list_t *tl, UNUSED fr_time_t now, void *uctx)
{
	bio_handle_t		*h = talloc_get_type_abort(uctx, bio_handle_t);
	int			rcode;

	/*
	 *	From fr_bio_tls_connect() until the "connected" callback, the TLS BIO owns the FD events.  The
	 *	fd bio connect and the TLS handshake both happen after fr_bio_tls_connect().
	 */
	h->tls_starting = true;
	rcode = fr_bio_tls_connect(h->bio.tls);
	h->tls_starting = false;

	if (rcode < 0) {
		PERROR("%s - Failed starting the TLS connection", h->ctx.module_name);
		connection_signal_reconnect(h->conn, CONNECTION_FAILED);
	}
}

/** Tell the handle that the worker freed the connection request
 *
 * The request outlives the handle, so the worker frees the tracker after the handle.
 *
 * The request associated witht the connection is detached, which means that the worker owns the request.  The
 * handle frees the request by cancelling it.  However, when the server shuts down, the worker frees the
 * request while the handle still exists.  We therefore have to disassociate the pointers, otherwise the
 * handle keeps a reference to the freed request, TLS BIO, and the timer.
 */
static inline void bio_handle_detach(bio_handle_t *h)
{
	if (h->p_self) *h->p_self = NULL;
	h->p_self = NULL;
}

/** The worker freed the connection request, which also freed the TLS bio.
 *
 */
static int _bio_handle_self_free(bio_handle_t **p_h)
{
	bio_handle_t	*h = *p_h;

	if (!h) return 0;

	/*
	 *	The timers use the TLS bio, which is gone.
	 */
	FR_TIMER_DELETE(&h->tls_ev);
	FR_TIMER_DELETE(&h->tls_failed_ev);

	h->bio.tls = NULL;
	h->conn_request = NULL;
	h->p_self = NULL;

	return 0;
}

/** The bottom frame of the connection request
 *
 * The worker runs a request which has no frames, and the interpreter asserts that the stack is not empty.  This
 * frame is the bottom of the stack.  The TLS code pushes its own frame above this frame, once the TCP connection
 * is open.
 *
 * The worker has finished with the request as soon as this frame yields.  The function therefore asks for the
 * TLS connection to start from an event, instead of starting the TLS connection here, as the TLS connection
 * runs the interpreter on the request.
 */
static unlang_action_t conn_request_hold(UNUSED request_t *request, void *uctx)
{
	bio_handle_t		*h = talloc_get_type_abort(uctx, bio_handle_t);

	if (h->tls_started) return UNLANG_ACTION_YIELD;

	h->tls_started = true;

	if (fr_timer_in(h, h->tl, &h->tls_ev, fr_time_delta_wrap(0), false, conn_tls_start, h) < 0) {
		PERROR("%s - Failed adding a timer to start the TLS connection", h->ctx.module_name);
		connection_signal_reconnect(h->conn, CONNECTION_FAILED);
	}

	return UNLANG_ACTION_YIELD;
}

/** Allocate the request that owns the TLS bio.
 *
 * The code in src/lib/tls uses a request to handle the BIO and the TLS handshake.  The TLS handshake runs the
 * various unlang sessions for `verify certificate`, etc.
 *
 * This request is only used to manage the TLS state machine.  The status check request is needed for UDP,
 * and is therefore independent.
 *
 * The request is detached, which allows it to be managed by the worker.  When the request is cancelled, it's
 * stack is unwound, and the request is freed.  As a result, the request is not owned by the handle.
 *
 * @param[in] h		the connection handle.  The fd bio MUST be allocated.
 * @return
 *	- 0 on success.
 *	- -1 on failure.
 */
static int conn_request_alloc(bio_handle_t *h)
{
	request_t		*request;
	unlang_interpret_t	*intp;
	static uint64_t		number = 0;

	fr_assert(h->bio.fd);
	fr_assert(!h->conn_request);

	intp = unlang_interpret_get_thread_default();
	if (!intp) {
		ERROR("%s - No interpreter for the TLS connection request", h->ctx.module_name);
		return -1;
	}

	MEM(request = request_local_alloc_internal(intp, &(request_init_args_t) { .detachable = true }));

	MEM(request->packet = fr_packet_alloc(request, false));
	MEM(request->reply = fr_packet_alloc(request, false));

	/*
	 *	The home server is the destination.  The socket names it in log messages and in the
	 *	session-state list.
	 */
	request->packet->socket = h->ctx.fd_info->socket;

	request->number = number++;
	talloc_const_free(request->name);
	MEM(request->name = talloc_typed_asprintf(request, "%s TLS %" PRIu64, h->ctx.module_name, request->number));

	unlang_interpret_set(request, intp);

	if (unlang_function_push(request, conn_request_hold, conn_request_hold, NULL, FR_SIGNAL_NONE,
				 UNLANG_TOP_FRAME, h) == UNLANG_ACTION_FAIL) {
	fail:
		talloc_free(request);
		return -1;
	}

	/*
	 *	Push the request onto the interpreter "runnable" queue.  The worker is now responsible for the
	 *	request.
	 */
	if (unlang_subrequest_child_push_and_detach(request) < 0) goto fail;

	/*
	 *	Remove the `max_request_time` timer, which is automatically added by the worker.  Instead,
	 *	the request lives as long as the connection is up.  Which could be a long time.
	 *
	 *	When the connection is closed, the request is freed.
	 */
	TALLOC_FREE(request->timeout);

	h->conn_request = request;

	MEM(h->p_self = talloc_zero(request, bio_handle_t *));
	*h->p_self = h;
	talloc_set_destructor(h->p_self, _bio_handle_self_free);

	return 0;
}

/** Callback to signal that the TLS connection is open.
 *
 */ 
static void bio_tls_connected(fr_bio_t *bio)
{
	bio_handle_t		*h = bio->uctx;
	fr_tls_connection_t	*tls_conn = fr_bio_tls_conn(h->bio.tls);

	/*
	 *	Now that TLS negotiation is finished, set the local RADIUS/1.1, and allocate the tracking
	 *	structure which uses the RADIUS/1.1 Tokens.
	 */
	if (tls_conn->tls_session->alpn_id == FR_RADIUS_ALPN_RADIUS_1_1) {
		h->radius_1_1 = true;
		h->ctx.radius_ctx.radius_1_1 = true;
		h->ctx.radius_ctx.secure_transport = true;
	}
	MEM(h->tt = radius_track_alloc(h, h->radius_1_1));

	/*
	 *	If we're doing status checks, then we want at least one positive response before signalling
	 *	that the connection is open.  The status check code is the same as for a socket without TLS.
	 *
	 *	Insert an FD event to read from the socket, because the TLS BIO deleted its own "connection
	 *	setup" FD events before calling this function.
	 */
	if (h->ctx.inst->status_check) {
		DEBUG("%s - TLS handshake finished - %s", h->ctx.module_name, h->ctx.fd_info->name);

		status_check_alloc(h);

		if (fr_event_fd_insert(h, NULL, h->conn->el, h->fd, NULL,
				       conn_init_writable, conn_init_error, h->conn) < 0) {
			PERROR("%s - Failed inserting FD event", h->ctx.module_name);
			connection_signal_reconnect(h->conn, CONNECTION_FAILED);
		}
		return;
	}

	DEBUG("%s - TLS connection open - %s", h->ctx.module_name, h->ctx.fd_info->name);

	connection_signal_connected(h->conn);
}

/** Tell the connection that the TLS connection failed
 *
 * The timer runs bio_tls_failed() later, outside of the TLS code.
 */
static void conn_tls_failed(UNUSED fr_timer_list_t *tl, UNUSED fr_time_t now, void *uctx)
{
	bio_handle_t		*h = talloc_get_type_abort(uctx, bio_handle_t);

	connection_signal_reconnect(h->conn, CONNECTION_FAILED);
}

/** Something in TLS failed.
 *
 * The TLS bio calls this function from inside of a read or a write.  The TLS connection also calls this
 * function from inside of the connection frame, which the worker runs for the connection request.
 *
 * Don't free the BIO, and don't signal the connection from here.  Signalling the connection runs
 * conn_close(), which frees the handle, the TLS bio, and the TLS connection, while the TLS code is still
 * running and uses the TLS connection.  Instead, run the signal from a timer.  The timer is a
 * child of the handle, so freeing the handle stops the timer.
 *
 * @todo - using a timer seems to be annoying and problematic.  We need a better way.
 */
static void bio_tls_failed(fr_bio_t *bio)
{
	bio_handle_t		*h = bio->uctx;
	fr_tls_connection_t	*tls_conn = fr_bio_tls_conn(h->bio.tls);

	if (tls_conn->failed == TLS_CONNECTION_FAIL_SYSCALL) {
		ERROR("%s - TLS connection failed - %s - %s", h->ctx.module_name, h->ctx.fd_info->name,
		      fr_syserror(tls_conn->error));
	} else {
		ERROR("%s - TLS connection failed - %s - %s", h->ctx.module_name, h->ctx.fd_info->name,
		      fr_table_str_by_value(fr_tls_connection_fail_table, tls_conn->failed, "<INVALID>"));
	}

	/*
	 *	conn_init() is still running, and returns CONNECTION_STATE_FAILED when fr_bio_tls_connect()
	 *	fails.  Signalling the connection from here would make the connection code handle the same
	 *	failure twice.
	 */
	if (h->tls_starting) return;

	if (fr_timer_armed(h->tls_failed_ev)) return;

	if (fr_timer_in(h, h->tl, &h->tls_failed_ev, fr_time_delta_wrap(0), false, conn_tls_failed, h) < 0) {
		PERROR("%s - Failed adding a timer to signal the failed TLS connection", h->ctx.module_name);

		/*
		 *	We have no other way to update the connection.  A connection which never reconnects is worse
		 *	than the risk of this signal.
		 */
		connection_signal_reconnect(h->conn, CONNECTION_FAILED);
	}
}

/** Allocate the TLS bio
 *
 * @param[in] h		the connection handle.  The fd bio MUST be allocated.
 * @return
 *	- 0 on success.
 *	- -1 on failure.
 */
static int conn_tls_alloc(bio_handle_t *h)
{
	fr_tls_connection_t	*tls_conn;

	if (conn_request_alloc(h) < 0) return -1;

	h->bio.tls = fr_bio_tls_alloc(h->conn_request, h->bio.fd, h->ctx.ssl_ctx, true, false);
	if (!h->bio.tls) {
		/*
		 *	_bio_handle_free() expects that a connection request has a TLS bio.  Without a TLS bio
		 *	nothing owns the request, so cancel the request here.  The worker unwinds and frees
		 *	the request.
		 */
		bio_handle_detach(h);
		unlang_interpret_signal(h->conn_request, FR_SIGNAL_CANCEL);
		h->conn_request = NULL;
		return -1;
	}

	((fr_bio_t *) h->bio.tls)->uctx = h;
	fr_bio_cb_set((fr_bio_t *) h->bio.tls, &(fr_bio_cb_funcs_t) {
			.connected = bio_tls_connected,
			.failed = bio_tls_failed,
		      });

	tls_conn = fr_bio_tls_conn(h->bio.tls);
	tls_conn->name = talloc_typed_asprintf(tls_conn, "%s %s",
					       (h->ctx.fd_config.socket_type == SOCK_DGRAM) ? "DTLS" : "TLS",
					       h->ctx.fd_info->name);

	return 0;
}
#endif

/** Free a connection handle, closing associated resources
 *
 */
static int _bio_handle_free(bio_handle_t *h)
{
	fr_assert(h != NULL);

	fr_assert(h->fd >= 0);

	if (h->status_u) FR_TIMER_DELETE_RETURN(&h->status_u->ev);

#ifdef WITH_TLS
	/*
	 *	Parenting goes "connection request" -> TLS bio -> TLS connection.  The TLS BIO also points to
	 *	the FD BIO.  The TLS bio MUST therefore be freed before the the FD bio.
	 *
	 *	Freeing the TLS bio sends any TLS close_notify, deletes the fd events, and cancels the request.
	 *	The interpreter then cleans it up, and frees everything.
	 *
	 *	If the handle is being freed, then cancel the request.  The request is allocated from the
	 *	interpreter ctx.  The worker will clean up the request after it's cancelled.
	 */
	h->tconn = NULL;

	if (h->conn_request) {
		fr_assert(h->bio.tls);

		/*
		 *	Before closing, forcibly write a TLS close_notify.  But first delete the FD events, so
		 *	if there are any errors writing to the socket (IO error, or IO_WOULD_BLOCK), those are
		 *	ignored, and the close_notify is discarded.
		 */
		(void) fr_event_fd_delete(h->conn->el, h->fd, FR_EVENT_FILTER_IO);
		fr_bio_tls_close_send(h->bio.tls);

		/*
		 *	We're about to free the handle, so but the BIO sticks around until the interpreter
		 *	unwinds the cancelled request.  Remove the callbacks so that they don't try to access
		 *	the freed handle.
		 */
		fr_bio_cb_set((fr_bio_t *) h->bio.tls, NULL);

		bio_handle_detach(h);

		unlang_interpret_signal(h->conn_request, FR_SIGNAL_CANCEL);
		h->bio.tls = NULL;
		h->conn_request = NULL;
	}
#endif

	/*
	 *	The connection code will take care of deleting the FD from the event loop.
	 */

	DEBUG("%s - Connection closed - %s", h->ctx.module_name, h->ctx.fd_info->name);

	return 0;
}

/** Replication is write-only, so the socket never reads.
 *
 *  A stream socket has to be connected before this function runs, as shutdown() on a socket which is not
 *  connected fails with ENOTCONN.
 *
 * @return
 *	- 0 on success, or when the module is not replicating.
 *	- -1 on failure.
 */
static int conn_write_only(bio_handle_t *h)
{
	if ((h->ctx.inst->mode != RLM_RADIUS_MODE_REPLICATE) &&
	    (h->ctx.inst->mode != RLM_RADIUS_MODE_UNCONNECTED_REPLICATE)) return 0;

	fr_assert(h->ctx.fd_info->state == FR_BIO_FD_STATE_OPEN);

	if (fr_bio_fd_write_only(h->bio.fd) < 0) {
		PERROR("%s - Failed setting socket to write-only", h->ctx.module_name);
		return -1;
	}

	return 0;
}

static void bio_connected(fr_bio_t *bio)
{
	bio_handle_t		*h = bio->uctx;

	if (conn_write_only(h) < 0) {
		connection_signal_reconnect(h->conn, CONNECTION_FAILED);
		return;
	}

	DEBUG("%s - Connection open - %s", h->ctx.module_name, h->ctx.fd_info->name);

	connection_signal_connected(h->conn);
}

static void bio_error(fr_bio_t *bio)
{
	bio_handle_t		*h = bio->uctx;

	DEBUG("%s - Connection failed - %s - %s", h->ctx.module_name, h->ctx.fd_info->name,
	      fr_syserror(h->ctx.fd_info->connect_errno));

	connection_signal_reconnect(h->conn, CONNECTION_FAILED);
}

/** The BIO chain is at EOF, and has no more data for us.
 *
 *  For TLS, the peer sent us a close_notify alert.  The fd BIO may not have seen EOF, as the peer can send
 *  a close_notify and keep the TCP connection open.
 */
static void bio_eof(fr_bio_t *bio)
{
	bio_handle_t		*h = bio->uctx;

	h->eof = true;
}

static fr_bio_verify_action_t rlm_radius_verify(UNUSED fr_bio_t *bio, void *verify_ctx, UNUSED void *packet_ctx, const void *data, size_t *size)
{
	fr_radius_decode_fail_t	failure;
	size_t		in_buffer = *size;
	bio_handle_t	*h = verify_ctx;
	uint8_t const	*hdr = data;
	size_t		want;

	if (in_buffer < 20) {
		*size = RADIUS_HEADER_LENGTH;
		return FR_BIO_VERIFY_WANT_MORE;
	}

	/*
	 *	Packet is too large, discard it.
	 */
	want = fr_nbo_to_uint16(hdr + 2);
	if (want > h->ctx.inst->max_packet_size) {
		ERROR("%s - Connection %s received too long packet", h->ctx.module_name, h->ctx.fd_info->name);
		return FR_BIO_VERIFY_ERROR_CLOSE;
	}

	/*
	 *	Not a full packet, we want more data.
	 */
	if (want > *size) {
		*size = want;
		return FR_BIO_VERIFY_WANT_MORE;
	}

#ifndef WITH_TLS
#define REQUIRE_MA(_h) (((_h)->ctx.inst->require_message_authenticator == FR_RADIUS_REQUIRE_MA_YES) || *(_h)->ctx.inst->received_message_authenticator)
#else
#define REQUIRE_MA(_h) (!(_h)->bio.tls && (((_h)->ctx.inst->require_message_authenticator == FR_RADIUS_REQUIRE_MA_YES) || *(_h)->ctx.inst->received_message_authenticator))
#endif
	/*
	 *	See if we need to discard the packet.
	 *
	 *	@todo - rate limit these messages, and find a way to associate them with a request, or even
	 *	the logging destination of the module.
	 */
	if (!fr_radius_ok(data, size, h->ctx.inst->max_attributes, REQUIRE_MA(h), h->radius_1_1, &failure)) {
		if (*size) return FR_BIO_VERIFY_DISCARD;

		PERROR("%s - Connection %s received bad packet", h->ctx.module_name, h->ctx.fd_info->name);

		if (failure == FR_RADIUS_FAIL_MA_MISSING) {
			if (h->ctx.inst->require_message_authenticator == FR_RADIUS_REQUIRE_MA_YES) {
				ERROR("We are configured with 'require_message_authenticator = true'");
			} else {
				ERROR("We previously received a packet from this client which included a Message-Authenticator attribute");
			}
		}

		if (h->ctx.fd_config.socket_type == SOCK_DGRAM) return FR_BIO_VERIFY_DISCARD;

		return FR_BIO_VERIFY_ERROR_CLOSE;
	}

	/*
	 *	@todo - check if the reply is allowed.  Bad replies are discarded later, but it might be worth
	 *	checking them here.
	 */

	/*
	 *	On input, *size is how much data we have.  On output, *size is how much data we want.
	 */
	return (in_buffer >= *size) ? FR_BIO_VERIFY_OK : FR_BIO_VERIFY_WANT_MORE;
}


/** Initialise a new outbound connection
 *
 * @param[out] h_out	Where to write the new file descriptor.
 * @param[in] conn	to initialise.
 * @param[in] uctx	A #bio_handle_ctx_t
 */
CC_NO_UBSAN(function) /* UBSAN: false positive - public vs private connection_t trips --fsanitize=function*/
static connection_state_t conn_init(void **h_out, connection_t *conn, void *uctx)
{
	int			fd;
	bio_handle_t		*h;
	bio_handle_ctx_t	*ctx = uctx; /* thread or home server */
	connection_t		**to_save = NULL;
	fr_bio_t		*next;
	size_t			write_size;

	MEM(h = talloc_zero(conn, bio_handle_t));
	h->ctx = *ctx;
	h->conn = conn;
	h->max_packet_size = h->ctx.inst->max_packet_size;

	MEM(h->tl = fr_timer_list_lst_alloc(h, h->ctx.el->tl));

	MEM(h->buffer = talloc_array(h, uint8_t, h->max_packet_size));
	h->buflen = h->max_packet_size;

	h->bio.fd = fr_bio_fd_alloc(h, &h->ctx.fd_config, 0);
	if (!h->bio.fd) {
		PERROR("%s - failed opening socket", h->ctx.module_name);
	fail:
		talloc_free(h);
		return CONNECTION_STATE_FAILED;
	}

	h->bio.fd->uctx = h;
	h->ctx.fd_info = fr_bio_fd_info(h->bio.fd);

	fd = h->ctx.fd_info->socket.fd;
	fr_assert(fd >= 0);

	/*
	 *	We are proxying to multiple home servers, but using a limited port range.  We must track the
	 *	source port for each home server, so that conn_close() can mark the source port as unused.
	 *	fr_bio_fd_alloc() has picked the source port from the range, and has saved the port in the
	 *	fd_info.
	 */
	switch (ctx->limit_source_ports) {
	case LIMIT_PORTS_NONE:
		break;

	/*
	 *	Dynamic home servers store source port usage in the home_server_t
	 */
	case LIMIT_PORTS_DYNAMIC:
	{
		home_server_t *home = talloc_get_type_abort(ctx, home_server_t);
		int slot;

		fr_assert(h->ctx.fd_info->socket.inet.src_port >= h->ctx.fd_config.src_port_start);
		fr_assert(h->ctx.fd_info->socket.inet.src_port <= h->ctx.fd_config.src_port_end);

		slot = h->ctx.fd_info->socket.inet.src_port - h->ctx.fd_config.src_port_start;
		fr_assert(slot < home->num_ports);

		if (home->connections[slot]) {
			ERROR("%s - Failed opening socket to home server %pV:%u - source port %u is already in use",
			      h->ctx.module_name, fr_box_ipaddr(h->ctx.fd_config.dst_ipaddr), h->ctx.fd_config.dst_port,
			      h->ctx.fd_info->socket.inet.src_port);
			goto fail;
		}

		to_save = &home->connections[slot];
	}
		break;

	/*
	 *	Static home servers store source port usage in bio_thread_t
	 */
	case LIMIT_PORTS_STATIC:
	{
		bio_thread_t *thread = talloc_get_type_abort(ctx, bio_thread_t);
		int slot;

		fr_assert(h->ctx.fd_info->socket.inet.src_port >= h->ctx.fd_config.src_port_start);
		fr_assert(h->ctx.fd_info->socket.inet.src_port <= h->ctx.fd_config.src_port_end);

		slot = h->ctx.fd_info->socket.inet.src_port - h->ctx.fd_config.src_port_start;
		fr_assert(slot < thread->num_ports);

		if (thread->connections[slot]) {
			ERROR("%s - Failed opening socket to home server %pV:%u - source port %u is already in use",
			      h->ctx.module_name, fr_box_ipaddr(h->ctx.fd_config.dst_ipaddr), h->ctx.fd_config.dst_port,
			      h->ctx.fd_info->socket.inet.src_port);
			goto fail;
		}

		to_save = &thread->connections[slot];
	}
		break;
	}

	/*
	 *	Set the destructor now, so that every failure below frees the TLS bio and the connection
	 *	request.
	 */
	h->fd = fd;
	talloc_set_destructor(h, _bio_handle_free);

	/*
	 *	Create a memory BIO for stream sockets.  We want to return only complete packets, and not
	 *	partial packets.
	 *
	 *	@todo - maybe we want to have a fr_bio_verify_t which is independent of fr_bio_mem_t.  That
	 *	way we don't need a memory BIO for UDP sockets, but we can still add a verification layer for
	 *	UDP sockets?
	 */
	next = h->bio.fd;

#ifdef WITH_TLS
	/*
	 *	For TLS, the path goes mem -> TLS -> FD.  The memory BIO sees the decrypted application data,
	 *	and can then run its validation callbacks.
	 */
	if (h->ctx.ssl_ctx) {
		if (conn_tls_alloc(h) < 0) {
			PERROR("%s - Failed allocating the TLS bio", h->ctx.module_name);
			goto fail;
		}

		next = (fr_bio_t *) h->bio.tls;
	} else
#endif
	       /*
		*	Always allocate the tracking table for bare TCP and UDP.
		*/
		MEM(h->tt = radius_track_alloc(h, false));

	/*
	 *	A plain stream socket can accept only part of a packet, so the memory BIO needs a write buffer to
	 *	keep the rest of the packet.  conn_writable_flush() flushes the buffer.  The TLS BIO keeps its own
	 *	pending data, so a TLS connection does not need a write buffer.
	 */
	write_size = 0;
#ifdef WITH_TLS
	if (!h->bio.tls)
#endif
	if (h->ctx.fd_config.socket_type == SOCK_STREAM) write_size = h->ctx.inst->max_packet_size * 4;

	h->bio.mem = fr_bio_mem_alloc(h, (h->ctx.fd_config.socket_type == SOCK_DGRAM) ? 0 : h->ctx.inst->max_packet_size * 4,
				      write_size, next);
	if (!h->bio.mem) {
		PERROR("%s - Failed allocating memory buffer - ", h->ctx.module_name);
		goto fail;
	}

	if (fr_bio_mem_set_verify(h->bio.mem, rlm_radius_verify, h, (h->ctx.fd_config.socket_type == SOCK_DGRAM)) < 0) {
		PERROR("%s - Failed setting validation callback - ", h->ctx.module_name);
		goto fail;
	}

	/*
	 *	Set the BIO read function to be the memory BIO, which will then call the packet verification
	 *	routine.
	 */
	h->bio.main = h->bio.mem;
	h->bio.mem->uctx = h;
	fr_bio_cb_set(h->bio.mem, &(fr_bio_cb_funcs_t) {
			.eof = bio_eof,
			/*
			 *	Datagram sockets drop packets instead of blocking.
			 */
			.write_blocked = (h->ctx.fd_config.socket_type == SOCK_STREAM) ? bio_write_blocked : NULL,
		      });

#ifdef WITH_TLS
	/*
	 *	The TLS BIO owns the FD events until the  bio_tls_connected() is called.
	 *
	 *	The fd bio connect and TLS handshakes all happen after fr_bio_tls_connect().
	 */
	if (h->bio.tls) {
		/*
		 *	The connection request starts the TLS connection, see conn_request_hold().
		 */
		*h_out = h;

		if (to_save) *to_save = conn;

		return CONNECTION_STATE_CONNECTING;
	}
#endif

	/*
	 *	Allocate the status check packet now, because a stream socket can be in the CONNECTING state.
	 */
	if (h->ctx.inst->status_check) status_check_alloc(h);

	/*
	 *	If the socket isn't connected, then do that first.
	 */
	if (h->ctx.fd_info->state != FR_BIO_FD_STATE_OPEN) {
		int rcode;

		fr_assert(h->ctx.fd_info->state == FR_BIO_FD_STATE_CONNECTING);

		/*
		 *	We don't pass timeouts here because the trunk has it's own connection timeouts.
		 */
		rcode = fr_bio_fd_connect_full(h->bio.fd, conn->el, bio_connected, bio_error, NULL, NULL);
		if (rcode < 0) goto fail;

		if (rcode == 0) {
			*h_out = h;
			return CONNECTION_STATE_CONNECTING;
		}

		fr_assert(rcode == 1);

		/*
		 *	Don't return 'h' to the caller when we free it.
		 */
		if (conn_write_only(h) < 0) goto fail;

		*h_out = h;

		DEBUG("%s - Connection open - %s", h->ctx.module_name, h->ctx.fd_info->name);

		return CONNECTION_STATE_CONNECTED;
	}

	/*
	 *	The socket is connected.
	 */
	if (conn_write_only(h) < 0) goto fail;

	/*
	 *	If we're doing status checks, then we want at least
	 *	one positive response before signalling that the
	 *	connection is open.
	 *
	 *	To do this we install special I/O handlers that
	 *	only signal the connection as open once we get a
	 *	status-check response.
	 */
	if (h->ctx.inst->status_check) {
		/*
		 *	Start status checking.
		 *
		 *	If we've had no recent failures we need exactly
		 *	one response to bring the connection online,
		 *	otherwise we need inst->num_answers_to_alive
		 */
		if (fr_event_fd_insert(h, NULL, conn->el, h->fd, NULL,
				       conn_init_writable, conn_init_error, conn) < 0) goto fail;

		/*
		 *	If we're not doing status-checks, signal the connection
		 *	as open as soon as it becomes writable.
		 */
	} else {
		DEBUG("%s - Connection open - %s", h->ctx.module_name, h->ctx.fd_info->name);
		connection_signal_on_fd(conn, fd);
	}

	*h_out = h;

	if (to_save) *to_save = conn;

	return CONNECTION_STATE_CONNECTING;
}

/** Shutdown/close a file descriptor
 *
 */
static void conn_close(UNUSED fr_event_list_t *el, void *handle, void *uctx)
{
	bio_handle_t *h = talloc_get_type_abort(handle, bio_handle_t);

	/*
	 *	There's tracking entries still allocated
	 *	this is bad, they should have all been
	 *	released.
	 */
	if (h->tt && (h->tt->num_requests != 0)) {
#ifndef NDEBUG
		radius_track_state_log(&default_log, L_ERR, __FILE__, __LINE__, h->tt, bio_tracking_entry_log);
#endif
		fr_assert_fail("%u tracking entries still allocated at conn close", h->tt->num_requests);
	}

	/*
	 *	We have opened a limited number of outbound source ports.  This means that when we close a
	 *	port, we have to mark it unused.
	 */
	switch (h->ctx.limit_source_ports) {
	case LIMIT_PORTS_NONE:
		break;

	case LIMIT_PORTS_DYNAMIC:
	{
		int offset;
		home_server_t *home = talloc_get_type_abort(uctx, home_server_t);

		fr_assert(h->ctx.fd_info->socket.inet.src_port >= h->ctx.fd_config.src_port_start);
		fr_assert(h->ctx.fd_info->socket.inet.src_port <= h->ctx.fd_config.src_port_end);

		offset = h->ctx.fd_info->socket.inet.src_port - h->ctx.fd_config.src_port_start;
		fr_assert(offset < home->num_ports);

		fr_assert(home->connections[offset] == h->conn);

		home->connections[offset] = NULL;
	}
		break;

	case LIMIT_PORTS_STATIC:
	{
		int offset;
		bio_thread_t *thread = talloc_get_type_abort(uctx, bio_thread_t);

		fr_assert(h->ctx.fd_info->socket.inet.src_port >= h->ctx.fd_config.src_port_start);
		fr_assert(h->ctx.fd_info->socket.inet.src_port <= h->ctx.fd_config.src_port_end);

		offset = h->ctx.fd_info->socket.inet.src_port - h->ctx.fd_config.src_port_start;
		fr_assert(offset < thread->num_ports);

		fr_assert(thread->connections[offset] == h->conn);

		thread->connections[offset] = NULL;
	}
		break;
	}

	DEBUG4("Freeing handle %p", handle);

	talloc_free(h);
}

/** Connection failed
 *
 * @param[in] handle   	of connection that failed.
 * @param[in] state	the connection was in when it failed.
 * @param[in] uctx	UNUSED.
 */
static connection_state_t conn_failed(void *handle, connection_state_t state, UNUSED void *uctx)
{
	switch (state) {
	/*
	 *	If the connection was connected when it failed,
	 *	we need to handle any outstanding packets and
	 *	timer events before reconnecting.
	 */
	case CONNECTION_STATE_CONNECTED:
	{
		bio_handle_t	*h = talloc_get_type_abort(handle, bio_handle_t); /* h only available if connected */

		/*
		 *	Reset the Status-Server checks.
		 */
		if (h->status_u) FR_TIMER_DISARM(h->status_u->ev);
		break;

	default:
		break;
	}
	}

	return CONNECTION_STATE_INIT;
}

CC_NO_UBSAN(function) /* UBSAN: false positive - public vs private connection_t trips --fsanitize=function*/
static connection_t *thread_conn_alloc(trunk_connection_t *tconn, fr_event_list_t *el,
					  connection_conf_t const *conf,
					  char const *log_prefix, void *uctx)
{
	connection_t		*conn;
	bio_handle_ctx_t	*ctx = uctx; /* thread or home server */

	conn = connection_alloc(tconn, el,
				   &(connection_funcs_t){
					.init = conn_init,
					.close = conn_close,
					.failed = conn_failed
				   },
				   conf,
				   log_prefix,
				   uctx);
	if (!conn) {
		PERROR("%s - Failed allocating state handler for new connection", ctx->inst->name);
		return NULL;
	}
	ctx->trunk = tconn->trunk;
	ctx->module_name = log_prefix;

	return conn;
}

/** Read and discard data
 *
 */
static void conn_discard(UNUSED fr_event_list_t *el, UNUSED int fd, UNUSED int flags, void *uctx)
{
	trunk_connection_t	*tconn = talloc_get_type_abort(uctx, trunk_connection_t);
	bio_handle_t		*h = talloc_get_type_abort(tconn->conn->h, bio_handle_t);
	uint8_t			buffer[4096];
	ssize_t			slen;

	while ((slen = fr_bio_read(h->bio.main, NULL, buffer, sizeof(buffer))) > 0);

	if (slen < 0) {
		switch (errno) {
		case EBADF:
		case ECONNRESET:
		case ENOTCONN:
		case ETIMEDOUT:
			ERROR("%s - Failed draining socket: %s", h->ctx.module_name, fr_syserror(errno));
			trunk_connection_signal_reconnect(tconn, CONNECTION_FAILED);
			break;

		default:
			break;
		}
	}
}

/** Connection errored
 *
 * We were signalled by the event loop that a fatal error occurred on this connection.
 *
 * @param[in] el	The event list signalling.
 * @param[in] fd	that errored.
 * @param[in] flags	El flags.
 * @param[in] fd_errno	The nature of the error.
 * @param[in] uctx	The trunk connection handle (tconn).
 */
static void conn_error(UNUSED fr_event_list_t *el, UNUSED int fd, UNUSED int flags, int fd_errno, void *uctx)
{
	trunk_connection_t	*tconn = talloc_get_type_abort(uctx, trunk_connection_t);
	connection_t		*conn = tconn->conn;
	bio_handle_t		*h = talloc_get_type_abort(conn->h, bio_handle_t);

	if (fd_errno) ERROR("%s - Connection %s failed: %s", h->ctx.module_name, h->ctx.fd_info->name, fr_syserror(fd_errno));

	connection_signal_reconnect(conn, CONNECTION_FAILED);
}

/** The fd is writable, and the connection is blocked on write
 *
 */
CC_NO_UBSAN(function) /* UBSAN: false positive - public vs private connection_t trips --fsanitize=function*/
static void conn_writable_flush(fr_event_list_t *el, int fd, int flags, void *uctx)
{
	trunk_connection_t	*tconn = talloc_get_type_abort(uctx, trunk_connection_t);
	bio_handle_t		*h = talloc_get_type_abort(tconn->conn->h, bio_handle_t);
	ssize_t			slen;

	/*
	 *	Write "no packet" with a size, which signals the BIOs to flush their buffers.
	 *
	 *	The write returns the actual amount of data which was flushed, even though we don't care about
	 *	that.  All we care is that _some_ data was written on success.  If only partial data is
	 *	written, then the BIO returns "would block".
	 */
	slen = fr_bio_write(h->bio.main, NULL, NULL, SIZE_MAX);
	if (slen == fr_bio_error(IO_WOULD_BLOCK)) return;

	if (slen < 0) {
		ERROR("%s - Failed writing pending data on connection %s: %s", h->ctx.module_name,
		      h->ctx.fd_info->name, fr_strerror());
		trunk_connection_signal_reconnect(tconn, CONNECTION_FAILED);
		return;
	}

	bio_write_resume(h->bio.main);

	trunk_connection_callback_writable(el, fd, flags, uctx);
}

CC_NO_UBSAN(function) /* UBSAN: false positive - public vs private connection_t trips --fsanitize=function*/
static void thread_conn_notify(trunk_connection_t *tconn, connection_t *conn,
			       fr_event_list_t *el,
			       trunk_connection_event_t notify_on, UNUSED void *uctx)
{
	bio_handle_t		*h = talloc_get_type_abort(conn->h, bio_handle_t);
	fr_event_fd_cb_t	read_fn = NULL;
	fr_event_fd_cb_t	write_fn = NULL;

	h->tconn = tconn;
	h->notify_on = notify_on;

	switch (notify_on) {
		/*
		 *	We may have sent multiple requests to the
		 *	other end, so it might be sending us multiple
		 *	replies.  We want to drain the socket, instead
		 *	of letting the packets sit in the UDP receive
		 *	queue.
		 */
	case TRUNK_CONN_EVENT_NONE:
		read_fn = conn_discard;
		break;

	case TRUNK_CONN_EVENT_READ:
		read_fn = trunk_connection_callback_readable;
		break;

	case TRUNK_CONN_EVENT_WRITE:
		write_fn = trunk_connection_callback_writable;
		break;

	case TRUNK_CONN_EVENT_BOTH:
		read_fn = trunk_connection_callback_readable;
		write_fn = trunk_connection_callback_writable;
		break;

	}

	/*
	 *	A blocked connection has data which has to reach the fd before the trunk code writes packets.
	 */
	if (h->write_blocked) write_fn = conn_writable_flush;

	/*
	 *	Over-ride read for replication.
	 */
	if (h->ctx.inst->mode == RLM_RADIUS_MODE_REPLICATE) {
		if (read_fn) read_fn = conn_discard;
	}

	if (fr_event_fd_insert(h, NULL, el, h->fd,
			       read_fn,
			       write_fn,
			       conn_error,
			       tconn) < 0) {
		PERROR("%s - Failed inserting FD event", h->ctx.module_name);

		/*
		 *	May free the connection!
		 */
		trunk_connection_signal_reconnect(tconn, CONNECTION_FAILED);
	}
}

/*
 *  Return negative numbers to put 'a' at the top of the heap.
 *  Return positive numbers to put 'b' at the top of the heap.
 *
 *  We want the value with the lowest timestamp to be prioritized at
 *  the top of the heap.
 */
static fr_cmp_ret_t request_prioritise(void const *one, void const *two)
{
	bio_request_t const *a = one;
	bio_request_t const *b = two;
	fr_cmp_ret_t ret;

	/*
	 *	Prioritise status check packets
	 */
	ret = CMP_PREFER_LARGER(a->status_check, b->status_check);
	if (ret != 0) return ret;

	/*
	 *	Larger priority is more important.
	 */
	ret = CMP_PREFER_LARGER(a->priority, b->priority);
	if (ret != 0) return ret;

	/*
	 *	Smaller timestamp (i.e. earlier) is more important.
	 */
	return fr_time_cmp(a->recv_time, b->recv_time);
}

/** Decode response packet data, extracting relevant information and validating the packet
 *
 * @param[in] ctx			to allocate pairs in.
 * @param[out] reply			Pointer to head of pair list to add reply attributes to.
 * @param[out] response_code		The type of response packet.
 * @param[in] h				connection handle.
 * @param[in] request			the request.
 * @param[in] u				UDP request.
 * @param[in] request_authenticator	from the original request.
 * @param[in] data			to decode.
 * @param[in] data_len			Length of input data.
 * @return
 *	- FR_RADIUS_FAIL_NONE on success.
 *	- FR_RADIUS_FAIL_* on failure.
 */
static fr_radius_decode_fail_t decode(TALLOC_CTX *ctx, fr_pair_list_t *reply, uint8_t *response_code,
				      bio_handle_t *h, request_t *request, bio_request_t *u,
				      uint8_t const request_authenticator[static RADIUS_AUTH_VECTOR_LENGTH],
				      uint8_t *data, size_t data_len)
{
	rlm_radius_t const	*inst = talloc_get_type_abort_const(h->ctx.inst, rlm_radius_t);
	uint8_t			code;
	fr_radius_decode_ctx_t	decode_ctx;

	*response_code = 0;	/* Initialise to keep the rest of the code happy */

	RHEXDUMP3(data, data_len, "Read packet");

	/*
	 *	REQUIRE_MA(h) can change while the connection is open, so update the setting before each
	 *	decode.  h->ctx.radius_ctx belongs to this connection, which runs in one thread.
	 */
	h->ctx.radius_ctx.verify = true;
	h->ctx.radius_ctx.require_message_authenticator = REQUIRE_MA(h);

	decode_ctx = (fr_radius_decode_ctx_t) {
		.common = &h->ctx.radius_ctx,
		.request_code = u->code,
		.request_authenticator = request_authenticator,
		.tmp_ctx = talloc(ctx, uint8_t),
		.end = data + data_len,
	};

	if (fr_radius_decode(ctx, reply, data, data_len, &decode_ctx) < 0) {
		talloc_free(decode_ctx.tmp_ctx);
		RPEDEBUG("Failed reading packet");
		return decode_ctx.reason;
	}
	talloc_free(decode_ctx.tmp_ctx);

	code = data[0];

	RDEBUG("Received %s ID %d length %zu reply packet on connection %s",
	       fr_radius_packet_name[code], data[1], data_len, h->ctx.fd_info->name);
	log_request_pair_list(L_DBG_LVL_2, request, NULL, reply, NULL);

	/*
	 *	This code is for BlastRADIUS mitigation.
	 *
	 *	The scenario where this applies is where we send Message-Authenticator
	 *	but the home server doesn't support it or require it, in which case
	 *	the response can be manipulated by an attacker.
	 */
	if ((u->code == FR_RADIUS_CODE_ACCESS_REQUEST) &&
#ifdef WITH_TLS
	    !h->bio.tls &&
#endif

	    (inst->require_message_authenticator == FR_RADIUS_REQUIRE_MA_AUTO) &&
	    !*(inst->received_message_authenticator) &&
	    fr_pair_find_by_da(reply, NULL, attr_message_authenticator) &&
	    !fr_pair_find_by_da(reply, NULL, attr_eap_message)) {
		RINFO("Packet contained a valid Message-Authenticator.  Setting \"require_message_authenticator = yes\"");
		*(inst->received_message_authenticator) = true;
	}

	*response_code = code;

	/*
	 *	Record the fact we've seen a response
	 */
	u->num_replies++;

	/*
	 *	Sample the round trip time from the start of the retransmission timer to the reply.
	 */
	if (!u->status_check && (inst->mode != RLM_RADIUS_MODE_REPLICATE)) {
		if (fr_time_gt(u->retry.start, h->tconn->mrs_time)) h->tconn->mrs_time = u->retry.start;
		fr_rtt_update(&h->tconn->rtt, fr_time_sub(fr_time(), u->retry.start));
	}

	return FR_RADIUS_FAIL_NONE;
}

static int encode(bio_handle_t *h, request_t *request, bio_request_t *u, uint8_t id)
{
	ssize_t			packet_len;
	fr_radius_encode_ctx_t	encode_ctx;
	rlm_radius_t const	*inst = h->ctx.inst;

	fr_assert(inst->allowed[u->code]);
	fr_assert(!u->packet);

	u->packet_len = inst->max_packet_size;
	u->packet = h->buffer;

	/*
	 *	We should have at minimum 64-byte packets, so don't
	 *	bother doing run-time checks here.
	 */
	fr_assert(u->packet_len >= (size_t) RADIUS_HEADER_LENGTH);

	encode_ctx = (fr_radius_encode_ctx_t) {
		.common = &h->ctx.radius_ctx,
		.rand_ctx = (fr_fast_rand_t) {
			.a = fr_rand(),
			.b = fr_rand(),
		},
		.code = u->code,
		.id = id,
		.token = u->token,
		.add_proxy_state = u->proxied,
	};

	/*
	 *	RADIUS/1.1 needs a secure transport.
	 */
	fr_assert(!h->radius_1_1 || h->ctx.radius_ctx.secure_transport);

	/*
	 *	If we're sending a status check packet, update any
	 *	necessary timestamps.  Also, don't add Proxy-State, as
	 *	we're originating the packet.
	 */
	if (u->status_check) {
		fr_pair_t *vp;

		vp = fr_pair_find_by_da(&request->request_pairs, NULL, attr_event_timestamp);
		if (vp) vp->vp_date = fr_time_to_unix_time(u->retry.updated);

		encode_ctx.add_proxy_state = false;
	}

	/*
	 *	Encode it, leaving room for Proxy-State if necessary.
	 */
	packet_len = fr_radius_encode(&FR_DBUFF_TMP(u->packet, u->packet_len),
				      &request->request_pairs, &encode_ctx);
	if (packet_len < 0) {
		RPERROR("Failed encoding packet");
		u->packet = NULL;
		return -1;
	}

	/*
	 *	The encoded packet should NOT over-run the input buffer.
	 */
	fr_assert((size_t) packet_len <= u->packet_len);

	/*
	 *	Add Proxy-State to the "extra" list.  It has been added
	 *	to the encoded packet by `fr_radius_encode`.
	 *
	 *	We need to add it here, and NOT in
	 *	request->request_pairs, because multiple modules
	 *	may be sending the packets at the same time.
	 */
	if (encode_ctx.add_proxy_state) {
		fr_pair_t	*vp;

		MEM(vp = fr_pair_afrom_da(u, attr_proxy_state));
		fr_pair_value_memdup(vp, (uint8_t const *) &inst->common_ctx.proxy_state, sizeof(inst->common_ctx.proxy_state), false);
		fr_pair_append(&u->extra, vp);
	}

	/*
	 *	Update our version of the packet length.
	 */
	u->packet_len = packet_len;

	/*
	 *	Now that we're done mangling the packet, sign it.  RADIUS/1.1 packets are not signed.
	 */
	if (!h->radius_1_1 &&
	    (fr_radius_sign(u->packet, NULL, (uint8_t const *) h->ctx.radius_ctx.secret,
			    h->ctx.radius_ctx.secret_length) < 0)) {
		RPERROR("Failed signing packet");
		u->packet = NULL;
		return -1;
	}

	MEM(u->packet = talloc_memdup(u, h->buffer, packet_len));

	return 0;
}


/** Revive a connection after "revive_interval"
 *
 */
static void revive_timeout(UNUSED fr_timer_list_t *tl, UNUSED fr_time_t now, void *uctx)
{
	trunk_connection_t	*tconn = talloc_get_type_abort(uctx, trunk_connection_t);
	bio_handle_t	 	*h = talloc_get_type_abort(tconn->conn->h, bio_handle_t);

	INFO("%s - Reviving connection %s", h->ctx.module_name, h->ctx.fd_info->name);
	trunk_connection_signal_reconnect(tconn, CONNECTION_FAILED);
}

/** Mark a connection dead after "zombie_interval"
 *
 */
static void zombie_timeout(UNUSED fr_timer_list_t *tl, fr_time_t now, void *uctx)
{
	trunk_connection_t	*tconn = talloc_get_type_abort(uctx, trunk_connection_t);
	bio_handle_t	 	*h = talloc_get_type_abort(tconn->conn->h, bio_handle_t);

	/*
	 *	check_for_zombie() sets the timer only when there are no status checks.
	 */
	fr_assert(!h->ctx.inst->status_check);

	INFO("%s - No replies during 'zombie_period', marking connection %s as dead", h->ctx.module_name, h->ctx.fd_info->name);

	/*
	 *	Don't use this connection, and re-queue its requests onto other connections.
	 *
	 *	RFC 6613 Section 2.6.1 forbids retransmitting a request over a different TCP connection while the
	 *	first connection is open.  So for stream sockets, we only requeue pending packets.
	 */
	(void) trunk_connection_requests_requeue(tconn,
						 (h->ctx.fd_config.socket_type == SOCK_STREAM) ?
						 TRUNK_REQUEST_STATE_PENDING : TRUNK_REQUEST_STATE_ALL, 0, false);

	if (!h->ctx.dynamic) {
		/*
		 *	Force the instruction to immediately fail until the revive interval has expired.
		 *
		 *	We use the main interpreter event loop here, so that the timer outlives the connection.
		 */
		unlang_interpret_force_result(h->instruction, &(unlang_result_t){.rcode = RLM_MODULE_FAIL},
					      h->ctx.el->tl,
					      h->ctx.inst->revive_interval);

		/*
		 *	Mark the connection as active, so when the module forced result times out, the
		 *	requests will be sent again.  Also reset `first_unanswered`, otherwise one lost
		 *	request after `revive_interval` would mark the connection as zombie again.
		 */
		h->first_unanswered = fr_time_wrap(0);
		trunk_connection_signal_active(tconn);
		return;
	}

	/*
	 *	Revive the connection after a time.
	 */
	if (fr_timer_at(h, h->tl, &h->zombie_ev,
			fr_time_add(now, h->ctx.inst->revive_interval), false,
			revive_timeout, tconn) < 0) {
		ERROR("Failed inserting revive timeout for connection");
		trunk_connection_signal_reconnect(tconn, CONNECTION_FAILED);
	}
}


static void status_check_enqueue(trunk_connection_t *tconn, bio_handle_t *h, bool init);

/** We timed out, without getting a status check reply.
 *
 */
static void status_check_timeout(UNUSED fr_timer_list_t *tl, fr_time_t now, void *uctx)
{
	trunk_connection_t	*tconn = talloc_get_type_abort(uctx, trunk_connection_t);
	bio_handle_t		*h = talloc_get_type_abort(tconn->conn->h, bio_handle_t);
	bio_request_t		*u = h->status_u;

	if (h->ctx.fd_info->state != FR_BIO_FD_STATE_OPEN) return;

	/*
	 *	Remove the status check which got no reply.  Freeing the old request also releases the ID.
	 */
	if (u->treq) {
		trunk_request_signal_cancel(u->treq);
		u->treq = NULL;
	}

	/*
	 *	We are only interested in contiguous, good, replies.
	 */
	u->num_replies = 0;

	switch (fr_retry_next(&u->retry, now)) {
	case FR_RETRY_MRD:
		DEBUG("%s - Reached maximum_retransmit_duration (%pVs > %pVs), failing status checks",
		      h->ctx.module_name, fr_box_time_delta(fr_time_sub(now, u->retry.start)),
		      fr_box_time_delta(u->retry.config->mrd));
		trunk_connection_signal_reconnect(tconn, CONNECTION_FAILED);
		return;

	case FR_RETRY_MRC:
		DEBUG("%s - Reached maximum_retransmit_count (%u > %u), failing status checks",
		      h->ctx.module_name, u->retry.count, u->retry.config->mrc);
		trunk_connection_signal_reconnect(tconn, CONNECTION_FAILED);
		return;

	case FR_RETRY_CONTINUE:
		status_check_enqueue(tconn, h, false);
		return;
	}

	fr_assert(0);
}


/** Queue a status check packet on an open connection, and wait for the reply
 *
 * The caller has already set up the retry state of the status check.  The timer runs when the
 * status check gets no reply before u->retry.next.
 */
static void status_check_enqueue(trunk_connection_t *tconn, bio_handle_t *h, bool init)
{
	bio_request_t	*u = h->status_u;

	u->treq = NULL;

	if (init) fr_retry_init(&u->retry, fr_time(), &h->ctx.inst->retry[FR_RADIUS_CODE_STATUS_SERVER]);

	/*
	 *	Queue up the status check packet.  It will be sent when the connection is writable.
	 */
	if (trunk_request_enqueue_on_conn(&u->treq, tconn, h->status_request, u, u, true) != TRUNK_ENQUEUE_OK) {
		trunk_connection_signal_reconnect(tconn, CONNECTION_FAILED);
		return;
	}

	if (fr_timer_at(h, h->tl, &u->ev, u->retry.next, false, status_check_timeout, tconn) < 0) {
		trunk_connection_signal_reconnect(tconn, CONNECTION_FAILED);
	}
}

/** Decide whether a request timeout marks the connection as zombie
 *
 *  This function is called by do_retry() when a request reaches `max_rtx_duration` or `max_rtx_count`.  That
 *  call is skipped when:
 *
 *  1. The request has no connection.
 *  2. The module is in replicate mode.
 *  3. The request is not in the `TRUNK_REQUEST_STATE_SENT` state.
 *
 *  In the third case, the home server had no chance to reply, because the module did not write the
 *  whole packet.
 *
 *  The connection becomes zombie only when all of the following conditions are true:
 *
 *  1. The connection is open.  A connection that is connecting or closing cannot send or receive
 *     status checks.
 *  2. The connection has not received a valid reply since the request was first sent.
 *  3. A run of unanswered requests exists, *and* the run started at least `zombie_period` ago.
 *  4. At least `response_timeouts` requests in a row have timed out, without receiving a reply between the
 *     timeouts.
 *
 *  An open connection that is already zombie, or that is running status checks, stays zombie.
 *
 *  When the connection becomes zombie, teh connectin is marked as inactive.
 *
 *  The value of `status_check` decides how the zombie state ends:
 *
 *  - With `status_check = no`, a timer is started with `zombie_period`.  When the timer fires,
 *    `zombie_timeout()` marks the connection as dead.  As noted above, receiving a reply during this period
 *    marks the connection as `alive` again.
 *  - With `status_check = yes`, the function queues a status check on the connection.  The connection leaves
 *    the zombie state after `num_answers_to_alive` replies.  If a status check reaches `max_rtx_duration` or
 *    `max_rtx_count`, the connection is dead, and is reconnected.
 *
 * @param[in] request	the request that timed out.  The function reads the unlang instruction from the
 *			request when `status_check = no`.
 * @param[in] tconn	the trunk connection to check.
 * @param[in] now	the current time, or zero if the function must read the clock.
 * @param[in] last_sent	when the request was first sent (`retry->start`).  This is not the time of the
 *			last write in `h->last_sent`.
 * @return
 *	- true if the connection is zombie.
 *	- false if the connection is not zombie.
 */
static bool check_for_zombie(request_t *request, trunk_connection_t *tconn, fr_time_t now, fr_time_t last_sent)
{
	bio_handle_t	*h = talloc_get_type_abort(tconn->conn->h, bio_handle_t);
	/*
	 *	We're replicating, and don't care about the health of
	 *	the home server, and this function should not be called.
	 */
	fr_assert(h->ctx.inst->mode != RLM_RADIUS_MODE_REPLICATE);

	/*
	 *	Only an open connection can become zombie.  A connection which is connecting or closing
	 *	cannot send or receive the status checks, and the zombie timer would run on a connection
	 *	which is about to be freed.
	 */
	if (h->ctx.fd_info->state != FR_BIO_FD_STATE_OPEN) return false;

	/*
	 *	If we're status checking OR already zombie, don't go to zombie
	 */
	if (h->status_checking || fr_timer_armed(h->zombie_ev)) return true;

	if (fr_time_eq(now, fr_time_wrap(0))) now = fr_time();

	/*
	 *	We received a reply since this packet was sent, the connection isn't zombie.
	 *
	 *	Or, there was no unanswered request, the connection isn't zombie.
	 *
	 *	Or, the run of unanswered requests didn't reach zombie_period, the connection isn't zombie.
	 */
	if (fr_time_gteq(h->last_reply, last_sent)) return false;

	/*
	 *	Count every timeout which has no reply since the request was sent.  The counter is not reset
	 *	when the connection goes idle, because the last request to time out makes the connection idle.
	 */
	h->timeouts++;

	if (fr_time_eq(h->first_unanswered, fr_time_wrap(0))) return false;

	if (fr_time_gt(fr_time_add(h->first_unanswered, h->ctx.inst->zombie_period), now)) return false;

	/*
	 *	The home server has to miss "response_timeouts" requests in a row.
	 */
	if (h->timeouts < h->ctx.inst->response_timeouts) return false;

	h->timeouts = 0;

	/*
	 *	Stop using it for new requests.
	 */
	WARN("%s - Entering Zombie state - connection %s", h->ctx.module_name, h->ctx.fd_info->name);
	trunk_connection_signal_inactive(tconn);

	if (h->ctx.inst->status_check) {
		h->status_checking = true;

		/*
		 *	Queue up the status check packet.  It will be sent
		 *	when the connection is writable.
		 */
		status_check_enqueue(tconn, h, true);
	} else {
		/*
		 * Capture the instruction which started the zombie period.
		 */
		h->instruction = unlang_interpret_instruction(request);

		if (fr_timer_at(h, h->tl, &h->zombie_ev, fr_time_add(now, h->ctx.inst->zombie_period),
				false, zombie_timeout, tconn) < 0) {
			ERROR("Failed inserting zombie timeout for connection");
			trunk_connection_signal_reconnect(tconn, CONNECTION_FAILED);
		}
	}

	return true;
}

static void mod_dup(request_t *request, bio_request_t *u)
{
	bio_handle_t *h;

	if (!u->treq) {
		RDEBUG("Request is queued and waiting for a connection - suppressing retransmission");
		return;
	}

	/*
	 *	Only a request which was written to the connection can be retransmitted.  A request in the
	 *	backlog has no connection, and request_mux() writes the other requests.
	 */
	if (u->treq->state != TRUNK_REQUEST_STATE_SENT) {
		RDEBUG("Request has not been sent - suppressing retransmission");
		return;
	}

	h = talloc_get_type_abort(u->treq->tconn->conn->h, bio_handle_t);

	if (h->ctx.fd_config.socket_type != SOCK_DGRAM) {
		RDEBUG("Using stream sockets - suppressing retransmission");
		return;
	}

	/*
	 *	Arguably this should never happen for UDP sockets.
	 */
	if (h->ctx.fd_info->write_blocked) {
		RDEBUG("IO is blocked - suppressing retransmission");
		return;
	}

	/*
	 *	We are doing synchronous proxying, retransmit
	 *	the current request on the same connection.
	 *
	 *	If it's zombie, we still resend it.  If the
	 *	connection is dead, then a callback will move
	 *	this request to a new connection.
	 */
	mod_write(request, u->treq, h);
}

static void do_retry(rlm_radius_t const *inst, bio_request_t *u, request_t *request, fr_retry_t const *retry);

/** Handle module retries.
 *
 */
static void mod_retry(module_ctx_t const *mctx, request_t *request, fr_retry_t const *retry)
{
	bio_request_t		*u = talloc_get_type_abort(mctx->rctx, bio_request_t);
	rlm_radius_t const     	*inst = talloc_get_type_abort(mctx->mi->data, rlm_radius_t);

	do_retry(inst, u, request, retry);
}

static void do_retry(rlm_radius_t const *inst, bio_request_t *u, request_t *request, fr_retry_t const *retry)
{
	trunk_request_t		*treq;
	trunk_connection_t	*tconn;
	fr_time_t		now;
	bool			was_sent;

	if (!u->treq) {
		RDEBUG("Packet was cancelled by the connection handler - ignoring retry");
		return;
	}

	treq = talloc_get_type_abort(u->treq, trunk_request_t);

	fr_assert(request == treq->request);
	fr_assert(treq->preq);						/* Must still have a protocol request */
	fr_assert(treq->preq == u);

	tconn = treq->tconn;
	now = retry->updated;

	switch (retry->state) {
	case FR_RETRY_CONTINUE:
		u->retry = *retry;

		switch (treq->state) {
		case TRUNK_REQUEST_STATE_INIT:
		case TRUNK_REQUEST_STATE_UNASSIGNED:
			fr_assert(0);
			break;

		case TRUNK_REQUEST_STATE_BACKLOG:
			RDEBUG("Packet is still in the backlog queue to be sent - suppressing retransmission");
			return;

		case TRUNK_REQUEST_STATE_PENDING:
			RDEBUG("Packet is still in the pending queue to be sent - suppressing retransmission");
			return;

		case TRUNK_REQUEST_STATE_PARTIAL:
			RDEBUG("Packet was partially written, as IO is blocked - suppressing retransmission");
			return;

		case TRUNK_REQUEST_STATE_SENT:
			fr_assert(tconn);

			mod_dup(request, u);
			return;

		case TRUNK_REQUEST_STATE_REAPABLE:
		case TRUNK_REQUEST_STATE_COMPLETE:
		case TRUNK_REQUEST_STATE_FAILED:
		case TRUNK_REQUEST_STATE_CANCEL:
		case TRUNK_REQUEST_STATE_CANCEL_SENT:
		case TRUNK_REQUEST_STATE_CANCEL_PARTIAL:
		case TRUNK_REQUEST_STATE_CANCEL_COMPLETE:
			fr_assert(0);
			break;
		}
		break;

	case FR_RETRY_MRD:
		REDEBUG("Reached maximum_retransmit_duration (%pVs > %pVs), failing request",
			fr_box_time_delta(fr_time_sub(now, retry->start)), fr_box_time_delta(retry->config->mrd));
		break;

	case FR_RETRY_MRC:
		REDEBUG("Reached maximum_retransmit_count (%u > %u), failing request",
		        retry->count, retry->config->mrc);
		break;
	}

	u->rcode = RLM_MODULE_FAIL;

	/*
	 *	The state has to be read before trunk_request_signal_fail() changes it.
	 */
	was_sent = (treq->state == TRUNK_REQUEST_STATE_SENT);

	trunk_request_signal_fail(treq);

	/*
	 *	We don't do zombie stuff!
	 */
	if (!tconn || (inst->mode == RLM_RADIUS_MODE_REPLICATE)) return;

	/*
	 *	If we didn't do a full write, then the home server
	 *	isn't down, and we don't do the zombie checks.
	 */
	if (!was_sent) return;

	/*
	 *	Sample the round trip time from the start of the retransmission timer to the timeout.
	 *	The request is not a status check, because status checks do not use do_retry().
	 */
	fr_rtt_update(&tconn->rtt, fr_time_sub(now, retry->start));

	check_for_zombie(request, tconn, now, retry->start);
}

/** Requeue packets if the connection is blocked on write.
 *
 * bio_write_blocked() makes the connection inactive, and this function moves pending (but unwritten) requests
 * out of the queue, to other connections.
 *
 * Requests in the partial state stay on this connection.
 *
 * Requests in the sent state stay on this connection, because they're waiting for a response.
 *
 * @param[in] tconn	the trunk connection which was just written to.
 */
static void mux_requeue_if_blocked(trunk_connection_t *tconn)
{
	bio_handle_t	*h;
	uint64_t	moved;

	/*
	 *	If the handle is being reconnected, it's inactive, and we don't need to do anything.
	 */
	if (!trunk_connection_in_state(tconn, TRUNK_CONN_INACTIVE)) return;

	h = talloc_get_type_abort(tconn->conn->h, bio_handle_t);
	if (!h->write_blocked) return;

	moved = trunk_connection_requests_requeue(tconn, TRUNK_REQUEST_STATE_PENDING, 0, false);
	if (!moved) return;

	DEBUG("%s - Moved %" PRIu64 " pending request(s) off of blocked connection %s",
	      h->ctx.module_name, moved, h->ctx.fd_info->name);
}

CC_NO_UBSAN(function) /* UBSAN: false positive - public vs private connection_t trips --fsanitize=function*/
static void request_mux(UNUSED fr_event_list_t *el,
			trunk_connection_t *tconn, connection_t *conn, UNUSED void *uctx)
{
	bio_handle_t		*h = talloc_get_type_abort(conn->h, bio_handle_t);
	trunk_request_t		*treq;
	request_t		*request;

	if (unlikely(trunk_connection_pop_request(&treq, tconn) < 0)) return;

	/*
	 *	No more requests to send
	 */
	if (!treq) return;

	request = treq->request;

	mod_write(request, treq, h);

	mux_requeue_if_blocked(tconn);
}

static void mod_write(request_t *request, trunk_request_t *treq, bio_handle_t *h)
{
	rlm_radius_t const	*inst = h->ctx.inst;
	bio_request_t		*u;
	char const		*action;
	uint8_t const		*packet;
	size_t			packet_len;
	ssize_t			slen;

	u = treq->preq;

	fr_assert((treq->state == TRUNK_REQUEST_STATE_PENDING) ||
		  (treq->state == TRUNK_REQUEST_STATE_PARTIAL) ||
		  ((u->retry.count > 0) && (treq->state == TRUNK_REQUEST_STATE_SENT)));

	fr_assert(!u->status_check || h->status_checking);

	/*
	 *	If it's a partial packet, then write the partial bit.
	 */
	if (u->partial) {
		fr_assert(u->partial < u->packet_len);
		packet = u->packet + u->partial;
		packet_len = u->packet_len - u->partial;
		goto do_write;
	}

	/*
	 *	No previous packet, OR can't retransmit the
	 *	existing one.  Oh well.
	 *
	 *	Note that if we can't retransmit the previous
	 *	packet, then u->rr MUST already have been
	 *	deleted in the request_cancel() function
	 *	or request_release_conn() function when
	 *	the REQUEUE signal was received.
	 */
	if (!u->packet) {
		fr_assert(!u->rr);

		if (unlikely(radius_track_entry_reserve(&u->rr, treq, h->tt, request, u->code, treq) < 0)) {
#ifndef NDEBUG
			radius_track_state_log(&default_log, L_ERR, __FILE__, __LINE__,
					       h->tt, bio_tracking_entry_log);
#endif
			fr_assert_fail("Tracking entry allocation failed: %s", fr_strerror());
			trunk_request_signal_fail(treq);
			return;
		}
		fr_assert(u->rr);
		u->id = u->rr->id;
		if (h->radius_1_1) u->token = u->rr->token;

		RDEBUG("Sending %s ID %d length %zu over connection %s",
		       fr_radius_packet_name[u->code], u->id, u->packet_len, h->ctx.fd_info->name);

		if (encode(h, request, u, u->id) < 0) {
			/*
			 *	Need to do this because request_conn_release
			 *	may not be called.
			 */
			bio_request_reset(u);
			trunk_request_signal_fail(treq);
			return;
		}
		RHEXDUMP3(u->packet, u->packet_len, "Encoded packet");

		/*
		 *	Remember the authentication vector, which now has the
		 *	packet signature.
		 */
		(void) radius_track_entry_update(u->rr, u->packet + RADIUS_AUTH_VECTOR_OFFSET);
	} else {
		RDEBUG("Retransmitting %s ID %d length %zu over connection %s",
		       fr_radius_packet_name[u->code], u->id, u->packet_len, h->ctx.fd_info->name);
	}

	/*
	 *	@todo - When logging Message-Authenticator, don't print its' value.
	 */
	log_request_proto_pair_list(L_DBG_LVL_2, request, NULL, &request->request_pairs, NULL);
	if (!fr_pair_list_empty(&u->extra)) log_request_proto_pair_list(L_DBG_LVL_2, request, NULL, &u->extra, NULL);

	packet = u->packet;
	packet_len = u->packet_len;

do_write:
	fr_assert(packet != NULL);
	fr_assert(packet_len >= RADIUS_HEADER_LENGTH);

	slen = fr_bio_write(h->bio.main, NULL, packet, packet_len);

	/*
	 *	Can't write anything, requeue it on a different socket.
	 */
	if (slen == fr_bio_error(IO_WOULD_BLOCK)) goto requeue;

	if (slen < 0) {
		switch (errno) {
		/*
		 *	There is an error in the request.
		 */
		case EMSGSIZE:		/* Packet size exceeds max size allowed on socket */
			ERROR("%s - Failed sending data over connection %s: %s",
			      h->ctx.module_name, h->ctx.fd_info->name, fr_syserror(errno));
			trunk_request_signal_fail(treq);
			break;

		/*
		 *	There is an error in the connection.  The reconnection will re-queue any pending or
		 *	sent requests, so we don't have to do any cleanup.
		 */
		default:
			ERROR("%s - Failed sending data over connection %s: %s",
			      h->ctx.module_name, h->ctx.fd_info->name, fr_syserror(errno));
			trunk_connection_signal_reconnect(treq->tconn, CONNECTION_FAILED);
			break;
		}

		return;
	}

	/*
	 *	No data to send, ignore the write for partials, but otherwise requeue it.
	 */
	if (slen == 0) {
		if (u->partial) return;

		/*
		 *	We didn't get a "blocked" error, but we didn't write any data.  And the socket is
		 *	unconnected.  This means we just discard the packet.
		 */
		if (h->ctx.fd_info->type == FR_BIO_FD_UNCONNECTED) {
			ERROR("%s - Failed sending %s ID %d length %zu over connection %s: Destination network is down or unreachable",
			      h->ctx.module_name, fr_radius_packet_name[u->code], u->id, u->packet_len, h->ctx.fd_info->name);
			trunk_request_signal_fail(treq);
			return;
		}

	requeue:
		RWARN("%s - Failed sending data over connection %s: sent zero bytes",
		      h->ctx.module_name, h->ctx.fd_info->name);
		trunk_request_requeue(treq);
		return;
	}

	/*
	 *	Stream BIOs can write partial packets.  The request stays in the partial state until all of
	 *	the packet has been written.
	 */
	fr_assert((size_t) slen <= packet_len);
	u->partial += slen;
	if (u->partial < u->packet_len) {
		trunk_request_signal_partial(treq);
		return;
	}

	/*
	 *	For retransmissions.
	 */
	u->partial = 0;
	u->last_written = fr_time();

	/*
	 *	Don't print anything extra for replication.
	 */
	if (inst->mode == RLM_RADIUS_MODE_REPLICATE) {
		u->rcode = RLM_MODULE_OK;
		trunk_request_signal_complete(treq);
		return;
	}

	/*
	 *	A request which is not already in the SENT state is a new packet from request_mux(), and we
	 *	signal the trunk that it was written.
	 *
	 *	A request which is in the SENT state is a retransmission, and we don't signal the trunk.
	 */
	if (treq->state == TRUNK_REQUEST_STATE_SENT) {
		action = "Retransmitted";

	} else {
		trunk_request_signal_sent(treq);

		if (u->retry.count > 1) {
			action = "Retransmitted";
		} else {
			action = u->proxied ? "Proxied" : "Originated";
		}
	}

	fr_assert(!u->status_check || h->status_checking);

	/*
	 *	A status check is sent only while the connection is already zombie, so a status check does not
	 *	start a run of unanswered requests.  The write of a retransmission counts, because the home server
	 *	has still not answered.
	 */
	if (!u->status_check) {
		fr_time_t		write_time = fr_time();
		fr_time_delta_t		timeout = inst->retry[u->code].mrd;

		/*
		 *	"no timeout" means "use zombie_period".
		 */
		if (!fr_time_delta_ispos(timeout)) timeout = inst->zombie_period;

		/*
		 *	If we haven't already set first_unanswered, or we're just starting a run of writes
		 *	after a long delay of no packets.  Set the first_unanswered to now.
		 */
		if (fr_time_eq(h->first_unanswered, fr_time_wrap(0)) ||
		    fr_time_delta_gt(fr_time_sub(write_time, h->last_sent), timeout)) {
			h->first_unanswered = write_time;

			/*
			 *	Timeouts from the earlier run do not count towards "response_timeouts".
			 */
			h->timeouts = 0;
		}

		h->last_sent = write_time;
	}

	if (!u->proxied) {
		RDEBUG("%s request.  Expecting response within %pVs", action,
		       fr_box_time_delta(u->retry.rt));

	} else {
		/*
		 *	If the packet doesn't get a response, then bio_request_free() will notice, and look
		 *	for zombie connections.
		 */
		RDEBUG("%s request.  Relying on NAS to perform more retransmissions", action);
	}

	/*
	 *	We don't retransmit over TCP.
	 */
	if (h->ctx.fd_config.socket_type != SOCK_DGRAM) return;

	/*
	 *	If we only send one datagram packet, then don't bother saving it.
	 */
	if (u->retry.config && u->retry.config->mrc == 1) {
		u->packet = NULL;
		return;
	}

	MEM(u->packet = talloc_memdup(u, u->packet, u->packet_len));
}

/** Deal with Protocol-Error replies, and possible negotiation
 *
 */
static void protocol_error_reply(bio_request_t *u, bio_handle_t *h)
{
	bool	  	error_601 = false;
	uint32_t  	response_length = 0;
	uint8_t const	*attr, *end;

	end = h->buffer + fr_nbo_to_uint16(h->buffer + 2);

	for (attr = h->buffer + RADIUS_HEADER_LENGTH;
	     attr < end;
	     attr += attr[1]) {
		/*
		 *	Error-Cause = Response-Too-Big
		 */
		if ((attr[0] == attr_error_cause->attr) && (attr[1] == 6)) {
			uint32_t error;

			error = fr_nbo_to_uint32(attr + 2);
			if (error == 601) error_601 = true;
			continue;
		}

		/*
		 *	The other end wants us to increase our Response-Length
		 */
		if ((attr[0] == attr_extended_attribute_1->attr) &&
		    (attr[1] == 7) &&
		    (attr[2] == attr_response_length->attr)) {
			response_length = fr_nbo_to_uint32(attr + 3);
			continue;
		}

		/*
		 *	Protocol-Error packets MUST contain an
		 *	Original-Packet-Code attribute.
		 *
		 *	The attribute containing the
		 *	Original-Packet-Code is an extended
		 *	attribute.
		 */
		if (attr[0] != attr_extended_attribute_1->attr) continue;

		/*
		 *	ATTR + LEN + EXT-Attr + uint32
		 */
		if (attr[1] != 7) continue;

		/*
		 *	See if there's an Original-Packet-Code.
		 */
		if (attr[2] != (uint8_t)attr_original_packet_code->attr) continue;

		/*
		 *	Has to be an 8-bit number.
		 */
		if ((attr[3] != 0) ||
		    (attr[4] != 0) ||
		    (attr[5] != 0)) {
			u->rcode = RLM_MODULE_FAIL;
			return;
		}

		/*
		 *	The value has to match.  We don't
		 *	currently multiplex different codes
		 *	with the same IDs on connections.  So
		 *	this check is just for RFC compliance,
		 *	and for sanity.
		 */
		if (attr[6] != u->code) {
			u->rcode = RLM_MODULE_FAIL;
			return;
		}
	}

	/*
	 *	Error-Cause = Response-Too-Big
	 *
	 *	The other end says it needs more room to send it's response
	 *
	 *	Limit it to reasonable values.
	 */
	if (error_601 && response_length && (response_length > h->buflen)) {
		if (response_length < 4096) response_length = 4096;
		if (response_length > 65535) response_length = 65535;

		DEBUG("%s - Increasing buffer size to %u for connection %s", h->ctx.module_name, response_length, h->ctx.fd_info->name);

		/*
		 *	Make sure to copy the packet over!
		 */
		MEM(h->buffer = talloc_realloc_size(h, h->buffer, response_length));
		h->buflen = response_length;
	}

	/*
	 *	fail - something went wrong internally, or with the connection.
	 *	invalid - wrong response to packet
	 *	handled - best remaining alternative :(
	 *
	 *	i.e. if the response is NOT accept, reject, whatever,
	 *	then we shouldn't allow the caller to do any more
	 *	processing of this packet.  There was a protocol
	 *	error, and the response is valid, but not useful for
	 *	anything.
	 */
	u->rcode = RLM_MODULE_HANDLED;
}


/** Send the next status check, after the previous status check got a reply
 *
 */
static void status_check_next(UNUSED fr_timer_list_t *tl, UNUSED fr_time_t now, void *uctx)
{
	trunk_connection_t	*tconn = talloc_get_type_abort(uctx, trunk_connection_t);
	bio_handle_t		*h = talloc_get_type_abort(tconn->conn->h, bio_handle_t);

	/*
	 *	Status checks are sent only on an open connection.
	 */
	if (h->ctx.fd_info->state != FR_BIO_FD_STATE_OPEN) return;

	/*
	 *	The previous status check was answered, so start the retries again.
	 */
	status_check_enqueue(tconn, h, true);
}

/** Deal with replies replies to status checks and possible negotiation
 *
 */
static void status_check_reply(trunk_connection_t *tconn, bio_request_t *u, fr_time_t now)
{
	bio_handle_t		*h = talloc_get_type_abort(tconn->conn->h, bio_handle_t);
	rlm_radius_t const 	*inst = h->ctx.inst;

	fr_assert(u == h->status_u);

	/*
	 *	@todo - do other negotiation and signaling.
	 */
	if (h->buffer[0] == FR_RADIUS_CODE_PROTOCOL_ERROR) protocol_error_reply(u, h);

	if (u->num_replies < inst->num_answers_to_alive) {
		DEBUG("Received %u / %u replies for status check, on connection - %s",
		      u->num_replies, inst->num_answers_to_alive, h->ctx.fd_info->name);
		DEBUG("Next status check packet will be in %pVs", fr_box_time_delta(fr_time_sub(u->retry.next, now)));

		/*
		 *	Set the timer for the next status check.
		 */
		if (fr_timer_at(h, h->tl, &u->ev, u->retry.next, false, status_check_next, tconn) < 0) {
			trunk_connection_signal_reconnect(tconn, CONNECTION_FAILED);
		}
		return;
	}

	DEBUG("Received enough replies to status check, marking connection as active - %s", h->ctx.fd_info->name);

	/*
	 *	Reset retry interval and retransmission counters
	 *	also frees u->ev.
	 */
	status_check_reset(h, u);
	trunk_connection_signal_active(tconn);
}

CC_NO_UBSAN(function) /* UBSAN: false positive - public vs private connection_t trips --fsanitize=function*/
static void request_demux(UNUSED fr_event_list_t *el, trunk_connection_t *tconn, connection_t *conn, UNUSED void *uctx)
{
	bio_handle_t		*h = talloc_get_type_abort(conn->h, bio_handle_t);

	DEBUG3("%s - Reading data for connection %s", h->ctx.module_name, h->ctx.fd_info->name);

	while (true) {
		ssize_t			slen;

		trunk_request_t	*treq;
		request_t		*request;
		bio_request_t		*u;
		radius_track_entry_t	*rr;
		fr_radius_decode_fail_t	reason;
		uint8_t			code = 0;
		fr_pair_list_t		reply;
		fr_pair_t		*vp;

		fr_time_t		now;

		fr_pair_list_init(&reply);

		/*
		 *	Drain the socket of all packets.  If we're busy, this
		 *	saves a round through the event loop.  If we're not
		 *	busy, a few extra system calls don't matter.
		 */
		slen = fr_bio_read(h->bio.main, NULL, h->buffer, h->buflen);
		if (slen == 0) {
			if (bio_at_eof(h)) trunk_connection_signal_reconnect(tconn, CONNECTION_FAILED);
			return;
		}

		/*
		 *	We're done reading, return.
		 */
		if (slen == fr_bio_error(IO_WOULD_BLOCK)) return;

		if (slen < 0) {
			ERROR("%s - Failed reading response from socket: %s",
			      h->ctx.module_name, fr_syserror(errno));
			trunk_connection_signal_reconnect(tconn, CONNECTION_FAILED);
			return;
		}

		fr_assert(slen >= RADIUS_HEADER_LENGTH); /* checked in verify */

		/*
		 *	Note that we don't care about packet codes.  All
		 *	packet codes share the same ID space.
		 */
		rr = radius_track_entry_find(h->tt, h->buffer[1], h->buffer + 4);
                if (!rr) {
			WARN("%s - Ignoring reply with %s that arrived too late",
			     h->ctx.module_name, fr_strerror());
			continue;
		}

		treq = talloc_get_type_abort(rr->uctx, trunk_request_t);
		request = treq->request;
		fr_assert(request != NULL);
		u = talloc_get_type_abort(treq->rctx, bio_request_t);
		fr_assert(u == treq->preq);

		/*
		 *	Decode the incoming packet.
		 */
		reason = decode(request->reply_ctx, &reply, &code, h, request, u, rr->vector, h->buffer, (size_t)slen);
		if (reason != FR_RADIUS_FAIL_NONE) continue;

		/*
		 *	Only valid packets are processed
		 *	Otherwise an attacker could perform
		 *	a DoS attack against the proxying servers
		 *	by sending fake responses for upstream
		 *	servers.
		 */
		h->last_reply = now = fr_time();
		h->first_unanswered = fr_time_wrap(0);
		h->timeouts = 0;

		/*
		 *	If we got a reply during the zombie period mark the
		 *	connection as active and remove the timer.
		 */
		if (unlikely(fr_timer_armed(h->zombie_ev))) {
			trunk_connection_signal_active(tconn);
			FR_TIMER_DELETE(&h->zombie_ev);
		}

		/*
		 *	Status-Server can have any reply code, we don't care
		 *	what it is.  So long as it's signed properly, we
		 *	accept it.  This flexibility is because we don't
		 *	expose Status-Server to the admins.  It's only used by
		 *	this module for internal signalling.
		 */
		if (u == h->status_u) {
			fr_pair_list_free(&reply);	/* Probably want to pass this to status_check_reply? */
			trunk_request_signal_complete(treq);
			status_check_reply(tconn, u, now);
			continue;
		}

		/*
		 *	Handle any state changes, etc. needed by receiving a
		 *	Protocol-Error reply packet.
		 *
		 *	Protocol-Error is permitted as a reply to any
		 *	packet.
		 */
		switch (code) {
		case FR_RADIUS_CODE_PROTOCOL_ERROR:
			protocol_error_reply(u, h);

			/*
			 *	The attributes which the home server sent are in the "reply" list.  They are
			 *	added to request->reply_pairs at the end of this function.  Original-Packet-Code
			 *	is a child of Extended-Attribute-1, so we need the nested versions of the pair
			 *	functions.
			 */
			vp = fr_pair_find_by_da_nested(&reply, attr_original_packet_code);
			if (!vp) {
				if (!h->radius_1_1) RWDEBUG("Protocol-Error response is missing Original-Packet-Code");
			} else {
				fr_pair_delete_by_da_nested(&reply, attr_original_packet_code);
			}

			vp = fr_pair_find_by_da(&reply, NULL, attr_error_cause);
			if (!vp) {
				MEM(vp = fr_pair_afrom_da(request->reply_ctx, attr_error_cause));
				vp->vp_uint32 = FR_ERROR_CAUSE_VALUE_PROXY_PROCESSING_ERROR;
				fr_pair_append(&reply, vp);
			}
			break;

		default:
			break;
		}

		/*
		 *	Mark up the request as being an Access-Challenge, if
		 *	required.
		 *
		 *	We don't do this for other packet types, because the
		 *	ok/fail nature of the module return code will
		 *	automatically result in it the parent request
		 *	returning an ok/fail packet code.
		 */
		if ((u->code == FR_RADIUS_CODE_ACCESS_REQUEST) && (code == FR_RADIUS_CODE_ACCESS_CHALLENGE)) {
			vp = fr_pair_find_by_da(&request->reply_pairs, NULL, attr_packet_type);
			if (!vp) {
				MEM(vp = fr_pair_afrom_da(request->reply_ctx, attr_packet_type));
				vp->vp_uint32 = FR_RADIUS_CODE_ACCESS_CHALLENGE;
				fr_pair_append(&request->reply_pairs, vp);
			}

			/*
			 *	If the Access-Request got a challenge, AND the request doesn't have State, AND
			 *	the challenge does have State, THEN try to load-balance future packets to the
			 *	same destination.
			 */
			if (h->ctx.inst->track_load_balance &&
			    !fr_pair_find_by_da(&request->request_pairs, NULL, attr_state) &&
			    fr_pair_find_by_da(&reply, NULL, attr_state)) {
				(void) unlang_load_balance_persist(request);
			}
		}

		/*
		 *	Delete Proxy-State attributes from the reply.
		 */
		fr_pair_delete_by_da(&reply, attr_proxy_state);

		/*
		 *	If the reply has Message-Authenticator, then over-ride its value with all zeros, so
		 *	that we don't confuse anyone reading the debug output.
		 */
		if ((vp = fr_pair_find_by_da(&reply, NULL, attr_message_authenticator)) != NULL) {
			(void) fr_pair_value_memdup(vp, (uint8_t const *) "", 1, false);
		}

		treq->request->reply->code = code;

		/*
		 *	protocol_error_reply() has already set u->rcode, which is FAIL when the
		 *	Original-Packet-Code is wrong.
		 */
		if (code != FR_RADIUS_CODE_PROTOCOL_ERROR) u->rcode = radius_code_to_rcode[code];
		fr_pair_list_append(&request->reply_pairs, &reply);
		trunk_request_signal_complete(treq);
	}
}

/*
 *	This is the same as request_mux(), except that we immediately mark the request as complete.
 */
CC_NO_UBSAN(function) /* UBSAN: false positive - public vs private connection_t trips --fsanitize=function*/
static void request_replicate_mux(UNUSED fr_event_list_t *el,
				  trunk_connection_t *tconn, connection_t *conn, UNUSED void *uctx)
{
	bio_handle_t		*h = talloc_get_type_abort(conn->h, bio_handle_t);
	trunk_request_t		*treq;

	if (unlikely(trunk_connection_pop_request(&treq, tconn) < 0)) return;

	/*
	 *	No more requests to send
	 */
	if (!treq) return;

	/*
	 *	Write the request, and change to the next state.
	 */
	mod_write(treq->request, treq, h);

	mux_requeue_if_blocked(tconn);
}

CC_NO_UBSAN(function) /* UBSAN: false positive - public vs private connection_t trips --fsanitize=function*/
static void request_replicate_demux(UNUSED fr_event_list_t *el, trunk_connection_t *tconn, connection_t *conn, UNUSED void *uctx)
{
	bio_handle_t		*h = talloc_get_type_abort(conn->h, bio_handle_t);

	DEBUG3("%s - Reading data for connection %s", h->ctx.module_name, h->ctx.fd_info->name);

	while (true) {
		ssize_t			slen;

		trunk_request_t	*treq;
		request_t		*request;
		bio_request_t		*u;
		radius_track_entry_t	*rr;
		fr_radius_decode_fail_t	reason;
		uint8_t			code = 0;
		fr_pair_list_t		reply;

		fr_time_t		now;

		fr_pair_list_init(&reply);

		/*
		 *	Drain the socket of all packets.  If we're busy, this
		 *	saves a round through the event loop.  If we're not
		 *	busy, a few extra system calls don't matter.
		 */
		slen = fr_bio_read(h->bio.main, NULL, h->buffer, h->buflen);
		if (slen == 0) {
			if (bio_at_eof(h)) trunk_connection_signal_reconnect(tconn, CONNECTION_FAILED);
			return;
		}

		/*
		 *	We're done reading, return.
		 */
		if (slen == fr_bio_error(IO_WOULD_BLOCK)) return;

		if (slen < 0) {
			ERROR("%s - Failed reading response from socket: %s",
			      h->ctx.module_name, fr_syserror(errno));
			trunk_connection_signal_reconnect(tconn, CONNECTION_FAILED);
			return;
		}

		fr_assert(slen >= RADIUS_HEADER_LENGTH); /* checked in verify */

		/*
		 *	We only pay attention to Protocol-Error replies.
		 *
		 *	All other packets are discarded.
		 */
		if (h->buffer[0] != FR_RADIUS_CODE_PROTOCOL_ERROR) {
			continue;
		}

		/*
		 *	Note that we don't care about packet codes.  All
		 *	packet codes share the same ID space.
		 */
		rr = radius_track_entry_find(h->tt, h->buffer[1], h->buffer + 4);
		if (!rr) {
			WARN("%s - Ignoring reply with %s that arrived too late",
			     h->ctx.module_name, fr_strerror());
			continue;
		}

		treq = talloc_get_type_abort(rr->uctx, trunk_request_t);
		request = treq->request;
		fr_assert(request != NULL);
		u = talloc_get_type_abort(treq->rctx, bio_request_t);
		fr_assert(u == treq->preq);

		/*
		 *	Decode the incoming packet
		 */
		reason = decode(request->reply_ctx, &reply, &code, h, request, u, rr->vector, h->buffer, (size_t)slen);
		if (reason != FR_RADIUS_FAIL_NONE) continue;

		/*
		 *	Only valid packets are processed
		 *	Otherwise an attacker could perform
		 *	a DoS attack against the proxying servers
		 *	by sending fake responses for upstream
		 *	servers.
		 */
		h->last_reply = now = fr_time();

		/*
		 *	Status-Server can have any reply code, we don't care
		 *	what it is.  So long as it's signed properly, we
		 *	accept it.  This flexibility is because we don't
		 *	expose Status-Server to the admins.  It's only used by
		 *	this module for internal signalling.
		 */
		if (u == h->status_u) {
			fr_pair_list_free(&reply);	/* Probably want to pass this to status_check_reply? */
			trunk_request_signal_complete(treq);
			status_check_reply(tconn, u, now);
			continue;
		}

		/*
		 *	Handle any state changes, etc. needed by receiving a
		 *	Protocol-Error reply packet.
		 *
		 *	Protocol-Error is also permitted as a reply to any
		 *	packet.
		 */
		protocol_error_reply(u, h);
	}
}


/** Remove the request from any tracking structures
 *
 * Frees encoded packets if the request is being moved to a new connection
 */
static void request_cancel(UNUSED connection_t *conn, void *preq_to_reset,
			   trunk_cancel_reason_t reason, UNUSED void *uctx)
{
	bio_request_t	*u = preq_to_reset;

	/*
	 *	Request has been requeued on the same
	 *	connection due to timeout or DUP signal.  We
	 *	keep the same packet to avoid re-encoding it.
	 */
	if (reason == TRUNK_CANCEL_REASON_REQUEUE) {
		/*
		 *	Delete the request_timeout
		 *
		 *	Note: There might not be a request timeout
		 *	set in the case where the request was
		 *	queued for sendmmsg but never actually
		 *	sent.
		 */
		FR_TIMER_DISARM(u->ev);
	}

	/*
	 *      Other cancellations are dealt with by
	 *      request_conn_release as the request is removed
	 *	from the trunk.
	 */
}

/** Clear out anything associated with the handle from the request
 *
 */
static void request_conn_release(connection_t *conn, void *preq_to_reset, UNUSED void *uctx)
{
	bio_request_t		*u = preq_to_reset;
	bio_handle_t		*h = talloc_get_type_abort(conn->h, bio_handle_t);

	FR_TIMER_DISARM(u->ev);
	bio_request_reset(u);

	if (h->ctx.inst->mode == RLM_RADIUS_MODE_REPLICATE) return;

	/*
	 *	Status checks have their own counts and release in status_check_reset()
	 */
	if (!u->status_check) u->num_replies = 0;
}

/** Write out a canned failure
 *
 */
static void request_fail(request_t *request, NDEBUG_UNUSED void *preq, void *rctx,
			 NDEBUG_UNUSED trunk_request_state_t state, UNUSED void *uctx)
{
	bio_request_t		*u = talloc_get_type_abort(rctx, bio_request_t);

	fr_assert(u == preq);

	fr_assert(!u->rr && !u->packet && fr_pair_list_empty(&u->extra) && !fr_timer_armed(u->ev));	/* Dealt with by request_conn_release */

	fr_assert(state != TRUNK_REQUEST_STATE_INIT);

	/*
	 *	The trunk frees the status check treq after this callback.  Clear the pointer so that
	 *	_bio_request_free() does not look at a freed treq.
	 */
	if (u->status_check) {
		u->treq = NULL;
		return;
	}

	u->rcode = RLM_MODULE_FAIL;
	u->treq = NULL;

	unlang_interpret_mark_runnable(request);
}

/** Response has already been written to the rctx at this point
 *
 */
static void request_complete(request_t *request, NDEBUG_UNUSED void *preq, void *rctx, UNUSED void *uctx)
{
	bio_request_t		*u = talloc_get_type_abort(rctx, bio_request_t);

	fr_assert(u == preq);

	fr_assert(!u->rr && !u->packet && fr_pair_list_empty(&u->extra) && !fr_timer_armed(u->ev));	/* Dealt with by request_conn_release */

	/*
	 *	The trunk frees the status check treq after this callback.  Clear the pointer so that
	 *	_bio_request_free() does not look at a freed treq.
	 */
	if (u->status_check) {
		u->treq = NULL;
		return;
	}

	u->treq = NULL;

	unlang_interpret_mark_runnable(request);
}

/** Resume execution of the request, returning the rcode set during trunk execution
 *
 */
static unlang_action_t mod_resume(unlang_result_t *p_result, module_ctx_t const *mctx, UNUSED request_t *request)
{
	bio_request_t	*u = talloc_get_type_abort(mctx->rctx, bio_request_t);
	rlm_rcode_t	rcode = u->rcode;

	talloc_free(u);

	RETURN_UNLANG_RCODE(rcode);
}

static void do_signal(rlm_radius_t const *inst, bio_request_t *u, request_t *request, fr_signal_t action);

static void mod_signal(module_ctx_t const *mctx, request_t *request, fr_signal_t action)
{
	rlm_radius_t const	*inst = talloc_get_type_abort_const(mctx->mi->data, rlm_radius_t);

	bio_request_t		*u = talloc_get_type_abort(mctx->rctx, bio_request_t);

	do_signal(inst, u, request, action);
}

static void do_signal(rlm_radius_t const *inst, bio_request_t *u, request_t *request, fr_signal_t action)
{
	/*
	 *	We received a duplicate packet, but we're not doing
	 *	synchronous proxying.  Ignore the dup, and rely on the
	 *	IO submodule to time it's own retransmissions.
	 */
	if ((action == FR_SIGNAL_DUP) && (inst->mode != RLM_RADIUS_MODE_PROXY)) return;

	switch (action) {
	/*
	 *	The request is being cancelled, tell the
	 *	trunk so it can clean up the treq.
	 */
	case FR_SIGNAL_CANCEL:
		if (u->treq) {
			trunk_request_signal_cancel(u->treq);
			u->treq = NULL;
		}
		return;

	/*
	 *	Requeue the request on the same connection
	 *      causing a "retransmission" if the request
	 *	has already been sent out.
	 *
	 *	mod_dup() checks u->treq and complains if necessary.
	 */
	case FR_SIGNAL_DUP:
		/*
		 *	The check is here and not in mod_dup(), because the retry timer also calls mod_dup().
		 */
		if (fr_time_gt(u->last_written, fr_time_wrap(0)) &&
		    fr_time_delta_lt(fr_time_sub(fr_time(), u->last_written), DUP_INTERVAL)) {
			RDEBUG("Duplicate packet received %pVs after the last write - suppressing retransmission",
			       fr_box_time_delta(fr_time_sub(fr_time(), u->last_written)));
			return;
		}

		mod_dup(request, u);
		return;

	default:
		return;
	}
}

/** Free a bio_request_t
 *
 * Allows us to set break points for debugging.
 */
static int _bio_request_free(bio_request_t *u)
{
	if (!u->treq) return 0;

#ifndef NDEBUG
	{
		trunk_request_t	*treq;
		treq = talloc_get_type_abort(u->treq, trunk_request_t);
		fr_assert(treq->preq == u);
	}
#endif

	fr_assert_msg(!fr_timer_armed(u->ev), "bio_request_t freed with active timer");

	FR_TIMER_DELETE_RETURN(&u->ev);

	fr_assert(u->rr == NULL);

	return 0;
}

static int mod_enqueue(bio_request_t **p_u, fr_retry_config_t const **p_retry_config,
		       rlm_radius_t const *inst, trunk_t *trunk, request_t *request)
{
	bio_request_t			*u;
	trunk_request_t			*treq;
	fr_retry_config_t const		*retry_config;

	fr_assert(request->packet->code > 0);
	fr_assert(request->packet->code < FR_RADIUS_CODE_MAX);

	/*
	 *	Do any necessary RADIUS level fixups
	 *	- check Proxy-State
	 *	- do CHAP-Challenge fixups
	 */
	if (radius_fixups(inst, request) < 0) return -1;

	treq = trunk_request_alloc(trunk, request);
	if (!treq) {
		REDEBUG("Failed allocating handler for request");
		return -1;
	}

	MEM(u = talloc_zero(request, bio_request_t));
	talloc_set_destructor(u, _bio_request_free);

	/*
	 *	Can't use compound literal - const issues.
	 */
	u->code = request->packet->code;
	u->priority = request->priority;
	u->recv_time = request->async->recv_time;
	fr_pair_list_init(&u->extra);

	u->retry.count = 1;

	u->rcode = RLM_MODULE_FAIL;

	switch(trunk_request_enqueue(&treq, trunk, request, u, u)) {
	case TRUNK_ENQUEUE_OK:
	case TRUNK_ENQUEUE_IN_BACKLOG:
		break;

	case TRUNK_ENQUEUE_NO_CAPACITY:
		REDEBUG("Unable to queue packet - connections at maximum capacity");
	fail:
		fr_assert(!u->rr && !u->packet);	/* Should not have been fed to the muxer */
		trunk_request_free(&treq);		/* Return to the free list */
		talloc_free(u);
		return -1;

	case TRUNK_ENQUEUE_DST_UNAVAILABLE:
		REDEBUG("All destinations are down - cannot send packet");
		goto fail;

	case TRUNK_ENQUEUE_FAIL:
		REDEBUG("Unable to queue packet");
		goto fail;
	}

	u->treq = treq;	/* Remember for signalling purposes */
	fr_assert(treq->rctx == u);

	/*
	 *	Figure out if we're originating the packet or proxying it.  And also figure out if we have to
	 *	retry.
	 */
	switch (inst->mode) {
	case RLM_RADIUS_MODE_INVALID:
	case RLM_RADIUS_MODE_UNCONNECTED_REPLICATE: /* unconnected sockets are UDP, and bypass the trunk */
		REDEBUG("Internal sanity check failed - connection trunking cannot be used for replication");
		return -1;

		/*
		 *	We originate this packet if it was taken from the detail module, which doesn't have a
		 *	real client.  @todo - do a better check here.
		 *
		 *	We originate this packet if the parent request is not compatible with this one
		 *	(i.e. it's from a different protocol).
		 *
		 *	We originate the packet if the parent is from the same dictionary, but has a different
		 *	packet code.  This lets us receive Accounting-Request, and originate
		 *	Disconnect-Request.
		 */
	case RLM_RADIUS_MODE_XLAT_PROXY:
	case RLM_RADIUS_MODE_PROXY:
		if (!request->parent) {
			u->proxied = (request->client && request->client->cs != NULL);

		} else if (!fr_dict_compatible(request->parent->proto_dict, request->proto_dict)) {
			u->proxied = false;

		} else {
			u->proxied = (request->parent->packet->code == request->packet->code);
		}

		FALL_THROUGH;

		/*
		 *	All proxied and client packets have at a timer, generally at least max_rtx_duration.
		 */
	case RLM_RADIUS_MODE_CLIENT:
		retry_config = &inst->retry[u->code];
		break;

		/*
		 *	Replicated packets do not wait for a response, so they have no timer.
		 */
	case RLM_RADIUS_MODE_REPLICATE:
		retry_config = NULL;
		break;

	default:
		fr_assert(0);
		return -1;
	}

	/*
	 *	The event loop will take care of demux && sending the
	 *	packet, along with any retransmissions.
	 */
	*p_u = u;
	*p_retry_config = retry_config;

	return 1;
}

static void home_server_free(void *data)
{
	home_server_t *home = data;

	talloc_free(home);
}

static const trunk_io_funcs_t	io_funcs = {
	.connection_alloc = thread_conn_alloc,
	.connection_notify = thread_conn_notify,
	.request_prioritise = request_prioritise,
	.request_mux = request_mux,
	.request_demux = request_demux,
	.request_conn_release = request_conn_release,
	.request_complete = request_complete,
	.request_fail = request_fail,
	.request_cancel = request_cancel,
};

static const trunk_io_funcs_t	io_replicate_funcs = {
	.connection_alloc = thread_conn_alloc,
	.connection_notify = thread_conn_notify,
	.request_prioritise = request_prioritise,
	.request_mux = request_replicate_mux,
	.request_demux = request_replicate_demux,
	.request_conn_release = request_conn_release,
	.request_complete = request_complete,
	.request_fail = request_fail,
	.request_cancel = request_cancel,
};

/** Instantiate thread data for the submodule.
 *
 */
static int mod_thread_instantiate(module_thread_inst_ctx_t const *mctx)
{
	rlm_radius_t		*inst = talloc_get_type_abort(mctx->mi->data, rlm_radius_t);
	bio_thread_t		*thread = talloc_get_type_abort(mctx->thread, bio_thread_t);
	bool			delay_start = false;

	thread->ctx.el = mctx->el;
	thread->ctx.inst = inst;
	thread->ctx.fd_config = inst->fd_config;
	thread->ctx.radius_ctx = inst->common_ctx;

#ifdef WITH_TLS
	/*
	 *	SSL_CTX cannot be shared across threads, so each worker thread allocates its own.
	 */
	if (inst->tls_conf) {
		thread->ctx.ssl_ctx = fr_tls_ctx_alloc(inst->tls_conf, true);
		if (!thread->ctx.ssl_ctx) {
			PERROR("%s - failed allocating TLS context", inst->name);
			return -1;
		}
	}
#endif

	switch (inst->mode) {
	case RLM_RADIUS_MODE_XLAT_PROXY:
		fr_rb_expire_inline_talloc_init(&thread->bio.expires, home_server_t, expire, home_server_cmp, home_server_free,
						inst->home_server_lifetime);
		FALL_THROUGH;

	default:
		/*
		 *	Assign each thread a portion of the available source port range.
		 */
		if (thread->ctx.fd_config.src_port_start) {
			uint16_t	range = inst->fd_config.src_port_end - inst->fd_config.src_port_start + 1;
			thread->num_ports = range / main_config->max_workers;
			thread->ctx.fd_config.src_port_start = inst->fd_config.src_port_start + (thread->num_ports * fr_schedule_worker_id());
			thread->ctx.fd_config.src_port_end = inst->fd_config.src_port_start + (thread->num_ports * (fr_schedule_worker_id() +1)) - 1;
			if (inst->mode != RLM_RADIUS_MODE_XLAT_PROXY) {
				thread->connections = talloc_zero_array(thread, connection_t *, thread->num_ports);
				thread->ctx.limit_source_ports = LIMIT_PORTS_STATIC;
			}
		}

		/*
		 *	@todo - we are called for threads which do NOT have an interpreter set up.  e.g. the
		 *	coordinator thread.  This is likely wrong.
		 *
		 *	For now, work around it.
		 */
#ifdef WITH_TLS
		if (thread->ctx.ssl_ctx && !unlang_interpret_get_thread_default()) delay_start = true;
#endif

		thread->ctx.trunk = trunk_alloc(thread, mctx->el, &io_funcs,
					    &inst->trunk_conf, inst->name, thread, delay_start, inst->trigger_args);
		if (!thread->ctx.trunk) return -1;
		return 0;

	case RLM_RADIUS_MODE_REPLICATE:
		/*
		 *	Replication trunks use a different set of functions.
		 */
		thread->ctx.trunk = trunk_alloc(thread, mctx->el, &io_replicate_funcs,
						&inst->trunk_conf, inst->name, thread, false, inst->trigger_args);
		if (!thread->ctx.trunk) return -1;
		return 0;

	case RLM_RADIUS_MODE_UNCONNECTED_REPLICATE:
		break;
	}

	/*
	 *	If we have a port range, allocate the source port based
	 *	on the range start, plus the thread ID.  This means
	 *	that we can avoid "hunt and peck" attempts to open up
	 *	the source port.
	 */
	if (thread->ctx.fd_config.src_port_start) {
		thread->ctx.fd_config.src_port = thread->ctx.fd_config.src_port_start + fr_schedule_worker_id();
	}

	/*
	 *	Allocate an unconnected socket for replication.
	 */
	thread->bio.fd = fr_bio_fd_alloc(thread, &thread->ctx.fd_config, 0);
	if (!thread->bio.fd) {
		PERROR("%s - failed opening socket", inst->name);
		return -1;
	}

	thread->bio.fd->uctx = thread;
	thread->ctx.fd_info = fr_bio_fd_info(thread->bio.fd);
	fr_assert(thread->ctx.fd_info != NULL);

	(void) fr_bio_fd_write_only(thread->bio.fd);

	DEBUG("%s - Opened unconnected replication socket %s", inst->name, thread->ctx.fd_info->name);
	return 0;
}

/** Free thread data for the submodule.
 *
 */
static int mod_thread_detach(module_thread_inst_ctx_t const *mctx)
{
#ifdef WITH_TLS
	bio_thread_t		*thread = talloc_get_type_abort(mctx->thread, bio_thread_t);

	if (thread->ctx.ssl_ctx) SSL_CTX_free(thread->ctx.ssl_ctx);
#else
	(void) mctx;
#endif

	return 0;
}

static xlat_arg_parser_t const xlat_radius_send_args[] = {
	{ .required = true, .single = true, .type = FR_TYPE_COMBO_IP_ADDR },
	{ .required = true, .single = true, .type = FR_TYPE_UINT16 },
	{ .required = true, .single = true, .type = FR_TYPE_STRING },
	XLAT_ARG_PARSER_TERMINATOR
};

/*
 *	%replicate.sendto.ipaddr(ipaddr, port, secret)
 */
static xlat_action_t xlat_radius_replicate(UNUSED TALLOC_CTX *ctx, UNUSED fr_dcursor_t *out,
					   xlat_ctx_t const *xctx,
					   request_t *request, fr_value_box_list_t *args)
{
	bio_thread_t		*thread = talloc_get_type_abort(xctx->mctx->thread, bio_thread_t);
	fr_value_box_t		*ipaddr, *port, *secret;
	ssize_t			packet_len;
	uint8_t			buffer[4096];
	fr_radius_ctx_t		radius_ctx;
	fr_radius_encode_ctx_t	encode_ctx;
	fr_bio_fd_packet_ctx_t	addr;

	XLAT_ARGS(args, &ipaddr, &port, &secret);

	/*
	 *	Can't change IP address families.
	 */
	if (ipaddr->vb_ip.af != thread->ctx.fd_info->socket.af) {
		RPERROR("Invalid destination IP address family in %pV", ipaddr);
		return XLAT_ACTION_FAIL;
	}

	/*
	 *	This shouldn't happen, but what the heck.
	 */
	if (!FR_RADIUS_PACKET_CODE_VALID(request->packet->code)) {
		REDEBUG("Cannot replicate packet code %u, it is not a RADIUS packet code", request->packet->code);
		return XLAT_ACTION_FAIL;
	}

	/*
	 *	Warn if we're not replicating accounting data.  It likely won't wokr/
	 */
	if (request->packet->code != FR_RADIUS_CODE_ACCOUNTING_REQUEST) {
		RWDEBUG("Replication of packets other then Accounting-Request will likely not do what you want.");
	}

	/*
	 *	Set up various context things.
	 */
	radius_ctx = (fr_radius_ctx_t) {
		.secret = secret->vb_strvalue,
		.secret_length = secret->vb_length,
		.proxy_state = 0,
	};

	encode_ctx = (fr_radius_encode_ctx_t) {
		.common = &radius_ctx,
		.rand_ctx = (fr_fast_rand_t) {
			.a = fr_rand(),
			.b = fr_rand(),
		},
		.code = request->packet->code,
		.id = thread->bio.id++ & 0xff,
		.add_proxy_state = false,
	};

	/*
	 *	Encode the entire packet.
	 */
	packet_len = fr_radius_encode(&FR_DBUFF_TMP(buffer, sizeof(buffer)),
				      &request->request_pairs, &encode_ctx);
	if (packet_len < 0) {
		RPERROR("Failed encoding replicated packet");
		return XLAT_ACTION_FAIL;
	}

	/*
	 *	Sign it.
	 */
	if (fr_radius_sign(buffer, NULL, (uint8_t const *) radius_ctx.secret, radius_ctx.secret_length) < 0) {
		RPERROR("Failed signing replicated packet");
		return XLAT_ACTION_FAIL;
	}

	/*
	 *	Prepare destination address.
	 */
	addr = (fr_bio_fd_packet_ctx_t) {
		.socket = thread->ctx.fd_info->socket,
	};
	addr.socket.inet.dst_ipaddr = ipaddr->vb_ip;
	addr.socket.inet.dst_port = port->vb_uint16;

	RDEBUG("Replicating packet to %pV:%u", ipaddr, port->vb_uint16);

	/*
	 *	We either send it, or fail.
	 */
	packet_len = fr_bio_write(thread->bio.fd, &addr, buffer, packet_len);
	if (packet_len < 0) {
		RPERROR("Failed replicating packet to %pV:%u", ipaddr, port->vb_uint16);
		return XLAT_ACTION_FAIL;
	}

	/*
	 *	No return value.
	 */
	return XLAT_ACTION_DONE;
}

// **********************************************************************

/** Dynamic home server code
 *
 */

static fr_cmp_ret_t home_server_cmp(void const *one, void const *two)
{
	home_server_t const *a = one;
	home_server_t const *b = two;
	fr_cmp_ret_t rcode;

	rcode = fr_ipaddr_cmp(&a->ctx.fd_config.dst_ipaddr, &b->ctx.fd_config.dst_ipaddr);
	if (rcode != 0) return rcode;

	return CMP(a->ctx.fd_config.dst_port, b->ctx.fd_config.dst_port);
}

static xlat_action_t xlat_sendto_resume(TALLOC_CTX *ctx, fr_dcursor_t *out,
					xlat_ctx_t const *xctx,
					request_t *request, UNUSED fr_value_box_list_t *in)
{
	bio_request_t	*u = talloc_get_type_abort(xctx->rctx, bio_request_t);
	fr_value_box_t *dst;

	if (u->rcode == RLM_MODULE_FAIL) return XLAT_ACTION_FAIL;

	MEM(dst = fr_value_box_alloc(ctx, FR_TYPE_UINT32, attr_packet_type));
	dst->vb_uint32 = request->reply->code;

	fr_dcursor_append(out, dst);

	return XLAT_ACTION_DONE;
}

static void xlat_sendto_signal(xlat_ctx_t const *xctx, request_t *request, fr_signal_t action)
{
	rlm_radius_t const     	*inst = talloc_get_type_abort(xctx->mctx->mi->data, rlm_radius_t);
	bio_request_t   	*u = talloc_get_type_abort(xctx->rctx, bio_request_t);

	do_signal(inst, u, request, action);
}

/*
 *	@todo - change this to mod_retry
 */
static void xlat_sendto_retry(xlat_ctx_t const *xctx, request_t *request, fr_retry_t const *retry)
{
	rlm_radius_t const     	*inst = talloc_get_type_abort(xctx->mctx->mi->data, rlm_radius_t);
	bio_request_t   	*u = talloc_get_type_abort(xctx->rctx, bio_request_t);

	do_retry(inst, u, request, retry);
}

/*
 *	%proxy.sendto.ipaddr(ipaddr, port, secret)
 */
static xlat_action_t xlat_radius_client(UNUSED TALLOC_CTX *ctx, UNUSED fr_dcursor_t *out,
					xlat_ctx_t const *xctx,
					request_t *request, fr_value_box_list_t *args)
{
	rlm_radius_t const     	*inst = talloc_get_type_abort(xctx->mctx->mi->data, rlm_radius_t);
	bio_thread_t		*thread = talloc_get_type_abort(xctx->mctx->thread, bio_thread_t);
	fr_value_box_t		*ipaddr, *port, *secret;
	home_server_t		*home;
	bio_request_t		*u = NULL;
	fr_retry_config_t const	*retry_config = NULL;
	int			rcode;
	xlat_action_t		action;

	XLAT_ARGS(args, &ipaddr, &port, &secret);

	/*
	 *	The packet code indexes tables which have FR_RADIUS_CODE_MAX entries.
	 */
	if (!FR_RADIUS_PACKET_CODE_VALID(request->packet->code)) {
		REDEBUG("Cannot proxy packet code %u, it is not a RADIUS packet code", request->packet->code);
		return XLAT_ACTION_FAIL;
	}

	/*
	 *	Can't change IP address families.
	 */
	if (ipaddr->vb_ip.af != thread->ctx.fd_config.src_ipaddr.af) {
		RDEBUG("Invalid destination IP address family in %pV", ipaddr);
		return XLAT_ACTION_DONE;
	}

	fr_rb_find((void **)&home, &thread->bio.expires.tree, &(home_server_t) {
			.ctx = {
				.fd_config = (fr_bio_fd_config_t) {
					.dst_ipaddr = ipaddr->vb_ip,
					.dst_port = port->vb_uint16,
				},
			},
		});
	if (!home) {
		/*
		 *	Track which connections are made to this home server from which open ports.
		 */
		MEM(home = (home_server_t *) talloc_zero_array(thread, uint8_t, sizeof(home_server_t) + sizeof(connection_t *) * thread->num_ports));
		talloc_set_type(home, home_server_t);

		*home = (home_server_t) {
			.ctx = (bio_handle_ctx_t) {
				.el = unlang_interpret_event_list(request),
				.module_name = inst->name,
				.inst = inst,
				.limit_source_ports = (thread->num_ports > 0) ? LIMIT_PORTS_DYNAMIC : LIMIT_PORTS_NONE,
				.dynamic = true,
#ifdef WITH_TLS
				.ssl_ctx = thread->ctx.ssl_ctx,	/* DTLS to dynamic destinations uses the thread context */
#endif
			},
			.num_ports = thread->num_ports,
		};

		/*
		 *	Copy the home server configuration from the thread configuration.  Then update it with
		 *	the needs of the home server.
		 */
		home->ctx.fd_config = thread->ctx.fd_config;
		home->ctx.fd_config.type = FR_BIO_FD_CONNECTED;
		home->ctx.fd_config.dst_ipaddr = ipaddr->vb_ip;
		home->ctx.fd_config.dst_port = port->vb_uint16;

		home->ctx.radius_ctx = (fr_radius_ctx_t) {
			.secret = talloc_strdup(home, secret->vb_strvalue),
			.secret_length = secret->vb_length,
			.proxy_state = inst->common_ctx.proxy_state,
		};

		/*
		 *	Allocate the trunk and start it up.
		 */
		home->ctx.trunk = trunk_alloc(home, unlang_interpret_event_list(request), &io_funcs,
					      &inst->trunk_conf, inst->name, home, false, inst->trigger_args);
		if (!home->ctx.trunk) {
		fail:
			talloc_free(home);
			return XLAT_ACTION_FAIL;
		}

		if (!fr_rb_expire_insert(&thread->bio.expires, home, fr_time())) goto fail;
	} else {
		fr_rb_expire_t *expire = &thread->bio.expires;
		fr_time_t now = fr_time();
		home_server_t *old;

		/*
		 *	We can't change secrets on the fly.  The home
		 *	server has to expire first, and then the
		 *	secret can be changed.
		 */
		if ((home->ctx.radius_ctx.secret_length != secret->vb_length) ||
		    (strcmp(home->ctx.radius_ctx.secret, secret->vb_strvalue) != 0)) {
			RWDEBUG("The new secret is not the same as the old secret: Ignoring the new one");
		}

		fr_rb_expire_update(expire, home, now);

		while ((old = fr_dlist_head(&expire->head)) != NULL) {
			(void) talloc_get_type_abort(old, home_server_t);

			fr_assert(old->ctx.trunk);

			/*
			 *	Don't delete the home server we're about to use.
			 */
			if (old == home) break;

			/*
			 *	It still has a request allocated, do nothing.
			 */
			if (old->ctx.trunk->req_alloc) break;

			/*
			 *	Not yet time to expire.
			 */
			if (fr_time_gt(old->expire.when, now)) break;

			fr_dlist_remove(&expire->head, old);
			fr_rb_delete(&expire->tree, old);
		}
	}

	/*
	 *	Enqueue the packet on the per-home-server trunk.
	 */
	rcode = mod_enqueue(&u, &retry_config, inst, home->ctx.trunk, request);
	if (rcode == 0) return XLAT_ACTION_DONE;

	if (rcode < 0) {
		REDEBUG("Failed enqueuing packet");
		return XLAT_ACTION_FAIL;
	}
	fr_assert(u != NULL);
	fr_assert(retry_config != NULL);

	/*
	 *	Start the retry.
	 *
	 *	@todo - change unlang_xlat_timeout_add() to unlang_xlat_retry_add().
	 */
	fr_retry_init(&u->retry, fr_time(), retry_config);

	action = unlang_xlat_yield_to_retry(request, xlat_sendto_resume, xlat_sendto_retry,
					    xlat_sendto_signal, FR_SIGNAL_ALLOW(FR_SIGNAL_CANCEL | FR_SIGNAL_DUP),
					    u, retry_config);

	/*
	 *	The xlat is not yielding, so xlat_sendto_signal() will never be called.  Remove the request
	 *	from the trunk.
	 */
	if ((action == XLAT_ACTION_FAIL) && u->treq) {
		do_signal(inst, u, request, FR_SIGNAL_CANCEL);
	}

	return action;
}
