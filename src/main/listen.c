/*
 * listen.c	Handle socket stuff
 *
 * Version:	$Id$
 *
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
 *
 * Copyright 2005,2006  The FreeRADIUS server project
 * Copyright 2005  Alan DeKok <aland@ox.org>
 */

RCSID("$Id$")

#include <freeradius-devel/radiusd.h>
#include <freeradius-devel/modules.h>
#include <freeradius-devel/rad_assert.h>
#include <freeradius-devel/process.h>
#include <freeradius-devel/protocol.h>
#include <freeradius-devel/modpriv.h>

#include <freeradius-devel/detail.h>

#ifdef WITH_UDPFROMTO
#include <freeradius-devel/udpfromto.h>
#endif

#ifdef HAVE_SYS_RESOURCE_H
#include <sys/resource.h>
#endif

#ifdef HAVE_NET_IF_H
#include <net/if.h>
#endif

#ifdef HAVE_FCNTL_H
#include <fcntl.h>
#endif

#ifdef HAVE_SYS_STAT_H
#include <sys/stat.h>
#endif

#ifdef HAVE_KQUEUE
#include <sys/select.h>
#endif

#ifdef WITH_TLS
#include <netinet/tcp.h>

#  if defined(__APPLE__) || defined(__FreeBSD__) || defined(__illumos__) || defined(__sun__)
#    if !defined(SOL_TCP) && defined(IPPROTO_TCP)
#      define SOL_TCP IPPROTO_TCP
#    endif
#  endif

#endif

#ifdef DEBUG_PRINT_PACKET
static void print_packet(RADIUS_PACKET *packet)
{
	char src[256], dst[256];

	ip_ntoh(&packet->src_ipaddr, src, sizeof(src));
	ip_ntoh(&packet->dst_ipaddr, dst, sizeof(dst));

	fprintf(stderr, "ID %d: %s %d -> %s %d\n", packet->id,
		src, packet->src_port, dst, packet->dst_port);

}
#endif

#ifdef HAVE_PTHREAD_H
#define PTHREAD_MUTEX_LOCK pthread_mutex_lock
#define PTHREAD_MUTEX_UNLOCK pthread_mutex_unlock
#else
#define PTHREAD_MUTEX_LOCK(_x)
#define PTHREAD_MUTEX_UNLOCK(_x)
#endif

static rad_listen_t *listen_alloc(TALLOC_CTX *ctx, RAD_LISTEN_TYPE type);

#ifdef WITH_COMMAND_SOCKET
#ifdef WITH_TCP
static int command_tcp_recv(rad_listen_t *listener);
static int command_tcp_send(rad_listen_t *listener, REQUEST *request);
static int command_write_magic(int newfd, listen_socket_t *sock);
#endif
#endif

#ifdef WITH_COA_TUNNEL
static int listen_coa_init(void);
#endif

#ifdef WITH_PROXY
static rad_listen_t *proxy_default = NULL;
#endif

extern fr_protocol_t master_listen[];

#ifdef WITH_DYNAMIC_CLIENTS
static void client_timer_free(void *ctx)
{
	RADCLIENT *client = ctx;

	client_free(client);
}
#endif

/*
 *	Find a per-socket client.
 */
RADCLIENT *client_listener_find(rad_listen_t *listener,
				fr_ipaddr_t const *ipaddr, uint16_t src_port)
{
#ifdef WITH_DYNAMIC_CLIENTS
	int rcode;
	REQUEST *request;
	RADCLIENT *created;
#endif
	time_t now;
	RADCLIENT *client;
	RADCLIENT_LIST *clients;
	listen_socket_t *sock;

	rad_assert(listener != NULL);
	rad_assert(ipaddr != NULL);

	sock = listener->data;
	clients = sock->clients;

	/*
	 *	This HAS to have been initialized previously.
	 */
	rad_assert(clients != NULL);

	client = client_find(clients, ipaddr, sock->proto);
	if (!client) {
		char name[256], buffer[128];

#ifdef WITH_DYNAMIC_CLIENTS
	unknown:		/* used only for dynamic clients */
#endif

		/*
		 *	DoS attack quenching, but only in daemon mode.
		 *	If they're running in debug mode, show them
		 *	every packet.
		 */
		if (rad_debug_lvl == 0) {
			static time_t last_printed = 0;

			now = time(NULL);
			if (last_printed == now) return NULL;

			last_printed = now;
		}

		listener->print(listener, name, sizeof(name));

		radlog(L_ERR, "Ignoring request to %s from unknown client %s port %d"
#ifdef WITH_TCP
		       " proto %s"
#endif
		       , name, inet_ntop(ipaddr->af, &ipaddr->ipaddr,
					 buffer, sizeof(buffer)), src_port
#ifdef WITH_TCP
		       , (sock->proto == IPPROTO_UDP) ? "udp" : "tcp"
#endif
		       );
		return NULL;
	}

#ifndef WITH_DYNAMIC_CLIENTS
	return client;		/* return the found client. */
#else

	/*
	 *	No server defined, and it's not dynamic.  Return it.
	 */
	if (!client->client_server && !client->dynamic) return client;

	now = time(NULL);

	/*
	 *	It's a dynamically generated client, check it.
	 */
	if (client->dynamic && (src_port != 0)) {
#ifdef HAVE_SYS_STAT_H
		char const *filename;
#endif
		fr_event_list_t *el;
		struct timeval when;

		/*
		 *	Lives forever.  Return it.
		 */
		if (client->lifetime == 0) return client;

		/*
		 *	Rate-limit the deletion of known clients.
		 *	This makes them last a little longer, but
		 *	prevents the server from melting down if (say)
		 *	10k clients all expire at once.
		 */
		if (now == client->last_new_client) return client;

		/*
		 *	It's not dead yet.  Return it.
		 */
		if ((client->created + client->lifetime) > now) return client;

		/*
		 *	Multiple TCP / TLS connections can be using
		 *	the same client.  Keep it alive until such
		 *	time as all of the connections have gone away.
		 */
		if (client->limit.num_connections > 0) return client;

#ifdef HAVE_SYS_STAT_H
		/*
		 *	The client was read from a file, and the file
		 *	hasn't changed since the client was created.
		 *	Just renew the creation time, and continue.
		 *	We don't need to re-load the same information.
		 */
		if (client->cs &&
		    (filename = cf_section_filename(client->cs)) != NULL) {
			struct stat buf;

			if ((stat(filename, &buf) >= 0) &&
			    (buf.st_mtime < client->created)) {
				client->created = now;
				return client;
			}
		}
#endif

		/*
		 *	Delete the client from the known list.
		 */
		client_delete(clients, client);

		/*
		 *	Add a timer to free the client 20s after it's already timed out.
		 */
		el = radius_event_list_corral(EVENT_CORRAL_MAIN);

		gettimeofday(&when, NULL);
		when.tv_sec += main_config.max_request_time + 20;

		/*
		 *	If this fails, we leak memory.  That's better than crashing...
		 */
		(void) fr_event_insert(el, client_timer_free, client, &when, &client->ev);

		/*
		 *	Go find the enclosing network again.
		 */
		client = client_find(clients, ipaddr, sock->proto);

		/*
		 *	WTF?
		 */
		if (!client) goto unknown;
		if (!client->client_server) goto unknown;

		/*
		 *	At this point, 'client' is the enclosing
		 *	network that configures where dynamic clients
		 *	can be defined.
		 */
		rad_assert(client->dynamic == 0);

	} else if (!client->dynamic && client->rate_limit) {
		/*
		 *	The IP is unknown, so we've found an enclosing
		 *	network.  Enable DoS protection.  We only
		 *	allow one new client per second.  Known
		 *	clients aren't subject to this restriction.
		 */
		if (now == client->last_new_client) goto unknown;
	}

	client->last_new_client = now;

	request = request_alloc(NULL);
	if (!request) goto unknown;

	request->listener = listener;
	request->client = client;

	request->packet = rad_alloc(request, false);
	if (!request->packet) {				/* badly formed, etc */
		talloc_free(request);
		if (DEBUG_ENABLED) ERROR("Receive - %s", fr_strerror());
		goto unknown;
	}
	request->packet->src_ipaddr = *ipaddr;
	request->packet->src_port = src_port;
	request->packet->dst_ipaddr = sock->my_ipaddr;
	request->packet->dst_port = sock->my_port;
	request->packet->proto = sock->proto;

	request->reply = rad_alloc_reply(request, request->packet);
	if (!request->reply) {
		talloc_free(request);
		goto unknown;
	}
	gettimeofday(&request->packet->timestamp, NULL);
	request->number = 0;
	request->priority = listener->type;
	request->server = client->client_server;
	request->root = &main_config;

	/*
	 *	Run a fake request through the given virtual server.
	 *	Look for FreeRADIUS-Client-IP-Address
	 *		 FreeRADIUS-Client-Secret
	 *		...
	 *
	 *	and create the RADCLIENT structure from that.
	 */
	RDEBUG("server %s {", request->server);

	rcode = process_authorize(0, request);

	RDEBUG("} # server %s", request->server);

	switch (rcode) {
	case RLM_MODULE_OK:
	case RLM_MODULE_UPDATED:
		break;

	/*
	 *	Likely a fatal error we want to warn the user about
	 */
	case RLM_MODULE_INVALID:
	case RLM_MODULE_FAIL:
		ERROR("Virtual-Server %s returned %s, creating dynamic client failed", request->server,
		      fr_int2str(mod_rcode_table, rcode, "<INVALID>"));
		talloc_free(request);
		goto unknown;

	/*
	 *	Probably the result of policy, or the client not existing.
	 */
	default:
		DEBUG("Virtual-Server %s returned %s, ignoring client", request->server,
		      fr_int2str(mod_rcode_table, rcode, "<INVALID>"));
		talloc_free(request);
		goto unknown;
	}

	/*
	 *	If the client was updated by rlm_dynamic_clients,
	 *	don't create the client from attribute-value pairs.
	 */
	if (request->client == client) {
		created = client_afrom_request(clients, request);
	} else {
		created = client_add_dynamic(clients, client, request->client, false);
		if (!created) goto unknown;

		if (created != request->client) {
			client_free(request->client);
			request->client = created;
		}
	}

	request->server = client->server;
	exec_trigger(request, NULL, "server.client.add", false);

	talloc_free(request);

	if (!created) goto unknown;

	return created;
#endif
}

static int listen_bind(rad_listen_t *this);

#ifdef WITH_COA_TUNNEL
static void listener_coa_update(rad_listen_t *this, VALUE_PAIR *vps);
#endif

#ifdef WITH_TLS
#  define TLS_FREE(_x) TALLOC_FREE(_x)
#else
#  define TLS_FREE(_x)
#endif

/*
 *	Called with the mutex held, and unlocks the mutex.
 */
void tls_socket_close(rad_listen_t *listener);

/*
 *	Process and reply to a server-status request.
 *	Like rad_authenticate and rad_accounting this should
 *	live in it's own file but it's so small we don't bother.
 */
int rad_status_server(REQUEST *request)
{
	int rcode = RLM_MODULE_OK;
	DICT_VALUE *dval;

#ifdef WITH_TLS
	if (request->listener->tls) {
		listen_socket_t *sock = request->listener->data;

		PTHREAD_MUTEX_LOCK(sock->mutex);
		if (sock->state == LISTEN_TLS_CHECKING) {
			int autz_type = PW_AUTZ_TYPE;
			char const *name = "Autz-Type";
			rad_listen_t *listener = request->listener;

			if (request->listener->type == RAD_LISTEN_ACCT) {
				autz_type = PW_ACCT_TYPE;
				name = "Acct-Type";
			}

			RDEBUG("(TLS) Checking connection to see if it is authorized.");

			/*
			 *	This request was made from the packet, and
			 *	doesn't have the TLS-* attributes.
			 */
			fr_pair_add(&request->state, fr_pair_list_copy(request->state_ctx, sock->request->state));

			dval = dict_valbyname(autz_type, 0, "New-TLS-Connection");
			if (dval) {
				PTHREAD_MUTEX_UNLOCK(sock->mutex);
				rcode = process_authorize(dval->value, request);
				PTHREAD_MUTEX_LOCK(sock->mutex);
			} else {
				rcode = RLM_MODULE_OK;
				RWDEBUG("(TLS) Did not find '%s New-TLS-Connection' - defaulting to accept", name);
			}

			if (listener->status >= RAD_LISTEN_STATUS_EOL) {
				PTHREAD_MUTEX_UNLOCK(sock->mutex);
				return 0;
			}

			if ((rcode == RLM_MODULE_OK) || (rcode == RLM_MODULE_UPDATED)) {
				RDEBUG("(TLS) Connection is authorized");
				request->reply->code = PW_CODE_ACCESS_ACCEPT;

				listener->status = RAD_LISTEN_STATUS_RESUME;

				rad_assert(sock->request->packet != request->packet);

				sock->state = LISTEN_TLS_SETUP;
				PTHREAD_MUTEX_UNLOCK(sock->mutex);
				radius_update_listener(listener);

			} else {
				RWDEBUG("(TLS) Connection is not authorized - closing TCP socket.");
				request->reply->code = PW_CODE_ACCESS_REJECT;

				tls_socket_close(listener);
			}

			return 0;
		}
		PTHREAD_MUTEX_UNLOCK(sock->mutex);
	}
#endif

#ifdef WITH_STATS
	/*
	 *	Full statistics are available only on a statistics
	 *	socket.
	 */
	if (request->listener->type == RAD_LISTEN_NONE) {
		request_stats_reply(request);
	}
#endif

	switch (request->listener->type) {
#ifdef WITH_STATS
	case RAD_LISTEN_NONE:
#endif
	case RAD_LISTEN_AUTH:
		dval = dict_valbyname(PW_AUTZ_TYPE, 0, "Status-Server");
		if (dval) {
			rcode = process_authorize(dval->value, request);
		} else {
			rcode = RLM_MODULE_OK;
		}

		switch (rcode) {
		case RLM_MODULE_OK:
		case RLM_MODULE_UPDATED:
			request->reply->code = PW_CODE_ACCESS_ACCEPT;

#ifdef WITH_COA_TUNNEL
			if (request->listener->send_coa && request->client->reverse_coa) listener_coa_update(request->listener, request->packet->vps);
#endif
			break;

		case RLM_MODULE_FAIL:
		case RLM_MODULE_HANDLED:
			request->reply->code = 0; /* don't reply */
			break;

		default:
		case RLM_MODULE_REJECT:
			request->reply->code = PW_CODE_ACCESS_REJECT;
			break;
		}
		break;

#ifdef WITH_ACCOUNTING
	case RAD_LISTEN_ACCT:
		dval = dict_valbyname(PW_ACCT_TYPE, 0, "Status-Server");
		if (dval) {
			rcode = process_accounting(dval->value, request);
		} else {
			rcode = RLM_MODULE_OK;
		}

		switch (rcode) {
		case RLM_MODULE_OK:
		case RLM_MODULE_UPDATED:
			request->reply->code = PW_CODE_ACCOUNTING_RESPONSE;

#ifdef WITH_COA_TUNNEL
			if (request->listener->send_coa && request->client->reverse_coa) listener_coa_update(request->listener, request->packet->vps);
#endif
			break;

		default:
			request->reply->code = 0; /* don't reply */
			break;
		}
		break;
#endif

#ifdef WITH_COA
		/*
		 *	This is a vendor extension.  Suggested by Glen
		 *	Zorn in IETF 72, and rejected by the rest of
		 *	the WG.  We like it, so it goes in here.
		 */
	case RAD_LISTEN_COA:
		dval = dict_valbyname(PW_RECV_COA_TYPE, 0, "Status-Server");
		if (dval) {
			rcode = process_recv_coa(dval->value, request);
		} else {
			rcode = RLM_MODULE_OK;
		}

		switch (rcode) {
		case RLM_MODULE_OK:
		case RLM_MODULE_UPDATED:
			request->reply->code = PW_CODE_COA_ACK;
			break;

		default:
			request->reply->code = 0; /* don't reply */
			break;
		}
		break;
#endif

	default:
		return 0;
	}

	return 0;
}

static void blastradius_checks(RADIUS_PACKET *packet, RADCLIENT *client)
{
	if (client->require_ma == FR_BOOL_TRUE) return;

	if (client->require_ma == FR_BOOL_AUTO) {
		if (!packet->message_authenticator) {
			ERROR("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!");
			ERROR("BlastRADIUS check: Received packet without Message-Authenticator.");
			ERROR("Setting \"require_message_authenticator = false\" for client %s", client->shortname);
			ERROR("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!");
			ERROR("UPGRADE CLIENT %s AS YOUR NETWORK IS VULNERABLE TO THE BLASTRADIUS ATTACK.", client->shortname);
			ERROR("Once the client is upgraded, set \"require_message_authenticator = true\" for  client %s", client->shortname);
			ERROR("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!");
			client->require_ma = FR_BOOL_FALSE;

			/*
			 *	And fall through to the
			 *	limit_proxy_state checks, which might
			 *	complain again.  Oh well, maybe that
			 *	will make people read the messages.
			 */

		} else if (packet->eap_message) {
			/*
			 *	Don't set it to "true" for packets
			 *	with EAP-Message.  It's already
			 *	required there, and we might get a
			 *	non-EAP packet with (or without)
			 *	Message-Authenticator
			 */
			return;

		} else if (((client->src_ipaddr.af == AF_INET) &&
			    (client->src_ipaddr.prefix != 32)) ||
			   ((client->src_ipaddr.af == AF_INET6) &&
			    (client->src_ipaddr.prefix != 128))) {
			/*
			 *	Don't change it from "auto" for wildcard clients.
			 */
			DEBUG("BlastRADIUS check: Received packet with Message-Authenticator.");
			DEBUG("NOT changing \"require_message_authenticator\" flag for client %s with IP/mask", client->shortname);
			return;

		} else {

			ERROR("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!");
			ERROR("BlastRADIUS check: Received packet with Message-Authenticator.");
			ERROR("Setting \"require_message_authenticator = true\" for client %s", client->shortname);
			ERROR("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!");
			ERROR("It looks like the client has been updated to protect from the BlastRADIUS attack.");
			ERROR("Please set \"require_message_authenticator = true\" for client %s", client->shortname);
			ERROR("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!");

			client->require_ma = FR_BOOL_TRUE;
			return;
		}

	}

	/*
	 *	If all of the checks are turned off, then complain for every packet we receive.
	 */
	if (client->limit_proxy_state == FR_BOOL_FALSE) {
		/*
		 *	We have a Message-Authenticator, and it's valid.  We don't need to compain.
		 */
		if (packet->message_authenticator) return;

		if (!fr_debug_lvl) return; /* easier than checking for each line below */

		DEBUG("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!");
		DEBUG("BlastRADIUS check: Received packet without Message-Authenticator.");
		DEBUG("YOU MUST SET \"require_message_authenticator = true\", or");
		DEBUG("YOU MUST SET \"limit_proxy_state = true\" for client %s", client->shortname);
		DEBUG("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!");
		DEBUG("The packet does not contain Message-Authenticator, which is a security issue");
		DEBUG("UPGRADE CLIENT %s AS YOUR NETWORK IS VULNERABLE TO THE BLASTRADIUS ATTACK.", client->shortname);
		DEBUG("Once the client is upgraded, set \"require_message_authenticator = true\" for client %s", client->shortname);
		DEBUG("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!");
		return;
	}

	/*
	 *	Don't complain here.  rad_packet_ok() will instead
	 *	complain about every packet with Proxy-State but which
	 *	is missing Message-Authenticator.
	 */
	if (client->limit_proxy_state == FR_BOOL_TRUE) {
		return;
	}

	if (packet->proxy_state && !packet->message_authenticator) {
		ERROR("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!");
		ERROR("BlastRADIUS check: Received packet with Proxy-State, but without Message-Authenticator.");
		ERROR("This is either a BlastRADIUS attack, OR");
		ERROR("the client is a proxy RADIUS server which has not been upgraded.");
		ERROR("Setting \"limit_proxy_state = false\" for client %s", client->shortname);
		ERROR("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!");
		ERROR("UPGRADE CLIENT %s AS YOUR NETWORK IS VULNERABLE TO THE BLASTRADIUS ATTACK.", client->shortname);
		ERROR("Once the client is upgraded, set \"require_message_authenticator = true\" for client %s", client->shortname);
		ERROR("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!");

		client->limit_proxy_state = FR_BOOL_FALSE;

	} else if (((client->src_ipaddr.af == AF_INET) &&
		    (client->src_ipaddr.prefix != 32)) ||
		   ((client->src_ipaddr.af == AF_INET6) &&
		    (client->src_ipaddr.prefix != 128))) {
		/*
		 *	Don't change it from "auto" for wildcard clients.
		 */
		return;

	} else {
		client->limit_proxy_state = FR_BOOL_TRUE;

		ERROR("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!");
		if (!packet->proxy_state) {
			ERROR("BlastRADIUS check: Received packet without Proxy-State.");
		} else {
			ERROR("BlastRADIUS check: Received packet with Proxy-State and Message-Authenticator.");
		}

		ERROR("Setting \"limit_proxy_state = true\" for client %s", client->shortname);
		ERROR("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!");

		if (!packet->message_authenticator) {
			ERROR("The packet does not contain Message-Authenticator, which is a security issue.");
			ERROR("UPGRADE CLIENT %s AS YOUR NETWORK MAY BE VULNERABLE TO THE BLASTRADIUS ATTACK.", client->shortname);
			ERROR("Once the client is upgraded, set \"require_message_authenticator = true\" for client %s", client->shortname);
		} else {
			ERROR("The packet contains Message-Authenticator.");
			if (!packet->eap_message) ERROR("The client has likely been upgraded to protect from the attack.");
			ERROR("Please set \"require_message_authenticator = true\" for client %s", client->shortname);
		}
		ERROR("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!");
	}
}

#ifdef WITH_TCP
/*
 *	Close a TCP socket.
 *
 *	We do NOT free the listener here.  Requests may still be using
 *	the listener.  The listener is instead freed when all of the
 *	requests using it are done.
 */
static void tcp_socket_close(rad_listen_t *listener)
{
	listen_socket_t *sock = listener->data;

	listener->status = RAD_LISTEN_STATUS_EOL;

	/*
	 *	Remove the packet and request.  No other thread is
	 *	accessing the socket data, unlike TLS.  So we don't
	 *	need a mutex, and we can delete these data structures.
	 */
	rad_free(&sock->packet);
	TLS_FREE(sock->request);

	/*
	 *	Tell the event handler that an FD has disappeared.
	 */
	radius_update_listener(listener);
}


static int dual_tcp_recv(rad_listen_t *listener)
{
	int rcode;
	RADIUS_PACKET	*packet;
	RAD_REQUEST_FUNP fun = NULL;
	listen_socket_t *sock = listener->data;
	RADCLIENT	*client = sock->client;

	rad_assert(client != NULL);

	if (listener->status != RAD_LISTEN_STATUS_KNOWN) return 0;

	/*
	 *	Allocate a packet for partial reads.
	 */
	if (!sock->packet) {
		sock->packet = rad_alloc(sock, false);
		if (!sock->packet) return 0;

		sock->packet->sockfd = listener->fd;
		sock->packet->src_ipaddr = sock->other_ipaddr;
		sock->packet->src_port = sock->other_port;
		sock->packet->dst_ipaddr = sock->my_ipaddr;
		sock->packet->dst_port = sock->my_port;
		sock->packet->proto = sock->proto;
	}

	/*
	 *	Grab the packet currently being processed.
	 */
	packet = sock->packet;

	rcode = fr_tcp_read_packet(packet, RAD_RECV_FLAG_NONE);

	/*
	 *	Still only a partial packet.  Put it back, and return,
	 *	so that we'll read more data when it's ready.
	 */
	if (rcode == 0) {
		return 0;
	}

	if (rcode < 0) {	/* error or connection reset */
		char buffer[256];

		if (rcode == -2) {
			ERROR("Error reading from %s port %d, closing socket: %s",
			      ip_ntoh(&packet->src_ipaddr, buffer, sizeof(buffer)),
			      packet->src_port, fr_syserror(errno));
		} else {
			ERROR("Invalid packet from %s port %d, closing socket: %s",
			      ip_ntoh(&packet->src_ipaddr, buffer, sizeof(buffer)),
			      packet->src_port, fr_strerror());
		}

		DEBUG("Client has closed connection");
		tcp_socket_close(listener);
		return 0;
	}

	/*
	 *	Some sanity checks, based on the packet code.
	 */
	switch (packet->code) {
	case PW_CODE_ACCESS_REQUEST:
		if (listener->type != RAD_LISTEN_AUTH) goto bad_packet;

		/*
		 *	Enforce BlastRADIUS checks on TCP, too.
		 */
		if (!rad_packet_ok(packet,
				   ((client->require_ma == FR_BOOL_TRUE) ? RAD_RECV_FLAG_REQUIRE_MA : 0) |
				   ((client->limit_proxy_state == FR_BOOL_TRUE) ? RAD_RECV_FLAG_LIMIT_PROXY_STATE : 0),
				   NULL)) {
			FR_STATS_INC(auth, total_malformed_requests);
			rad_free(&sock->packet);
			return 0;
		}

		/*
		 *	Perform BlastRADIUS checks and warnings.
		 */
		if (packet->code == PW_CODE_ACCESS_REQUEST) blastradius_checks(packet, client);

		FR_STATS_INC(auth, total_requests);
		fun = rad_authenticate;
		break;

#ifdef WITH_ACCOUNTING
	case PW_CODE_ACCOUNTING_REQUEST:
		if (listener->type != RAD_LISTEN_ACCT) {
			/*
			 *	Allow auth + dual.  Disallow
			 *	everything else.
			 */
			if (!((listener->type == RAD_LISTEN_AUTH) &&
			      (listener->dual))) {
				    goto bad_packet;
			}
		}
		FR_STATS_INC(acct, total_requests);
		fun = rad_accounting;
		break;
#endif

	case PW_CODE_STATUS_SERVER:
		if (!main_config.status_server) {
			FR_STATS_INC(auth, total_unknown_types);
			WARN("Ignoring Status-Server request due to security configuration");
			rad_free(&sock->packet);
			return 0;
		}
		fun = rad_status_server;
		break;

	default:
	bad_packet:
		FR_STATS_INC(auth, total_unknown_types);

		DEBUG("Invalid packet code %d sent from client %s port %d : IGNORED",
		      packet->code, client->shortname, packet->src_port);
		rad_free(&sock->packet);
		return 0;
	} /* switch over packet types */

	if (!request_receive(NULL, listener, packet, client, fun)) {
		FR_STATS_INC(auth, total_packets_dropped);
		rad_free(&sock->packet);
		return 0;
	}

	sock->packet = NULL;	/* we have no need for more partial reads */
	return 1;
}

#ifdef WITH_TLS
typedef struct {
	char const	*name;
	SSL_CTX		*ctx;
} fr_realm_ctx_t;		/* hack from tls. */

static int tls_sni_callback(SSL *ssl, UNUSED int *al, void *arg)
{
	fr_tls_server_conf_t *conf = arg;
	char const *name, *p;
	char *q;
	int type;
	fr_realm_ctx_t my_r, *r;
	REQUEST *request;
	char lower[256];
	char buffer[PATH_MAX];

	/*
	 *	No SNI, that's fine.
	 */
	type = SSL_get_servername_type(ssl);
	if (type < 0) return SSL_TLSEXT_ERR_OK;

	name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
	if (!name) return SSL_TLSEXT_ERR_OK;

	/*
	 *	RFC Section 6066 Section 3 says that the names are
	 *	ASCII, without a trailing dot.  i.e. punycode.
	 *
	 *	DNS names are case-insensitive, so we force the name
	 *	to lowercase.  That lets us match the name against
	 *	the realm certificates, and lets policies compare it
	 *	without worrying about case.
	 */
	for (p = name, q = lower; *p != '\0'; p++, q++) {
		/*
		 *	Too long, fail.
		 */
		if ((size_t) (q - lower) >= (sizeof(lower) - 1)) goto invalid;

		if ((*p == '-') || (*p == '.') ||
		    ((*p >= 'a') && (*p <= 'z')) ||
		    ((*p >= '0') && (*p <= '9'))) {
			*q = *p;

		} else if ((*p >= 'A') && (*p <= 'Z')) {
			*q = *p + ('a' - 'A');

		} else {
			/*
			 *	Anything else, fail.
			 */
		invalid:
			/*
			 *	If we have no realms, then we don't care
			 *	about the name.  Otherwise it's an error.
			 */
			if (!conf->realms) return SSL_TLSEXT_ERR_OK;

			return SSL_TLSEXT_ERR_ALERT_FATAL;
		}
	}
	*q = '\0';

	/*
	 *	Set an attribute saying which server has been selected.
	 *	This is done even if there are no realms, so that
	 *	policies can see the name which the client requested.
	 */
	request = (REQUEST *)SSL_get_ex_data(ssl, FR_TLS_EX_INDEX_REQUEST);
	if (request) {
		(void) pair_make_config("TLS-Server-Name-Indication", lower, T_OP_SET);
	}

	/*
	 *	No realms configured, just use the default context.
	 */
	if (!conf->realms) return SSL_TLSEXT_ERR_OK;

	snprintf(buffer, sizeof(buffer), "%s/%s.pem", conf->realm_dir, lower);

	my_r.name = buffer;
	r = fr_hash_table_finddata(conf->realms, &my_r);

	/*
	 *	If found, switch certs.  Otherwise use the default
	 *	one.
	 */
	if (r) (void) SSL_set_SSL_CTX(ssl, r->ctx);

	return SSL_TLSEXT_ERR_OK;
}
#endif

#ifdef WITH_RADIUSV11
static const unsigned char radiusv11_allow_protos[] = {
	10, 'r', 'a', 'd', 'i', 'u', 's', '/', '1', '.', '1', /* prefer this */
	10, 'r', 'a', 'd', 'i', 'u', 's', '/', '1', '.', '0',
};

static const unsigned char radiusv11_require_protos[] = {
	10, 'r', 'a', 'd', 'i', 'u', 's', '/', '1', '.', '1',
};

/*
 *	RADIUS/1.1 requires TLS 1.3 or later.  The configuration can allow an earlier version of TLS for
 *	RADIUS/1.0, we double-check the version which was selected during handshakes.
 */
static inline bool radiusv11_tls_version_ok(SSL const *ssl)
{
#ifdef TLS1_3_VERSION
	return (SSL_version(ssl) >= TLS1_3_VERSION);
#else
	return false;
#endif
}

/*
 *	On the server, select a protocol from the Application-Layer Protocol Negotiation (ALPN) list which was
 *	sent by the client.
 *
 *	OpenSSL allows only one ALPN select callback, and one argument for that callback, per SSL_CTX.  The
 *	listeners all share a common SSL_CTX, so we can't set the callback per-listener.
 *
 *	We therefore register the callback with a NULL argument, and store the listener of each connection in
 *	the SSL ex_data slot FR_TLS_EX_INDEX_LISTENER.  The callback can then readsthe listener from there.
 *
 *	The remaining gap is that OpenSSL does not call the callback when the client does not send ALPN.
 *	Therefore, fr_radiusv11_server_get_alpn() records the negotiated protocol in the socket after the
 *	handshake has finished, and enforces `radiusv1_1 = require`.
 */
static int radiusv11_server_alpn_cb(SSL *ssl,
				    const unsigned char **out,
				    unsigned char *outlen,
				    const unsigned char *in,
				    unsigned int inlen,
				    UNUSED void *arg)
{
	rad_listen_t *this;
	unsigned char **hack;
	const unsigned char *server;
	unsigned int server_len, i;
	int rcode;
	REQUEST *request;

	request = (REQUEST *)SSL_get_ex_data(ssl, FR_TLS_EX_INDEX_REQUEST);
	fr_assert(request != NULL);

	this = (rad_listen_t *)SSL_get_ex_data(ssl, FR_TLS_EX_INDEX_LISTENER);
	if (!this) {
		RDEBUG("(TLS) Failing ALPN, SSL ex_data has no listener for this connection");
		return SSL_TLSEXT_ERR_ALERT_FATAL;
	}

	/*
	 *	RADIUS/1.1 requires TLS 1.3, so the server does not send ALPN when the handhsake negotiates an
	 *	earlier version of TLS.  After the handshake has finished, fr_radiusv11_server_get_alpn()
	 *	checks the negotiated ALPN, and sets it or closes the connection.
	 */
	if (!radiusv11_tls_version_ok(ssl)) {
		RDEBUG("(TLS) Not sending ALPN, %s is earlier than TLS 1.3", SSL_get_version(ssl));
		return SSL_TLSEXT_ERR_NOACK;
	}

	fr_assert(inlen > 0);

	memcpy(&hack, &out, sizeof(out)); /* const issues */

	/*
	 *	dual_tcp_accept() has already combined the radiusv1_1 settings of the listener and of the
	 *	client into this->radiusv11.
	 */
	switch (this->radiusv11) {
		/*
		 *	Because the SSL_CTX is shared, OpenSSL also calls the callback for a connection which
		 *	forbids RADIUS/1.1.  Return a NACK, which indicates "no ALPN".
		 */
	case FR_RADIUSV11_FORBID:
	default:
		return SSL_TLSEXT_ERR_NOACK;

	case FR_RADIUSV11_ALLOW:
		server = radiusv11_allow_protos;
		server_len = sizeof(radiusv11_allow_protos);
		break;

	case FR_RADIUSV11_REQUIRE:
		server = radiusv11_require_protos;
		server_len = sizeof(radiusv11_require_protos);
		break;
	}

	for (i = 0; i < inlen; i += in[i] + 1) {
		RDEBUG("(TLS) ALPN sent by client is \"%.*s\"", in[i], &in[i + 1]);
	}

	/*
	 *	Select the next protocol.
	 */
	rcode = SSL_select_next_proto(hack, outlen, server, server_len, in, inlen);
	if (rcode == OPENSSL_NPN_NEGOTIATED) {
		fr_assert(*outlen == 10);

		RDEBUG("(TLS) ALPN server negotiated application protocol \"%.*s\"", (int) *outlen, *out);
		return SSL_TLSEXT_ERR_OK;
	}

	/*
	 *	No common ALPN.
	 */
	RDEBUG("(TLS) ALPN failure - no protocols in common");
	return SSL_TLSEXT_ERR_ALERT_FATAL;
}

int fr_radiusv11_server_get_alpn(rad_listen_t *listener);

/*
 *	On the server, record in sock->radiusv11 whether the connection successfully negotiated RADIUS/1.1.
 *	Call fr_radiusv11_server_get_alpn() after the TLS handshake has finished to enforce the ALPN
 *	requirements.
 *
 *	Returns 0 on success.  Returns -1 when the caller must close the connection:
 *
 *	1. The client did not negotiate RADIUS/1.1, and the connection has `radiusv1_1 = require`.
 *	2. The negotiated protocol is not one which the connection allows.
 *	3. The client negotiated RADIUS/1.1 over a version of TLS earlier than 1.3.
 */
int fr_radiusv11_server_get_alpn(rad_listen_t *listener)
{
	const unsigned char *data;
	unsigned int len;
	listen_socket_t *sock = listener->data;

	SSL_get0_alpn_selected(sock->ssn->ssl, &data, &len);
	if (!data) {
		if (listener->radiusv11 == FR_RADIUSV11_REQUIRE) {
			DEBUG("(TLS) Closing socket from client port %u, client did not negotiate RADIUS/1.1 and 'radiusv1_1 = require' is set",
			      sock->other_port);
			return -1;
		}

		sock->radiusv11 = false;
		sock->alpn_checked = true;
		return 0;
	}

	/*
	 *	radiusv11_server_alpn_cb() looks only at radiusv11_allow_protos and radiusv11_require_protos.
	 *	The checks below repeat that restriction, in case a change to the callback breaks it.
	 */
	if ((listener->radiusv11 == FR_RADIUSV11_FORBID) ||
	    (len != 10) || (memcmp(data, "radius/1.", 9) != 0) ||
	    ((data[9] != '0') && (data[9] != '1')) ||
	    ((listener->radiusv11 == FR_RADIUSV11_REQUIRE) && (data[9] != '1'))) {
		DEBUG("(TLS) Closing socket from client port %u, ALPN negotiated unexpected application protocol \"%.*s\"",
		      sock->other_port, (int) len, data);
		return -1;
	}

	/*
	 *	radiusv11_server_alpn_cb() does not send ALPN over TLS versions before 1.3.  The check below
	 *	repeats that restriction, just do double-check.
	 */
	if ((data[9] == '1') && !radiusv11_tls_version_ok(sock->ssn->ssl)) {
		DEBUG("(TLS) Closing socket from client port %u, client negotiated RADIUS/1.1 over %s, which is earlier than TLS 1.3",
		      sock->other_port, SSL_get_version(sock->ssn->ssl));
		return -1;
	}

	sock->radiusv11 = (data[9] == '1');
	sock->alpn_checked = true;
	return 0;
}

int fr_radiusv11_client_init(fr_tls_server_conf_t *tls);
int fr_radiusv11_client_get_alpn(rad_listen_t *listener);

int fr_radiusv11_client_init(fr_tls_server_conf_t *tls)
{
	switch (tls->radiusv11) {
	case FR_RADIUSV11_ALLOW:
		if (SSL_CTX_set_alpn_protos(tls->ctx, radiusv11_allow_protos, sizeof(radiusv11_allow_protos)) != 0) {
		fail_protos:
			ERROR("Failed setting RADIUS/1.1 negotiation flags");
			return -1;
		}
		break;

	case FR_RADIUSV11_REQUIRE:
		if (SSL_CTX_set_alpn_protos(tls->ctx, radiusv11_require_protos, sizeof(radiusv11_require_protos)) != 0) goto fail_protos;
		break;

	default:
		break;
	}

	return 0;
}

int fr_radiusv11_client_get_alpn(rad_listen_t *listener)
{
	const unsigned char *data;
	unsigned int len;
	listen_socket_t *sock = listener->data;

	SSL_get0_alpn_selected(sock->ssn->ssl, &data, &len);
	if (!data) {
		DEBUG("(TLS) ALPN server did not send any application protocol");
		if (listener->radiusv11 == FR_RADIUSV11_REQUIRE) {
			DEBUG("(TLS) We have 'radiusv11 = require', but the home server has not negotiated it - closing socket");
			return -1;
		}

		DEBUG("(TLS) ALPN assuming \"radius/1.0\"");
		return 0;	/* allow radius/1.0 */
	}

	DEBUG("(TLS) ALPN server sent application protocol \"%.*s\"", (int) len, data);

	if (len != 10) {
	radiusv11_unknown:
		DEBUG("(TLS) ALPN server sent unknown application protocol - closing connection to home server");
		return -1;
	}

	/*
	 *	Should always be "radius/1.0" or "radius/1.1".  The server MUST echo back one of the strings
	 *	we sent.  If it doesn't, it's a bad server.
	 */
	if (memcmp(data, "radius/1.", 9) != 0) goto radiusv11_unknown;

	if ((data[9] != '0') && (data[9] != '1')) goto radiusv11_unknown;

	/*
	 *	The client sends the ALPN list in the ClientHello, before we've agreed on the TLS version.
	 *	The client therefore re-checks the version after the handshake has finished.  A server which
	 *	follows RFC 9765 does not select RADIUS/1.1 over a version of TLS earlier than 1.3.
	 */
	if ((data[9] == '1') && !radiusv11_tls_version_ok(sock->ssn->ssl)) {
		DEBUG("(TLS) Closing connection to home server, server selected \"radius/1.1\" over %s, which is earlier than TLS 1.3",
		      SSL_get_version(sock->ssn->ssl));
		return -1;
	}

	/*
	 *	Double-check what the server sent us.  It SHOULD be sane, but it never hurts to check.
	 */
	switch (listener->radiusv11) {
	case FR_RADIUSV11_FORBID:
		if (data[9] != '0') {
			DEBUG("(TLS) ALPN server did not send \"radius/v1.0\" - closing connection to home server");
			return -1;
		}
		break;

	case FR_RADIUSV11_ALLOW:
		sock->radiusv11 = (data[9] == '1');
		break;

	case FR_RADIUSV11_REQUIRE:
		if (data[9] != '1') {
			DEBUG("(TLS) ALPN server did not send \"radius/v1.1\" - closing connection to home server");
			return -1;
		}

		sock->radiusv11 = true;
		break;
	}

	sock->alpn_checked = true;
	return 0;
}
#endif


/*
 *	Initialize a newly accepted listener from the parent
 *	listener that accepted the connection.
 *
 *	The child shares the *configuration* of the parent.  The
 *	child does not share the *state* of the parent.  We
 *	therefore copy the configuration field by field, instead
 *	of copying the entire structure.  Copying the whole
 *	structure would also copy the run-time state of the
 *	parent: request counts, statistics, and the shut-down
 *	state.
 *
 *	The caller sets the fields that describe the child: fd,
 *	status, data, and recv.
 */
static void listen_init_from_parent(rad_listen_t *this, rad_listen_t *parent)
{
	/*
	 *	Which parent accepted the child, and which virtual
	 *	server processes the packets.
	 */
	this->parent = parent;
	this->server = parent->server;
	this->cs = parent->cs;

	/*
	 *	How the child writes and prints the packets.  The
	 *	caller sets recv, because recv depends on whether the
	 *	connection uses TLS.
	 */
	this->send = parent->send;
	this->encode = parent->encode;
	this->decode = parent->decode;
	this->print = parent->print;

	this->proxy_send = parent->proxy_send;
	this->proxy_encode = parent->proxy_encode;
	this->proxy_decode = parent->proxy_decode;

	/*
	 *	Configuration that applies to every connection that
	 *	the parent accepts.
	 */
	this->dual = parent->dual;
	this->nodup = parent->nodup;
	this->proxy_protocol = parent->proxy_protocol;

	this->filter_proxy_state = parent->filter_proxy_state;
	this->proxy_state_random[0] = fr_rand();
	this->proxy_state_random[1] = fr_rand();

#ifdef WITH_TLS
	/*
	 *	The parent owns the TLS configuration.  The caller may
	 *	replace this->tls with the TLS configuration of the
	 *	client.
	 */
	this->tls = parent->tls;
	this->check_client_connections = parent->check_client_connections;

#ifdef WITH_RADIUSV11
	this->radiusv11 = parent->radiusv11;
#endif

#ifdef WITH_COA_TUNNEL
	this->key = parent->key;
	this->send_coa = parent->send_coa;

	this->coa_irt = parent->coa_irt;
	this->coa_mrc = parent->coa_mrc;
	this->coa_mrt = parent->coa_mrt;
	this->coa_mrd = parent->coa_mrd;
	this->coa_max_keys = parent->coa_max_keys;
#endif
#endif

	/*
	 *	Fields that we deliberately do NOT copy, because
	 *	each field below holds state of the parent, and not
	 *	configuration of the parent:
	 *
	 *	next, fd_updating	the list of listeners waiting for
	 *				the main thread to update the
	 *				listeners.
	 *	count			the number of requests using the
	 *				parent.
	 *	children, listen	only the parent listens, and only
	 *				the parent has children.
	 *	dead, blocked		the parent may have been shut
	 *				down.  The child has not been
	 *				shut down.
	 *	entry			the place of the parent in the
	 *				home server free list.
	 *	num_ids_used		the number of CoA IDs that the
	 *				parent uses.
	 *	stats			the child has not yet received
	 *				any packets.
	 */
}


static int dual_tcp_accept(rad_listen_t *listener)
{
	int newfd;
	uint16_t src_port;
	rad_listen_t *this;
	socklen_t salen;
	struct sockaddr_storage src;
	listen_socket_t *sock;
	fr_ipaddr_t src_ipaddr;
	RADCLIENT *client = NULL;

	salen = sizeof(src);

	DEBUG2(" ... new connection request on TCP socket");

	newfd = accept(listener->fd, (struct sockaddr *) &src, &salen);
	if (newfd < 0) {
		/*
		 *	Non-blocking sockets must handle this.
		 */
#ifdef EWOULDBLOCK
		if (errno == EWOULDBLOCK) {
			return 0;
		}
#endif

		DEBUG2(" ... failed to accept connection");
		return -1;
	}

	if (!fr_sockaddr2ipaddr(&src, salen, &src_ipaddr, &src_port)) {
		DEBUG2(" ... unknown address family");
	close_return:
		close(newfd);
		return 0;
	}

	/*
	 *	Enforce client IP address checks on accept, not on
	 *	every packet.
	 */
	if ((client = client_listener_find(listener,
					   &src_ipaddr, src_port)) == NULL) {
		FR_STATS_INC(auth, total_invalid_requests);
		goto close_return;
	}

	if (radius_event_fd_full()
#ifndef HAVE_KQUEUE
	    || (newfd >= FD_SETSIZE)
#endif
		) {
		RATE_LIMIT(INFO("Ignoring new connection from client %s too many connections are open", client->shortname));
		goto close_return;
	}

#ifdef WITH_TLS
	/*
	 *	Enforce security restrictions.
	 *
	 *	This shouldn't be necessary in practice.  However, it
	 *	serves as a double-check on configurations.  Marking a
	 *	client as "tls required" means that any accidental
	 *	exposure of the client to non-TLS traffic is
	 *	prevented.
	 */
	if (client->tls_required && !listener->tls) {
		INFO("Ignoring connection to TLS socket from non-TLS client");
		goto close_return;
	}

#ifdef WITH_RADIUSV11
	if (listener->tls) {
		switch (listener->tls->radiusv11) {
		case FR_RADIUSV11_FORBID:
			if (client->radiusv11 == FR_RADIUSV11_REQUIRE) {
				RATE_LIMIT(INFO("Ignoring new connection from client %s it is marked as 'radiusv11 = require', and this socket has 'radiusv11 = forbid'", client->shortname));
				goto close_return;
			}
			break;

		case FR_RADIUSV11_ALLOW:
			/*
			 *	We negotiate it as per the client recommendations (forbid, allow, require)
			 */
			break;

		case FR_RADIUSV11_REQUIRE:
			if (client->radiusv11 == FR_RADIUSV11_FORBID) {
				RATE_LIMIT(INFO("Ignoring new connection from client %s as it is marked as 'radiusv11 = forbid', and this socket has 'radiusv11 = require'", client->shortname));
				goto close_return;
			}
			break;
		}
	}
#endif

#endif

	/*
	 *	Enforce max_connections on client && listen section.
	 */
	if ((client->limit.max_connections != 0) &&
	    (client->limit.max_connections == client->limit.num_connections)) {
		/*
		 *	FIXME: Print client IP/port, and server IP/port.
		 */
		RATE_LIMIT(INFO("Ignoring new connection from client %s due to client max_connections (%d)", client->shortname, client->limit.max_connections));
		goto close_return;
	}

	sock = listener->data;
	if ((sock->limit.max_connections != 0) &&
	    (sock->limit.max_connections == sock->limit.num_connections)) {
		/*
		 *	FIXME: Print client IP/port, and server IP/port.
		 */
		RATE_LIMIT(INFO("Ignoring new connection from client %s due to socket max_connections (%d)", client->shortname, sock->limit.num_connections));
		goto close_return;
	}

	/*
	 *	Add the new listener.  We require a new context here,
	 *	because the allocations for the packet, etc. in the
	 *	child listener will be done in a child thread.
	 */
	this = listen_alloc(NULL, listener->type);
	if (!this) {
		close(newfd);
		return -1;
	}

	/*
	 *	Now that we've opened a connection, increment the reference count.
	 */
	client->limit.num_connections++;
	sock->limit.num_connections++;

	/*
	 *	Copy the socket information from the parent, and then
	 *	copy the listener configuration.  listen_alloc() zeroed
	 *	every other field.  Zero is the correct value for the
	 *	child.  Only the parent listens, only the parent has
	 *	children, and the child has not yet received any
	 *	packets.
	 */
	sock = this->data;
	memcpy(sock, listener->data, sizeof(*sock));

	listen_init_from_parent(this, listener);

	/*
	 *	Fields that describe the child.
	 */
	this->fd = newfd;
	this->status = RAD_LISTEN_STATUS_INIT;

	sock->mutex = NULL;	/* we're not using our parents mutex */
	sock->read_buf = NULL;	/* proxy sockets only */
	sock->write_buf = NULL;
	sock->parent = listener->data;
	sock->other_ipaddr = src_ipaddr;
	sock->other_port = src_port;
	sock->client = client;
	sock->opened = sock->last_packet = time(NULL);

	/*
	 *	Set the limits.  The defaults are the parent limits.
	 *	Client limits on max_connections are enforced dynamically.
	 *	Set the MINIMUM of client/socket idle timeout or lifetime.
	 */
	memcpy(&sock->limit, &sock->parent->limit, sizeof(sock->limit));

	if (client->limit.idle_timeout &&
	    ((sock->limit.idle_timeout == 0) ||
	     (client->limit.idle_timeout < sock->limit.idle_timeout))) {
		sock->limit.idle_timeout = client->limit.idle_timeout;
	}

	if (client->limit.lifetime &&
	    ((sock->limit.lifetime == 0) ||
	     (client->limit.lifetime < sock->limit.lifetime))) {
		sock->limit.lifetime = client->limit.lifetime;
	}

	if (!rbtree_insert(listener->children, this)) {
		ERROR("Failed inserting TCP socket into parent list.");
	error:
		talloc_free(this);
		return -1;
	}

#ifdef WITH_COMMAND_SOCKET
	if (this->type == RAD_LISTEN_COMMAND) {
		this->recv = command_tcp_recv;
		this->send = command_tcp_send;
		command_write_magic(this->fd, sock);
	} else
#endif
	{

		this->recv = dual_tcp_recv;

#ifdef WITH_TLS
		if (client->tls) this->tls = client->tls;
		if (this->tls) {
			this->recv = dual_tls_recv;
			this->send = dual_tls_send;

#ifdef HAVE_PTHREAD_H
			sock->mutex = talloc_zero(sock, pthread_mutex_t);
			if (!sock->mutex) goto tree_error;

			if (pthread_mutex_init(sock->mutex, NULL) < 0) goto tree_error;
#endif

			/*
			 *	Set up SNI callback.  We don't do it
			 *	in the main TLS code, because EAP
			 *	doesn't need or use SNI.
			 */
			SSL_CTX_set_tlsext_servername_callback(this->tls->ctx, tls_sni_callback);
			SSL_CTX_set_tlsext_servername_arg(this->tls->ctx, this->tls);
#ifdef WITH_RADIUSV11
			/*
			 *	Combine the radiusv1_1 settings of the listener and of the client into one setting
			 *	for the connection:
			 *
			 *	1. forbid, when either side forbids RADIUS/1.1.
			 *	2. require, when either side requires RADIUS/1.1.
			 *	3. allow, otherwise.
			 *
			 *	The checks on listener->tls->radiusv11 earlier in dual_tcp_accept() have already
			 *	ignored a connection where one side forbids RADIUS/1.1 and the other side requires
			 *	RADIUS/1.1.
			 */
			if ((this->radiusv11 == FR_RADIUSV11_FORBID) || (client->radiusv11 == FR_RADIUSV11_FORBID)) {
				this->radiusv11 = FR_RADIUSV11_FORBID;

			} else if ((this->radiusv11 == FR_RADIUSV11_REQUIRE) || (client->radiusv11 == FR_RADIUSV11_REQUIRE)) {
				this->radiusv11 = FR_RADIUSV11_REQUIRE;

			} else {
				this->radiusv11 = FR_RADIUSV11_ALLOW;
			}

			/*
			 *	Rvery connection on the listener shares the SSL_CTX, don't pass the listener
			 *	as the shared context.  It's passed instead in FR_TLS_EX_INDEX_LISTENER.
			 */
			if (this->radiusv11 != FR_RADIUSV11_FORBID) {
				SSL_CTX_set_alpn_select_cb(this->tls->ctx, radiusv11_server_alpn_cb, NULL);
			}
			DEBUG("(TLS) Using 'radiusv1_1 = %s' for connection, combined from listener and client",
			      fr_int2str(radiusv11_types, this->radiusv11, "<INVALID>"));
#endif
		}
#endif
	}

#ifdef WITH_COA_TUNNEL
	/*
	 *	Originate CoA requests to a NAS.
	 */
	if (this->send_coa) {
		home_server_t *home;

		rad_assert(this->type != RAD_LISTEN_PROXY);

		this->proxy_send = dual_tls_send_coa_request;
		this->proxy_encode = master_listen[RAD_LISTEN_PROXY].encode;
		this->proxy_decode = master_listen[RAD_LISTEN_PROXY].decode;

		/*
		 *	Automatically create a home server for this
		 *	client.  There MAY be one already one for that
		 *	IP in the configuration files, but it will not
		 *	have this particular port.
		 */
		sock->home = home = talloc_zero(this, home_server_t);
		home->ipaddr = sock->other_ipaddr;
		home->port = sock->other_port;
		home->proto = sock->proto;
		home->secret = sock->client->secret;

		home->coa_irt = this->coa_irt;
		home->coa_mrt = this->coa_mrt;
		home->coa_mrc = this->coa_mrc;
		home->coa_mrd = this->coa_mrd;
		home->recv_coa_server = this->server;

		/*
		 *	Wait for the NAS for as long as we would retransmit.
		 */
		home->response_window.tv_sec = this->coa_mrd;
	}
#endif

	/*
	 *	Configure non-blocking sockets if requested.
	 */
	if (fr_nonblock(this->fd) < 0) {
		ERROR("Failed setting non-blocking on socket: %s",
		      fr_syserror(errno));
#ifdef WITH_TLS
	tree_error:
#endif
		rbtree_deletebydata(listener->children, this);
		goto error;
	}

#ifdef TCP_NODELAY
	/*
	 *	Also set TCP_NODELAY, to force the data to be written quickly.
	 */
	if (sock->proto == IPPROTO_TCP) {
		int on = 1;

		if (setsockopt(this->fd, SOL_TCP, TCP_NODELAY, &on, sizeof(on)) < 0) {
			ERROR("(TLS) Failed to set TCP_NODELAY: %s", fr_syserror(errno));
			goto tree_error;
		}
	}
#endif

	/*
	 *	Tell the event loop that we have a new FD.
	 *	This can be called from a child thread...
	 */
	radius_update_listener(this);

	return 0;
}
#endif

/*
 *	Ensure that we always keep the correct counters.
 */
#ifdef WITH_TCP
static void common_socket_free(rad_listen_t *this)
{
	listen_socket_t *sock = this->data;

	if (sock->proto != IPPROTO_TCP) return;

	/*
	 *      Decrement the number of connections.
	 */
	if (sock->parent && (sock->parent->limit.num_connections > 0)) {
		sock->parent->limit.num_connections--;
	}
	if (sock->client && sock->client->limit.num_connections > 0) {
		sock->client->limit.num_connections--;
	}

#ifdef WITH_PROXY
	if (sock->home && (sock->home->limit.num_connections > 0)) {
		sock->home->limit.num_connections--;

		home_server_active_connections_decrement(this);
	}
#endif
}
#else
#define common_socket_free NULL
#endif

/*
 *	This function is stupid and complicated.
 */
int common_socket_print(rad_listen_t const *this, char *buffer, size_t bufsize)
{
	size_t len;
	listen_socket_t *sock = this->data;
	char const *name = master_listen[this->type].name;

#define FORWARD len = strlen(buffer); if (len >= (bufsize + 1)) return 0;buffer += len;bufsize -= len
#define ADDSTRING(_x) strlcpy(buffer, _x, bufsize);FORWARD

	ADDSTRING(name);

	if (this->dual) {
		ADDSTRING("+acct");
	}

#ifdef WITH_COA_TUNNEL
	if (this->send_coa) {
		ADDSTRING("+coa");
	}
#endif

	if (sock->interface) {
		ADDSTRING(" interface ");
		ADDSTRING(sock->interface);
	}

#ifdef WITH_TCP
	if (this->recv == dual_tcp_accept) {
		ADDSTRING(" proto tcp");
	}
#endif

#ifdef WITH_TCP
	/*
	 *	TCP sockets get printed a little differently, to make
	 *	it clear what's going on.
	 */
	if (sock->client) {
		ADDSTRING(" from client (");
		ip_ntoh(&sock->other_ipaddr, buffer, bufsize);
		FORWARD;

		ADDSTRING(", ");
		snprintf(buffer, bufsize, "%d", sock->other_port);
		FORWARD;
		ADDSTRING(") -> (");

		if ((sock->my_ipaddr.af == AF_INET) &&
		    (sock->my_ipaddr.ipaddr.ip4addr.s_addr == htonl(INADDR_ANY))) {
			strlcpy(buffer, "*", bufsize);
		} else {
			ip_ntoh(&sock->my_ipaddr, buffer, bufsize);
		}
		FORWARD;

		ADDSTRING(", ");
		snprintf(buffer, bufsize, "%d", sock->my_port);
		FORWARD;

		if (this->server) {
			ADDSTRING(", virtual-server=");
			ADDSTRING(this->server);
		}

		ADDSTRING(")");

		return 1;
	}

#ifdef WITH_PROXY
	/*
	 *	Maybe it's a socket that we opened to a home server.
	 */
	if ((sock->proto == IPPROTO_TCP) &&
	    (this->type == RAD_LISTEN_PROXY)) {
		ADDSTRING(" (");
		ip_ntoh(&sock->my_ipaddr, buffer, bufsize);
		FORWARD;

		ADDSTRING(", ");
		snprintf(buffer, bufsize, "%d", sock->my_port);
		FORWARD;
		ADDSTRING(") -> home_server (");

		if ((sock->other_ipaddr.af == AF_INET) &&
		    (sock->other_ipaddr.ipaddr.ip4addr.s_addr == htonl(INADDR_ANY))) {
			strlcpy(buffer, "*", bufsize);
		} else {
			ip_ntoh(&sock->other_ipaddr, buffer, bufsize);
		}
		FORWARD;

		ADDSTRING(", ");
		snprintf(buffer, bufsize, "%d", sock->other_port);
		FORWARD;

		ADDSTRING(")");

		return 1;
	}
#endif	/* WITH_PROXY */
#endif	/* WITH_TCP */

	ADDSTRING(" address ");

	if ((sock->my_ipaddr.af == AF_INET) &&
	    (sock->my_ipaddr.ipaddr.ip4addr.s_addr == htonl(INADDR_ANY))) {
		strlcpy(buffer, "*", bufsize);
	} else {
		ip_ntoh(&sock->my_ipaddr, buffer, bufsize);
	}
	FORWARD;

	ADDSTRING(" port ");
	snprintf(buffer, bufsize, "%d", sock->my_port);
	FORWARD;

#ifdef WITH_TLS
	if (this->tls) {
		ADDSTRING(" (TLS)");
		FORWARD;
	}
#endif

	if (this->server) {
		ADDSTRING(" bound to server ");
		strlcpy(buffer, this->server, bufsize);
	}

#undef ADDSTRING
#undef FORWARD

	return 1;
}

static CONF_PARSER performance_config[] = {
	{ "skip_duplicate_checks", FR_CONF_OFFSET(PW_TYPE_BOOLEAN, rad_listen_t, nodup), NULL },

	CONF_PARSER_TERMINATOR
};

static CONF_PARSER security_config[] = {
	{ "filter_proxy_state", FR_CONF_OFFSET(PW_TYPE_BOOLEAN, rad_listen_t, filter_proxy_state), NULL },

	CONF_PARSER_TERMINATOR
};


static CONF_PARSER limit_config[] = {
	{ "max_pps", FR_CONF_OFFSET(PW_TYPE_INTEGER, listen_socket_t, max_rate), NULL },
#ifdef WITH_TLS
	{ "max_packet_size", FR_CONF_OFFSET(PW_TYPE_INTEGER, listen_socket_t, limit.max_packet_size), STRINGIFY(MAX_PACKET_LEN) },
#endif

#ifdef WITH_TCP
	{ "max_connections", FR_CONF_OFFSET(PW_TYPE_INTEGER, listen_socket_t, limit.max_connections), "16" },
	{ "lifetime", FR_CONF_OFFSET(PW_TYPE_INTEGER, listen_socket_t, limit.lifetime), "0" },
	{ "idle_timeout", FR_CONF_OFFSET(PW_TYPE_INTEGER, listen_socket_t, limit.idle_timeout), STRINGIFY(30) },
#ifdef SO_RCVTIMEO
	{ "read_timeout", FR_CONF_OFFSET(PW_TYPE_INTEGER, listen_socket_t, limit.read_timeout), NULL },
#endif
#ifdef SO_SNDTIMEO
	{ "write_timeout", FR_CONF_OFFSET(PW_TYPE_INTEGER, listen_socket_t, limit.write_timeout), NULL },
#endif
#endif
	CONF_PARSER_TERMINATOR
};

#ifdef WITH_COA_TUNNEL
static CONF_PARSER coa_config[] = {
	{ "irt",  FR_CONF_OFFSET(PW_TYPE_INTEGER, rad_listen_t, coa_irt), STRINGIFY(2) },
	{ "mrt",  FR_CONF_OFFSET(PW_TYPE_INTEGER, rad_listen_t, coa_mrt), STRINGIFY(16) },
	{ "mrc",  FR_CONF_OFFSET(PW_TYPE_INTEGER, rad_listen_t, coa_mrc), STRINGIFY(5) },
	{ "mrd",  FR_CONF_OFFSET(PW_TYPE_INTEGER, rad_listen_t, coa_mrd), STRINGIFY(30) },
	{ "max_keys",  FR_CONF_OFFSET(PW_TYPE_INTEGER, rad_listen_t, coa_max_keys), STRINGIFY(4096) },
	CONF_PARSER_TERMINATOR
};
#endif

#ifdef WITH_TCP
/*
 *	TLS requires child threads to handle the listeners.  Which
 *	means that we need a separate talloc context per child thread.
 *	Which means that we need to manually clean up the child
 *	listeners.  Which means we need to manually track them.
 *
 *	All child thread linking/unlinking is done in the master
 *	thread.  If we care, we can later add a mutex for the parent
 *	listener.
 */
static int listener_cmp(void const *one, void const *two)
{
	if (one < two) return -1;
	if (one > two) return +1;
	return 0;
}

static int listener_unlink(UNUSED void *ctx, void *data)
{
	rad_listen_t *child = data;

	/*
	 *	The child listener can stay active, even if the parent one is closed.
	 *
	 *	Clear the childs parent pointer when the parents destructor unlinks it.
	 */
	child->parent = NULL;

	return 2;		/* unlink this node from the tree */
}
#endif


/*
 *	Parse an authentication or accounting socket.
 */
int common_socket_parse(CONF_SECTION *cs, rad_listen_t *this)
{
	int		rcode;
	uint16_t	listen_port;
	fr_ipaddr_t	ipaddr;
	listen_socket_t *sock = this->data;
	char const	*section_name = NULL;
	CONF_SECTION	*client_cs, *parentcs;
	CONF_SECTION	*subcs;
	CONF_PAIR	*cp;

	this->cs = cs;

	/*
	 *	Try IPv4 first
	 */
	memset(&ipaddr, 0, sizeof(ipaddr));
	ipaddr.ipaddr.ip4addr.s_addr = htonl(INADDR_NONE);
	sock->backlog = 8;

	rcode = cf_item_parse(cs, "ipaddr", FR_ITEM_POINTER(PW_TYPE_COMBO_IP_ADDR, &ipaddr), NULL);
	if (rcode < 0) return -1;
	if (rcode != 0) rcode = cf_item_parse(cs, "ipv4addr", FR_ITEM_POINTER(PW_TYPE_IPV4_ADDR, &ipaddr), NULL);
	if (rcode < 0) return -1;
	if (rcode != 0) rcode = cf_item_parse(cs, "ipv6addr", FR_ITEM_POINTER(PW_TYPE_IPV6_ADDR, &ipaddr), NULL);
	if (rcode < 0) return -1;
	if (rcode != 0) {
		cf_log_err_cs(cs, "No address specified in listen section");
		return -1;
	}

	rcode = cf_item_parse(cs, "port", FR_ITEM_POINTER(PW_TYPE_SHORT, &listen_port), "0");
	if (rcode < 0) return -1;

	rcode = cf_item_parse(cs, "recv_buff", PW_TYPE_INTEGER, &sock->recv_buff, NULL);
	if (rcode < 0) return -1;

	rcode = cf_item_parse(cs, "backlog", FR_ITEM_POINTER(PW_TYPE_INTEGER, &sock->backlog), NULL);
	if (rcode < 0) return -1;

	sock->proto = IPPROTO_UDP;

	if (cf_pair_find(cs, "proto")) {
#ifndef WITH_TCP
		cf_log_err_cs(cs,
			   "System does not support the TCP protocol.  Delete this line from the configuration file");
		return -1;
#else
		char const *proto = NULL;
#ifdef WITH_TLS
		CONF_SECTION *tls;
#endif

		rcode = cf_item_parse(cs, "proto", FR_ITEM_POINTER(PW_TYPE_STRING, &proto), "udp");
		if (rcode < 0) return -1;

		if (!proto || strcmp(proto, "udp") == 0) {
			sock->proto = IPPROTO_UDP;

		} else if (strcmp(proto, "tcp") == 0) {
			sock->proto = IPPROTO_TCP;

		} else {
			cf_log_err_cs(cs,
				   "Unknown proto name \"%s\"", proto);
			return -1;
		}

		/*
		 *	TCP requires a destination IP for sockets.
		 *	UDP doesn't, so it's allowed.
		 */
#ifdef WITH_PROXY
		if (this->type == RAD_LISTEN_PROXY) {
			if (sock->proto != IPPROTO_UDP) {
				cf_log_err_cs(cs,
					      "Proxy listeners can only listen on proto = udp");
				return -1;
			}

			/*
			 *	Cache this for the various security configurations.
			 */
			if (!proxy_default && fr_inaddr_any(&sock->my_ipaddr) && !sock->my_port) {
				proxy_default = this;
			}
		}
#endif	/* WITH_PROXY */

#ifdef WITH_TLS
		tls = cf_section_sub_find(cs, "tls");

		if (tls) {
			/*
			 *	Don't allow TLS configurations for UDP sockets.
			 */
			if (sock->proto != IPPROTO_TCP) {
				cf_log_err_cs(cs,
					      "TLS transport is not available for UDP sockets");
				return -1;
			}

			/*
			 *	Add support for http://www.haproxy.org/download/1.8/doc/proxy-protocol.txt
			 */
			rcode = cf_item_parse(cs, "proxy_protocol", FR_ITEM_POINTER(PW_TYPE_BOOLEAN, &this->proxy_protocol), NULL);
			if (rcode < 0) return -1;

			/*
			 *	If unset, set to default.
			 */
			if (listen_port == 0) listen_port = PW_RADIUS_TLS_PORT;

			this->tls = tls_server_conf_parse(tls, false);
			if (!this->tls) {
				return -1;
			}

			this->tls->name = "RADIUS/TLS";

			rcode = cf_item_parse(cs, "check_client_connections", FR_ITEM_POINTER(PW_TYPE_BOOLEAN, &this->check_client_connections), "no");
			if (rcode < 0) return -1;

#ifdef WITH_RADIUSV11
			if (this->tls->radiusv11_name) {
				rcode = fr_str2int(radiusv11_types, this->tls->radiusv11_name, -1);
				if (rcode < 0) {
					cf_log_err_cs(cs, "Invalid value for 'radiusv11'");
					return -1;
				}

				this->radiusv11 = this->tls->radiusv11 = rcode;
			}
#endif
		}
#else  /* WITH_TLS */
		/*
		 *	Built without TLS.  Disallow it.
		 */
		if (cf_section_sub_find(cs, "tls")) {
			cf_log_err_cs(cs,
				   "TLS transport is not available in this executable");
			return -1;
		}
#endif	/* WITH_TLS */

#endif	/* WITH_TCP */

		/*
		 *	No "proto" field.  Disallow TLS.
		 */
	} else if (cf_section_sub_find(cs, "tls")) {
		cf_log_err_cs(cs,
			   "TLS transport is not available in this \"listen\" section");
		return -1;
	}

	/*
	 *	Magical tuning methods!
	 */
	subcs = cf_section_sub_find(cs, "performance");
	if (subcs) {
		rcode = cf_section_parse(subcs, this,
					 performance_config);
		if (rcode < 0) return -1;
	}

	subcs = cf_section_sub_find(cs, "limit");
	if (subcs) {
		rcode = cf_section_parse(subcs, sock,
					 limit_config);
		if (rcode < 0) return -1;

#ifdef WITH_TLS
		/*
		 *	The default, when there is no "limit" subsection.
		 */
		sock->limit.max_packet_size = MAX_PACKET_LEN;

		if (sock->limit.max_packet_size < 4096) sock->limit.max_packet_size = 4096;
		if (sock->limit.max_packet_size < 65536) sock->limit.max_packet_size = 65536;
#endif

		if (sock->max_rate && ((sock->max_rate < 10) || (sock->max_rate > 1000000))) {
			cf_log_err_cs(cs,
				      "Invalid value for \"max_pps\"");
			return -1;
		}

#ifdef WITH_TCP
		if ((sock->limit.idle_timeout > 0) && (sock->limit.idle_timeout < 5)) {
			WARN("Setting idle_timeout to 5");
			sock->limit.idle_timeout = 5;
		}

		if (sock->limit.lifetime) {
			if (sock->limit.lifetime < 5) {
				WARN("Setting lifetime to 5");
				sock->limit.lifetime = 5;
			}

			if (sock->limit.idle_timeout > sock->limit.lifetime) {
				WARN("Setting idle_timeout to 0");
				sock->limit.idle_timeout = 0;
			}

		} else if (!sock->limit.idle_timeout) {
			sock->limit.idle_timeout = 30;
		}

		/*
		 *	Default to no duplicate detection for TCP sockets.
		 *
		 *	But for broken systems, allow it to be done.
		 */
		if (sock->proto == IPPROTO_TCP) {
			bool dedup = false;

			rcode = cf_item_parse(cs, "dedup", FR_ITEM_POINTER(PW_TYPE_BOOLEAN, &dedup), NULL);
			if (rcode < 0) return -1;

			this->nodup = !dedup;
		}

	} else {
		sock->limit.max_connections = 60;
		sock->limit.idle_timeout = 30;
		sock->limit.lifetime = 0;
#endif
	}

	sock->my_ipaddr = ipaddr;
	sock->my_port = listen_port;

#ifdef WITH_PROXY
	if (check_config) {
		/*
		 *	Until there is a side effects free way of forwarding a
		 *	request to another virtual server, this check is invalid,
		 *	and should be left disabled.
		 */
#if 0
		if (home_server_find(&sock->my_ipaddr, sock->my_port, sock->proto)) {
				char buffer[128];

				ERROR("We have been asked to listen on %s port %d, which is also listed as a "
				       "home server.  This can create a proxy loop",
				       ip_ntoh(&sock->my_ipaddr, buffer, sizeof(buffer)), sock->my_port);
				return -1;
		}
#endif
		return 0;	/* don't do anything */
	}

	/*
	 *	Some minor security against attacks.
	 */
	if ((this->type == RAD_LISTEN_PROXY) && (sock->proto == IPPROTO_UDP)) {
		subcs = cf_section_sub_find(cs, "security");
		if (subcs) {
			rcode = cf_section_parse(subcs, this,
						 security_config);
			if (rcode < 0) return -1;
		}
	}
#endif

	/*
	 *	If we can bind to interfaces, do so,
	 *	else don't.
	 */
	cp = cf_pair_find(cs, "interface");
	if (cp) {
		char const *value = cf_pair_value(cp);
		if (!value) {
			cf_log_err_cs(cs,
				   "No interface name given");
			return -1;
		}
		sock->interface = value;
	}

#ifdef WITH_DHCP
	/*
	 *	If we can do broadcasts..
	 */
	cp = cf_pair_find(cs, "broadcast");
	if (cp) {
#ifndef SO_BROADCAST
		cf_log_err_cs(cs,
			   "System does not support broadcast sockets.  Delete this line from the configuration file");
		return -1;
#else
		if (this->type != RAD_LISTEN_DHCP) {
			cf_log_err_cp(cp,
				   "Broadcast can only be set for DHCP listeners.  Delete this line from the configuration file");
			return -1;
		}

		char const *value = cf_pair_value(cp);
		if (!value) {
			cf_log_err_cs(cs,
				   "No broadcast value given");
			return -1;
		}

		/*
		 *	Hack... whatever happened to cf_section_parse?
		 */
		sock->broadcast = (strcmp(value, "yes") == 0);
#endif
	}
#endif

	/*
	 *	And bind it to the port.
	 */
	if (listen_bind(this) < 0) {
		char buffer[128];

		cf_log_err_cs(cs,
			   "Error binding to port for %s port %d",
			   ip_ntoh(&sock->my_ipaddr, buffer, sizeof(buffer)),
			   sock->my_port);
		return -1;
	}

#ifdef WITH_PROXY
	/*
	 *	Proxy sockets don't have clients.
	 */
	if (this->type == RAD_LISTEN_PROXY) return 0;
#endif

	/*
	 *	The more specific configurations are preferred to more
	 *	generic ones.
	 */
	client_cs = NULL;
	parentcs = cf_top_section(cs);
	rcode = cf_item_parse(cs, "clients", FR_ITEM_POINTER(PW_TYPE_STRING, &section_name), NULL);
	if (rcode < 0) return -1; /* bad string */
	if (rcode == 0) {
		/*
		 *	Explicit list given: use it.
		 */
		client_cs = cf_section_sub_find_name2(parentcs, "clients", section_name);
		if (!client_cs) {
			client_cs = cf_section_find(section_name);
		}
		if (!client_cs) {
			cf_log_err_cs(cs,
				   "Failed to find clients %s {...}",
				   section_name);
			return -1;
		}
	} /* else there was no "clients = " entry. */

	/*
	 *	The "listen" section wasn't given an explicit client list.
	 *	Look for (a) clients in this virtual server, or
	 *	(b) the global client list.
	 */
	if (!client_cs) {
		CONF_SECTION *server_cs;

		server_cs = cf_section_sub_find_name2(parentcs,
						      "server",
						      this->server);
		/*
		 *	Found a "server foo" section.  If there are clients
		 *	in it, use them.
		 */
		if (server_cs &&
		    (cf_section_sub_find(server_cs, "client") != NULL)) {
			client_cs = server_cs;
		}
	}

	/*
	 *	Still nothing.  Look for global clients.
	 */
	if (!client_cs) client_cs = parentcs;

#ifdef WITH_TLS
	sock->clients = client_list_parse_section(client_cs, (this->tls != NULL));
#else
	sock->clients = client_list_parse_section(client_cs, false);
#endif
	if (!sock->clients) {
		cf_log_err_cs(cs,
			   "Failed to load clients for this listen section");
		return -1;
	}

#ifdef WITH_TCP
	if (sock->proto == IPPROTO_TCP) {
		/*
		 *	Re-write the listener receive function to
		 *	allow us to accept the socket.
		 */
		this->recv = dual_tcp_accept;

		/*
		 *	@todo - add a free function?  Though this only
		 *	matters when we're tearing down the server, so
		 *	perhaps it's less relevant.
		 */
		this->children = rbtree_create(this, listener_cmp, NULL, RBTREE_FLAG_LOCK);
		if (!this->children) {
			cf_log_err_cs(cs, "Failed to create child list for TCP socket.");
			return -1;
		}
	}
#endif

	return 0;
}

/*
 *	Send a response packet
 */
static int common_socket_send(rad_listen_t *listener, REQUEST *request)
{
	rad_assert(request->listener == listener);
	rad_assert(listener->send == common_socket_send);

	if (request->reply->code == 0) return 0;

#ifdef WITH_UDPFROMTO
	/*
	 *	Overwrite the src ip address on the outbound packet
	 *	with the one specified by the client.
	 *	This is useful to work around broken DSR implementations
	 *	and other routing issues.
	 */
	if (request->client->src_ipaddr.af != AF_UNSPEC) {
		request->reply->src_ipaddr = request->client->src_ipaddr;
	}
#endif

	/*
	 *	@todo - mutex lock on TCP writes.  We already do this for TLS.
	 */
	if (rad_send(request->reply, request->packet,
		     request->client->secret) < 0) {
		RERROR("Failed sending reply: %s",
			       fr_strerror());
		return -1;
	}
	return 0;
}


#ifdef WITH_PROXY
/*
 *	Send a packet to a home server.
 *
 *	FIXME: have different code for proxy auth & acct!
 */
static int proxy_socket_send(rad_listen_t *listener, REQUEST *request)
{
	rad_assert(request->proxy_listener == listener);
	rad_assert(listener->proxy_send == proxy_socket_send);

	if (rad_send(request->proxy, NULL,
		     request->home_server->secret) < 0) {
		RERROR("Failed sending proxied request: %s",
			       fr_strerror());
		return -1;
	}

	return 0;
}
#endif

#ifdef WITH_STATS
/*
 *	Check if an incoming request is "ok"
 *
 *	It takes packets, not requests.  It sees if the packet looks
 *	OK.  If so, it does a number of sanity checks on it.
  */
static int stats_socket_recv(rad_listen_t *listener)
{
	ssize_t		rcode;
	int		code;
	uint16_t	src_port;
	RADIUS_PACKET	*packet;
	RADCLIENT	*client = NULL;
	fr_ipaddr_t	src_ipaddr;

	rcode = rad_recv_header(listener->fd, &src_ipaddr, &src_port, &code);
	if (rcode < 0) return 0;

	if (rcode < 20) {	/* RADIUS_HDR_LEN */
		if (DEBUG_ENABLED) ERROR("Receive - %s", fr_strerror());
		FR_STATS_INC(auth, total_malformed_requests);
		return 0;
	}

	if ((client = client_listener_find(listener,
					   &src_ipaddr, src_port)) == NULL) {
		rad_recv_discard(listener->fd);
		FR_STATS_INC(auth, total_invalid_requests);
		return 0;
	}

	FR_STATS_TYPE_INC(client->auth.total_requests);

	/*
	 *	We only understand Status-Server on this socket.
	 */
	if (code != PW_CODE_STATUS_SERVER) {
		DEBUG("Ignoring packet code %d sent to Status-Server port",
		      code);
		rad_recv_discard(listener->fd);
		FR_STATS_INC(auth, total_unknown_types);
		return 0;
	}

	/*
	 *	Now that we've sanity checked everything, receive the
	 *	packet.
	 */
	packet = rad_recv(NULL, listener->fd, RAD_RECV_FLAG_REQUIRE_MA);
	if (!packet) {
		FR_STATS_INC(auth, total_malformed_requests);
		if (DEBUG_ENABLED) ERROR("Receive - %s", fr_strerror());
		return 0;
	}

	if (!request_receive(NULL, listener, packet, client, rad_status_server)) {
		FR_STATS_INC(auth, total_packets_dropped);
		rad_free(&packet);
		return 0;
	}

	return 1;
}
#endif

/*
 *	Check if an incoming request is "ok"
 *
 *	It takes packets, not requests.  It sees if the packet looks
 *	OK.  If so, it does a number of sanity checks on it.
  */
static int auth_socket_recv(rad_listen_t *listener)
{
	ssize_t		rcode;
	int		code;
	uint16_t	src_port;
	RADIUS_PACKET	*packet;
	RAD_REQUEST_FUNP fun = NULL;
	RADCLIENT	*client = NULL;
	fr_ipaddr_t	src_ipaddr;
	TALLOC_CTX	*ctx;

	rcode = rad_recv_header(listener->fd, &src_ipaddr, &src_port, &code);
	if (rcode < 0) return 0;

	FR_STATS_INC(auth, total_requests);

	if (rcode < 20) {	/* RADIUS_HDR_LEN */
		if (DEBUG_ENABLED) ERROR("Receive - %s", fr_strerror());
		FR_STATS_INC(auth, total_malformed_requests);
		return 0;
	}

	if ((client = client_listener_find(listener,
					   &src_ipaddr, src_port)) == NULL) {
		rad_recv_discard(listener->fd);
		FR_STATS_INC(auth, total_invalid_requests);
		return 0;
	}

	/*
	 *	Some sanity checks, based on the packet code.
	 */
	switch (code) {
	case PW_CODE_ACCESS_REQUEST:
		FR_STATS_TYPE_INC(client->auth.total_requests);
		fun = rad_authenticate;
		break;

	case PW_CODE_STATUS_SERVER:
		if (!main_config.status_server) {
			rad_recv_discard(listener->fd);
			FR_STATS_INC(auth, total_unknown_types);
			WARN("Ignoring Status-Server request due to security configuration");
			return 0;
		}
		fun = rad_status_server;
		break;

	default:
		rad_recv_discard(listener->fd);
		FR_STATS_INC(auth, total_unknown_types);

		if (DEBUG_ENABLED) ERROR("Receive - Invalid packet code %d sent to authentication port from "
					 "client %s port %d", code, client->shortname, src_port);
		return 0;
	} /* switch over packet types */

	ctx = talloc_pool(NULL, main_config.talloc_pool_size);
	if (!ctx) {
		rad_recv_discard(listener->fd);
		FR_STATS_INC(auth, total_packets_dropped);
		return 0;
	}
	talloc_set_name_const(ctx, "auth_listener_pool");

	/*
	 *	Now that we've sanity checked everything, receive the
	 *	packet.
	 */
	packet = rad_recv(ctx, listener->fd,
			  ((client->require_ma == FR_BOOL_TRUE) ? RAD_RECV_FLAG_REQUIRE_MA : 0) |
			  ((client->limit_proxy_state == FR_BOOL_TRUE) ? RAD_RECV_FLAG_LIMIT_PROXY_STATE : 0));
	if (!packet) {
		FR_STATS_INC(auth, total_malformed_requests);
		if (DEBUG_ENABLED) ERROR("Receive - %s", fr_strerror());
		talloc_free(ctx);
		return 0;
	}

	/*
	 *	Perform BlastRADIUS checks and warnings.
	 */
	if (packet->code == PW_CODE_ACCESS_REQUEST) blastradius_checks(packet, client);

#ifdef __APPLE__
#ifdef WITH_UDPFROMTO
	/*
	 *	This is a NICE Mac OSX bug.  Create an interface with
	 *	two IP address, and then configure one listener for
	 *	each IP address.  Send thousands of packets to one
	 *	address, and some will show up on the OTHER socket.
	 *
	 *	This hack works ONLY if the clients are global.  If
	 *	each listener has the same client IP, but with
	 *	different secrets, then it will fail the rad_recv()
	 *	check above, and there's nothing you can do.
	 */
	{
		listen_socket_t *sock = listener->data;
		rad_listen_t *other;

		other = listener_find_byipaddr(&packet->dst_ipaddr,
					       packet->dst_port, sock->proto);
		if (other) listener = other;
	}
#endif
#endif

	if (!request_receive(ctx, listener, packet, client, fun)) {
		FR_STATS_INC(auth, total_packets_dropped);
		talloc_free(ctx);
		return 0;
	}

	return 1;
}


#ifdef WITH_ACCOUNTING
/*
 *	Receive packets from an accounting socket
 */
static int acct_socket_recv(rad_listen_t *listener)
{
	ssize_t		rcode;
	int		code;
	uint16_t	src_port;
	RADIUS_PACKET	*packet;
	RAD_REQUEST_FUNP fun = NULL;
	RADCLIENT	*client = NULL;
	fr_ipaddr_t	src_ipaddr;
	TALLOC_CTX	*ctx;

	rcode = rad_recv_header(listener->fd, &src_ipaddr, &src_port, &code);
	if (rcode < 0) return 0;

	FR_STATS_INC(acct, total_requests);

	if (rcode < 20) {	/* RADIUS_HDR_LEN */
		if (DEBUG_ENABLED) ERROR("Receive - %s", fr_strerror());
		FR_STATS_INC(acct, total_malformed_requests);
		return 0;
	}

	if ((client = client_listener_find(listener,
					   &src_ipaddr, src_port)) == NULL) {
		rad_recv_discard(listener->fd);
		FR_STATS_INC(acct, total_invalid_requests);
		return 0;
	}

	/*
	 *	Some sanity checks, based on the packet code.
	 */
	switch (code) {
	case PW_CODE_ACCOUNTING_REQUEST:
		FR_STATS_TYPE_INC(client->acct.total_requests);
		fun = rad_accounting;
		break;

	case PW_CODE_STATUS_SERVER:
		if (!main_config.status_server) {
			rad_recv_discard(listener->fd);
			FR_STATS_INC(acct, total_unknown_types);

			WARN("Ignoring Status-Server request due to security configuration");
			return 0;
		}
		fun = rad_status_server;
		break;

	default:
		rad_recv_discard(listener->fd);
		FR_STATS_INC(acct, total_unknown_types);

		DEBUG("Invalid packet code %d sent to a accounting port from client %s port %d : IGNORED",
		      code, client->shortname, src_port);
		return 0;
	} /* switch over packet types */

	ctx = talloc_pool(NULL, main_config.talloc_pool_size);
	if (!ctx) {
		rad_recv_discard(listener->fd);
		FR_STATS_INC(acct, total_packets_dropped);
		return 0;
	}
	talloc_set_name_const(ctx, "acct_listener_pool");

	/*
	 *	Now that we've sanity checked everything, receive the
	 *	packet.
	 */
	packet = rad_recv(ctx, listener->fd, RAD_RECV_FLAG_NONE);
	if (!packet) {
		FR_STATS_INC(acct, total_malformed_requests);
		if (DEBUG_ENABLED) ERROR("Receive - %s", fr_strerror());
		talloc_free(ctx);
		return 0;
	}

	/*
	 *	There can be no duplicate accounting packets.
	 */
	if (!request_receive(ctx, listener, packet, client, fun)) {
		FR_STATS_INC(acct, total_packets_dropped);
		rad_free(&packet);
		talloc_free(ctx);
		return 0;
	}

	return 1;
}
#endif


#ifdef WITH_COA
static int do_proxy(REQUEST *request)
{
	VALUE_PAIR *vp;

	if (request->in_proxy_hash ||
	    (request->proxy_reply && (request->proxy_reply->code != 0))) {
		return 0;
	}

	vp = fr_pair_find_by_num(request->config, PW_HOME_SERVER_POOL, 0, TAG_ANY);

	if (vp) {
		if (!home_pool_byname(vp->vp_strvalue, HOME_TYPE_COA)) {
			REDEBUG2("Cannot proxy to unknown pool %s",
				 vp->vp_strvalue);
			return -1;
		}

		return 1;
	}

	/*
	 *	We have a destination IP address.  It will (later) proxied.
	 */
	vp = fr_pair_find_by_num(request->config, PW_PACKET_DST_IP_ADDRESS, 0, TAG_ANY);
	if (!vp) vp = fr_pair_find_by_num(request->config, PW_PACKET_DST_IPV6_ADDRESS, 0, TAG_ANY);

#ifdef WITH_COA_TUNNEL
	if (!vp) vp = fr_pair_find_by_num(request->config, PW_PROXY_TO_ORIGINATING_REALM, 0, TAG_ANY);
#endif

	if (!vp) return 0;

	return 1;
}

/*
 *	Receive a CoA packet.
 */
int rad_coa_recv(REQUEST *request)
{
	int rcode = RLM_MODULE_OK;
	int ack, nak;
	int proxy_status;
	VALUE_PAIR *vp;

	/*
	 *	Get the correct response
	 */
	switch (request->packet->code) {
	case PW_CODE_COA_REQUEST:
		ack = PW_CODE_COA_ACK;
		nak = PW_CODE_COA_NAK;
		break;

	case PW_CODE_DISCONNECT_REQUEST:
		ack = PW_CODE_DISCONNECT_ACK;
		nak = PW_CODE_DISCONNECT_NAK;
		break;

	default:		/* shouldn't happen */
		return RLM_MODULE_FAIL;
	}

#ifdef WITH_PROXY
#define WAS_PROXIED (request->proxy)
#else
#define WAS_PROXIED (0)
#endif

	if (!WAS_PROXIED) {
		/*
		 *	RFC 5176 Section 3.3.  If we have a CoA-Request
		 *	with Service-Type = Authorize-Only, it MUST
		 *	have a State attribute in it.
		 */
		vp = fr_pair_find_by_num(request->packet->vps, PW_SERVICE_TYPE, 0, TAG_ANY);
		if (request->packet->code == PW_CODE_COA_REQUEST) {
			if (vp && (vp->vp_integer == PW_AUTHORIZE_ONLY)) {
				vp = fr_pair_find_by_num(request->packet->vps, PW_STATE, 0, TAG_ANY);
				if (!vp || (vp->vp_length == 0)) {
					REDEBUG("CoA-Request with Service-Type = Authorize-Only MUST contain a State attribute");
					request->reply->code = PW_CODE_COA_NAK;
					return RLM_MODULE_FAIL;
				}
			}
		} else if (vp) {
			/*
			 *	RFC 5176, Section 3.2.
			 */
			REDEBUG("Disconnect-Request MUST NOT contain a Service-Type attribute");
			request->reply->code = PW_CODE_DISCONNECT_NAK;
			return RLM_MODULE_FAIL;
		}

		rcode = process_recv_coa(0, request);
		switch (rcode) {
		case RLM_MODULE_FAIL:
		case RLM_MODULE_INVALID:
		case RLM_MODULE_REJECT:
		case RLM_MODULE_USERLOCK:
		default:
			request->reply->code = nak;
			break;

		case RLM_MODULE_HANDLED:
			return rcode;

		case RLM_MODULE_NOOP:
		case RLM_MODULE_NOTFOUND:
		case RLM_MODULE_OK:
		case RLM_MODULE_UPDATED:
			proxy_status = do_proxy(request);
			if (proxy_status == 1) return RLM_MODULE_OK;

			if (proxy_status < 0) {
				request->reply->code = nak;
			} else {
				request->reply->code = ack;
			}
			break;
		}

	}

#ifdef WITH_PROXY
	else if (request->proxy_reply) {
		/*
		 *	Start the reply code with the proxy reply
		 *	code.
		 */
		request->reply->code = request->proxy_reply->code;
	}
#endif

	/*
	 *	Copy State from the request to the reply.
	 *	See RFC 5176 Section 3.3.
	 */
	vp = fr_pair_list_copy_by_num(request->reply, request->packet->vps, PW_STATE, 0, TAG_ANY);
	if (vp) fr_pair_add(&request->reply->vps, vp);

	/*
	 *	We may want to over-ride the reply.
	 */
	if (request->reply->code) {
		rcode = process_send_coa(0, request);
		switch (rcode) {
			/*
			 *	We need to send CoA-NAK back if Service-Type
			 *	is Authorize-Only.  Rely on the user's policy
			 *	to do that.  We're not a real NAS, so this
			 *	restriction doesn't (ahem) apply to us.
			 */
		case RLM_MODULE_FAIL:
		case RLM_MODULE_INVALID:
		case RLM_MODULE_REJECT:
		case RLM_MODULE_USERLOCK:
		default:
			/*
			 *	Over-ride an ACK with a NAK
			 */
			request->reply->code = nak;
			break;

		case RLM_MODULE_HANDLED:
			return rcode;

		case RLM_MODULE_NOOP:
		case RLM_MODULE_NOTFOUND:
		case RLM_MODULE_OK:
		case RLM_MODULE_UPDATED:
			/*
			 *	Do NOT over-ride a previously set value.
			 *	Otherwise an "ok" here will re-write a
			 *	NAK to an ACK.
			 */
			if (request->reply->code == 0) {
				request->reply->code = ack;
			}
			break;
		}
	}

	return RLM_MODULE_OK;
}


/*
 *	Check if an incoming request is "ok"
 *
 *	It takes packets, not requests.  It sees if the packet looks
 *	OK.  If so, it does a number of sanity checks on it.
  */
static int coa_socket_recv(rad_listen_t *listener)
{
	ssize_t		rcode;
	int		code;
	uint16_t	src_port;
	RADIUS_PACKET	*packet;
	RAD_REQUEST_FUNP fun = NULL;
	RADCLIENT	*client = NULL;
	fr_ipaddr_t	src_ipaddr;
	TALLOC_CTX	*ctx;

	rcode = rad_recv_header(listener->fd, &src_ipaddr, &src_port, &code);
	if (rcode < 0) return 0;

	if (rcode < 20) {	/* RADIUS_HDR_LEN */
		if (DEBUG_ENABLED) ERROR("Receive - %s", fr_strerror());
		FR_STATS_INC(coa, total_malformed_requests);
		return 0;
	}

	if ((client = client_listener_find(listener,
					   &src_ipaddr, src_port)) == NULL) {
		rad_recv_discard(listener->fd);
		FR_STATS_INC(coa, total_requests);
		FR_STATS_INC(coa, total_invalid_requests);
		return 0;
	}

	/*
	 *	Some sanity checks, based on the packet code.
	 */
	switch (code) {
	case PW_CODE_COA_REQUEST:
		FR_STATS_INC(coa, total_requests);
		fun = rad_coa_recv;
		break;

	case PW_CODE_DISCONNECT_REQUEST:
		FR_STATS_INC(dsc, total_requests);
		fun = rad_coa_recv;
		break;

	default:
		rad_recv_discard(listener->fd);
		FR_STATS_INC(coa, total_unknown_types);
		DEBUG("Invalid packet code %d sent to coa port from client %s port %d : IGNORED",
		      code, client->shortname, src_port);
		return 0;
	} /* switch over packet types */

	ctx = talloc_pool(NULL, main_config.talloc_pool_size);
	if (!ctx) {
		rad_recv_discard(listener->fd);
		FR_STATS_INC(coa, total_packets_dropped);
		return 0;
	}
	talloc_set_name_const(ctx, "coa_socket_recv_pool");

	/*
	 *	Now that we've sanity checked everything, receive the
	 *	packet.
	 */
	packet = rad_recv(ctx, listener->fd, RAD_RECV_FLAG_NONE);
	if (!packet) {
		FR_STATS_INC(coa, total_malformed_requests);
		if (DEBUG_ENABLED) ERROR("Receive - %s", fr_strerror());
		talloc_free(ctx);
		return 0;
	}

	if (!request_receive(ctx, listener, packet, client, fun)) {
		FR_STATS_INC(coa, total_packets_dropped);
		rad_free(&packet);
		talloc_free(ctx);
		return 0;
	}

	return 1;
}
#endif

#ifdef WITH_PROXY
#ifdef WITH_STATS
/*
 *	Update proxy stats.
 *
 *	Called from the main thread for everything except "total_requests".
 */
void proxy_stats(rad_listen_t *listener, home_server_t *home, int code, size_t offset, time_t when)
{
	bool last_packet = when && (offset == offsetof(fr_stats_t, total_responses));
	size_t response_offset = 0;
	uint8_t *base;
	uint64_t *counter;

	/*
	 *	If the code is unknown, or the server is not built
	 *	with the feature, it's an unknown type.
	 */
	switch (code) {
#ifdef WITH_ACCOUNTING
	case PW_CODE_ACCOUNTING_RESPONSE:
		base = (uint8_t *) &proxy_acct_stats;
		break;
#endif

#ifdef WITH_COA
	case PW_CODE_COA_ACK:
	case PW_CODE_COA_NAK:
	case PW_CODE_DISCONNECT_ACK:
	case PW_CODE_DISCONNECT_NAK:
		base = (uint8_t *) &proxy_coa_stats;
		break;
#endif

	case PW_CODE_ACCESS_ACCEPT:
		base = (uint8_t *) &proxy_auth_stats;
		response_offset = offsetof(fr_stats_t, total_access_accepts);
		break;

	case PW_CODE_ACCESS_REJECT:		
		base = (uint8_t *) &proxy_auth_stats;
		response_offset = offsetof(fr_stats_t, total_access_rejects);
		break;

	case PW_CODE_ACCESS_CHALLENGE:
		base = (uint8_t *) &proxy_auth_stats;
		response_offset = offsetof(fr_stats_t, total_access_challenges);
		break;

	default:
		base = (uint8_t *) &proxy_auth_stats;
		offset = offsetof(fr_stats_t, total_unknown_types);
		break;
	}

	/*
	 *	Update the global counters.
	 */
	counter = (uint64_t *) (base + offset);
	(*counter)++;

	if (response_offset) {
		counter =  (uint64_t *) (base + response_offset);
		(*counter)++;
	}

	if (!listener) goto check_home;

	if (listener->parent) listener = listener->parent;

	/*
	 *	Update the listen counters
	 */
	base = (uint8_t *) &listener->stats;
	counter = (uint64_t *) (base + offset);
	(*counter)++;

	if (response_offset) {
		counter = (uint64_t *) (base + response_offset);
		(*counter)++;
	}

	/*
	 *	Listener last_packet was already updated
	 */

	if (!home) {
		listen_socket_t *sock = listener->data;

		home = sock->home;
	}

check_home:
	if (home) {
		base = (uint8_t *) &home->stats;
		counter = (uint64_t *) (base + offset);
		(*counter)++;

		if (response_offset) {
			counter = (uint64_t *) (base + response_offset);
			(*counter)++;
		}

		if (last_packet) {
			home->stats.last_packet = when;
		}
	}
}
#endif

uint32_t proxy_state_hash(uint32_t seed[static 2], fr_ipaddr_t const *home_ip, int home_port)
{
	uint32_t hash;

	hash = seed[0];
	switch (home_ip->af) {
	case AF_INET:
		hash = fr_hash_update(&home_ip->ipaddr.ip4addr.s_addr, sizeof(home_ip->ipaddr.ip4addr.s_addr), hash);
		break;

	case AF_INET6:
		hash = fr_hash_update(&home_ip->ipaddr.ip6addr.s6_addr, sizeof(home_ip->ipaddr.ip6addr.s6_addr), hash);
		break;

	default:
		return hash;
	}

	hash = fr_hash_update(&home_port, sizeof(home_port), hash);
	return fr_hash_update(&seed[1], sizeof(seed[1]), hash);
}

/*
 *	See if we have a matching Proxy-State
 */
bool proxy_state_hash_check(rad_listen_t *listener, RADIUS_PACKET *packet)
{
	bool found = false;
	uint8_t id;
	uint8_t const *attr, *end;

	attr = packet->data + 20; /* RADIUS_HDR_LEN */
	end = packet->data + packet->data_len;

#ifdef WITH_RADIUSV11
	if (packet->radiusv11) {
		id = packet->data[4 + 3];
	} else
#endif
		id = packet->data[1];

	while (attr < end) {
		/*
		 *	Paranoia, just in case.
		 */
		if ((size_t) (end - attr) < 2) break;
		if (attr[1] < 2) break;

		if ((attr[0] == PW_PROXY_STATE) &&
		    (attr[1] == 2 + 1 + sizeof(uint32_t)) &&
		    (attr[2] == id)) {
			uint32_t hash;

			hash = proxy_state_hash(listener->proxy_state_random,
						&packet->src_ipaddr, packet->src_port);

			if (memcmp(&hash, attr + 3, sizeof(hash)) == 0) {
				found = true;
				break;
			}
		}

		attr += attr[1];
	}

	packet->filter_proxy_state = found;
	return found;
}

/*
 *	Receive packets from a proxy socket.
 */
static int proxy_socket_recv(rad_listen_t *listener)
{
	RADIUS_PACKET	*packet;
	bool found;
#ifdef WITH_TCP
	listen_socket_t *sock;
#endif
	char		buffer[128];

	/*
	 *	We don't drop packets here due to `require_message_authenticator`.
	 *
	 *	While doing that would be useful for DoS issues, it also means that the server can't complain
	 *	about missing Message-Authenticator.
	 */
	packet = rad_recv(NULL, listener->fd, RAD_RECV_FLAG_NONE);
	if (!packet) {
		if (DEBUG_ENABLED) ERROR("Receive - %s", fr_strerror());
		return 0;
	}

	found = proxy_state_hash_check(listener, packet);
	if (!found && listener->filter_proxy_state) {
		ERROR("Invalid response fails Proxy-State filter for packet code %d sent to a proxy port "
		      "from home server %s port %d - ID %d : IGNORED",
		      packet->code,
		      ip_ntoh(&packet->src_ipaddr, buffer, sizeof(buffer)),
		      packet->src_port, packet->id);
		FR_PROXY_STATS_INC(listener, NULL, total_no_records, 0);
		rad_free(&packet);
		return 0;
	}

	switch (packet->code) {
	case PW_CODE_ACCESS_ACCEPT:
	case PW_CODE_ACCESS_CHALLENGE:
	case PW_CODE_ACCESS_REJECT:
	case PW_CODE_PROTOCOL_ERROR:
		break;

#ifdef WITH_ACCOUNTING
	case PW_CODE_ACCOUNTING_RESPONSE:
		break;
#endif

#ifdef WITH_COA
	case PW_CODE_DISCONNECT_ACK:
	case PW_CODE_DISCONNECT_NAK:
	case PW_CODE_COA_ACK:
	case PW_CODE_COA_NAK:
		break;
#endif

	default:
		/*
		 *	FIXME: Update MIB for packet types?
		 */
		ERROR("Invalid packet code %d sent to a proxy port "
		       "from home server %s port %d - ID %d : IGNORED",
		       packet->code,
		       ip_ntoh(&packet->src_ipaddr, buffer, sizeof(buffer)),
		       packet->src_port, packet->id);
		FR_PROXY_STATS_INC(listener, NULL, total_unknown_types, 0);
		rad_free(&packet);
		return 0;
	}

#ifdef WITH_TCP
	sock = listener->data;
	packet->proto = sock->proto;
#endif

	if (!request_proxy_reply(listener, packet)) {
		/*
		 *	That function updates its own stats
		 */
		rad_free(&packet);
		return 0;
	}

	return 1;
}

#endif

#ifdef WITH_TLS
#define TLS_UNUSED
#else
#define TLS_UNUSED UNUSED
#endif

static int client_socket_encode(TLS_UNUSED rad_listen_t *listener, REQUEST *request)
{
#ifdef WITH_TLS
	/*
	 *	Don't encode fake packets.
	 */
	listen_socket_t *sock = listener->data;
	if (sock->state == LISTEN_TLS_CHECKING) return 0;

#ifdef WITH_RADIUSV11
	request->reply->radiusv11 = sock->radiusv11;
#endif

#endif

	if (!request->reply->code) return 0;

	if (request->reply->data) return 0; /* already encoded */

	if (rad_encode(request->reply, request->packet, request->client->secret) < 0) {
		RERROR("Failed encoding packet: %s", fr_strerror());

		return -1;
	}

	if (request->reply->data_len > (MAX_PACKET_LEN - 100)) {
		RWDEBUG("Packet is large, and possibly truncated - %zd vs max %d",
		      request->reply->data_len, MAX_PACKET_LEN);
	}

	if (rad_sign(request->reply, request->packet, request->client->secret) < 0) {
		RERROR("Failed signing packet: %s", fr_strerror());

		return -1;
	}

	return 0;
}


static int client_socket_decode(UNUSED rad_listen_t *listener, REQUEST *request)
{
#ifdef WITH_TLS
	listen_socket_t *sock = request->listener->data;

#ifdef WITH_RADIUSV11
	request->packet->radiusv11 = sock->radiusv11;
#endif
#endif

	if (rad_verify(request->packet, NULL,
		       request->client->secret) < 0) {
		return -1;
	}

#ifdef WITH_TLS
	/*
	 *	FIXME: Add the rest of the TLS parameters, too?  But
	 *	how do we separate EAP-TLS parameters from RADIUS/TLS
	 *	parameters?
	 */
	if (sock->ssn && sock->ssn->ssl) {
#ifdef PSK_MAX_IDENTITY_LEN
		const char *identity = SSL_get_psk_identity(sock->ssn->ssl);
		if (identity) {
			RDEBUG("Retrieved psk identity: %s", identity);
			pair_make_request("TLS-PSK-Identity", identity, T_OP_SET);
		}
#endif
	}
#endif

	return rad_decode(request->packet, NULL,
			  request->client->secret);
}

#ifdef WITH_PROXY
#ifdef WITH_RADIUSV11
#define RADIUSV11_UNUSED
#else
#define RADIUSV11_UNUSED UNUSED
#endif

static int proxy_socket_encode(RADIUSV11_UNUSED rad_listen_t *listener, REQUEST *request)
{
#ifdef HOMESERVER_VIOLATES_RFC
	bool		tls;
#endif
#ifdef WITH_RADIUSV11
	listen_socket_t *sock = listener->data;

	request->proxy->radiusv11 = sock->radiusv11;
#endif

#ifdef HOMESERVER_VIOLATES_RFC
	tls = request->packet->tls;
	if (request->home_server->no_auto_ma) request->proxy->tls = true;
#endif
	if (rad_encode(request->proxy, NULL, request->home_server->secret) < 0) {
		RERROR("Failed encoding proxied packet: %s", fr_strerror());

		return -1;
	}
#ifdef HOMESERVER_VIOLATES_RFC
	request->proxy->tls = tls;
#endif

	if (request->proxy->data_len > (MAX_PACKET_LEN - 100)) {
		RWDEBUG("Packet is large, and possibly truncated - %zd vs max %d",
		      request->proxy->data_len, MAX_PACKET_LEN);
	}

	if (rad_sign(request->proxy, NULL, request->home_server->secret) < 0) {
		RERROR("Failed signing proxied packet: %s", fr_strerror());

		return -1;
	}

	return 0;
}


static int proxy_socket_decode(RADIUSV11_UNUSED rad_listen_t *listener, REQUEST *request)
{
#ifdef WITH_RADIUSV11
	listen_socket_t *sock = listener->data;

	request->proxy_reply->radiusv11 = sock->radiusv11;
#endif

	/*
	 *	rad_verify is run in event.c, received_proxy_response()
	 */

	return rad_decode(request->proxy_reply, request->proxy,
			   request->home_server->secret);
}
#endif

#include "command.c"

/*
 *	Temporarily NOT const!
 */
fr_protocol_t master_listen[RAD_LISTEN_MAX] = {
#ifdef WITH_STATS
	{ RLM_MODULE_INIT, "status", sizeof(listen_socket_t), NULL,
	  common_socket_parse, common_socket_free,
	  stats_socket_recv, common_socket_send,
	  common_socket_print, client_socket_encode, client_socket_decode },
#else
	/*
	 *	This always gets defined.
	 */
	{ RLM_MODULE_INIT, "status", 0, NULL,
	  NULL, NULL, NULL, NULL, NULL, NULL, NULL},	/* RAD_LISTEN_NONE */
#endif

#ifdef WITH_PROXY
	/* proxying */
	{ RLM_MODULE_INIT, "proxy", sizeof(listen_socket_t), NULL,
	  common_socket_parse, common_socket_free,
	  proxy_socket_recv, proxy_socket_send,
	  common_socket_print, proxy_socket_encode, proxy_socket_decode },
#else
	{ 0, "proxy", 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL },
#endif

	/* authentication */
	{ RLM_MODULE_INIT, "auth", sizeof(listen_socket_t), NULL,
	  common_socket_parse, common_socket_free,
	  auth_socket_recv, common_socket_send,
	  common_socket_print, client_socket_encode, client_socket_decode },

#ifdef WITH_ACCOUNTING
	/* accounting */
	{ RLM_MODULE_INIT, "acct", sizeof(listen_socket_t), NULL,
	  common_socket_parse, common_socket_free,
	  acct_socket_recv, common_socket_send,
	  common_socket_print, client_socket_encode, client_socket_decode},
#else
	{ 0, "acct", 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL },
#endif

#ifdef WITH_DETAIL
	/* detail */
	{ RLM_MODULE_INIT, "detail", sizeof(listen_detail_t), NULL,
	  detail_parse, detail_free,
	  detail_recv, detail_send,
	  detail_print, detail_encode, detail_decode },
#endif

	/* vlan query protocol */
	{ 0, "vmps", 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL },

	/* dhcp query protocol */
	{ 0, "dhcp", 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL },

#ifdef WITH_COMMAND_SOCKET
	/* TCP command socket */
	{ RLM_MODULE_INIT, "control", sizeof(fr_command_socket_t), NULL,
	  command_socket_parse, command_socket_free,
	  command_domain_accept, command_domain_send,
	  command_socket_print, command_socket_encode, command_socket_decode },
#else
	{ 0, "command", 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL },
#endif

#ifdef WITH_COA
	/* Change of Authorization */
	{ RLM_MODULE_INIT, "coa", sizeof(listen_socket_t), NULL,
	  common_socket_parse, NULL,
	  coa_socket_recv, common_socket_send,
	  common_socket_print, client_socket_encode, client_socket_decode },
#else
	{ 0, "coa", 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL },
#endif

};



/*
 *	Binds a listener to a socket.
 */
static int listen_bind(rad_listen_t *this)
{
	int rcode;
	struct sockaddr_storage salocal;
	socklen_t	salen;
	listen_socket_t *sock = this->data;
#ifndef WITH_TCP
#define proto_for_port "udp"
#define sock_type SOCK_DGRAM
#else
	char const *proto_for_port = "udp";
	int sock_type = SOCK_DGRAM;

	if (sock->proto == IPPROTO_TCP) {
#ifdef WITH_VMPS
		if (this->type == RAD_LISTEN_VQP) {
			ERROR("VQP does not support TCP transport");
			return -1;
		}
#endif

		proto_for_port = "tcp";
		sock_type = SOCK_STREAM;
	}
#endif

	/*
	 *	If the port is zero, then it means the appropriate
	 *	thing from /etc/services.
	 */
	if (sock->my_port == 0) {
		struct servent	*svp;

		switch (this->type) {
		case RAD_LISTEN_AUTH:
			svp = getservbyname ("radius", proto_for_port);
			if (svp != NULL) {
				sock->my_port = ntohs(svp->s_port);
			} else {
				sock->my_port = PW_AUTH_UDP_PORT;
			}
			break;

#ifdef WITH_ACCOUNTING
		case RAD_LISTEN_ACCT:
			svp = getservbyname ("radacct", proto_for_port);
			if (svp != NULL) {
				sock->my_port = ntohs(svp->s_port);
			} else {
				sock->my_port = PW_ACCT_UDP_PORT;
			}
			break;
#endif

#ifdef WITH_PROXY
		case RAD_LISTEN_PROXY:
			/* leave it at zero */
			break;
#endif

#ifdef WITH_VMPS
		case RAD_LISTEN_VQP:
			sock->my_port = 1589;
			break;
#endif

#ifdef WITH_COMMAND_SOCKET
		case RAD_LISTEN_COMMAND:
			sock->my_port = PW_RADMIN_PORT;
			break;
#endif

#ifdef WITH_COA
		case RAD_LISTEN_COA:
			svp = getservbyname ("radius-dynauth", "udp");
			if (svp != NULL) {
				sock->my_port = ntohs(svp->s_port);
			} else {
				sock->my_port = PW_COA_UDP_PORT;
			}
			break;
#endif

#ifdef WITH_DHCP
		case RAD_LISTEN_DHCP:
			svp = getservbyname ("bootps", "udp");
			if (svp != NULL) {
				sock->my_port = ntohs(svp->s_port);
			} else {
				sock->my_port = 67;
			}
			break;
#endif

		default:
			WARN("Internal sanity check failed in binding to socket.  Ignoring problem");
			return -1;
		}
	}

	/*
	 *	Don't open sockets if we're checking the config.
	 */
	if (check_config) return 0;

	/*
	 *	Copy fr_socket() here, as we may need to bind to a device.
	 */
	this->fd = socket(sock->my_ipaddr.af, sock_type, 0);
	if (this->fd < 0) {
		char buffer[256];

		this->print(this, buffer, sizeof(buffer));

		ERROR("Failed opening %s: %s", buffer, fr_syserror(errno));
		return -1;
	}

#ifdef FD_CLOEXEC
	/*
	 *	We don't want child processes inheriting these
	 *	file descriptors.
	 */
	rcode = fcntl(this->fd, F_GETFD);
	if (rcode >= 0) {
		if (fcntl(this->fd, F_SETFD, rcode | FD_CLOEXEC) < 0) {
			ERROR("Failed setting close on exec: %s", fr_syserror(errno));
			return -1;
		}
	}
#endif

	/*
	 *	Bind to a device BEFORE touching IP addresses.
	 */
	if (sock->interface) {
#ifdef SO_BINDTODEVICE
		/*
		 *	Linux: Bind to an interface by name.
		 */
		struct ifreq ifreq;

		memset(&ifreq, 0, sizeof(ifreq));
		strlcpy(ifreq.ifr_name, sock->interface, sizeof(ifreq.ifr_name));

		rad_suid_up();
		rcode = setsockopt(this->fd, SOL_SOCKET, SO_BINDTODEVICE,
				   (char *)&ifreq, sizeof(ifreq));
		rad_suid_down();
		if (rcode < 0) {
			ERROR("Failed binding to interface %s: %s",
			      sock->interface, fr_syserror(errno));
			return -1;
		}
#else

		/*
		 *	If we don't bind to an interface by name, we usually bind to it by index.
		 */
		int idx = if_nametoindex(sock->interface);

		if (idx == 0) {			
			ERROR("Failed finding interface %s: %s",
			      sock->interface, fr_syserror(errno));
			return -1;
		}

#ifdef IP_BOUND_IF
		/*
		 *	OSX / ?BSD / Solaris: bind to interface by index for IPv4
		 */
		else if (sock->my_ipaddr.af == AF_INET) {
			rad_suid_up();
			rcode = setsockopt(this->fd, IPPROTO_IP, IP_BOUND_IF, &idx, sizeof(idx));
			rad_suid_down();
			if (rcode < 0) {
				ERROR("Failed binding to interface %s: %s",
				      sock->interface, fr_syserror(errno));
				return -1;
			}
		}
#endif

#ifdef IPV6_BOUND_IF
		/*
		 *	OSX / ?BSD / Solaris: bind to interface by index for IPv6
		 */
		else if (sock->my_ipaddr.af == AF_INET6) {
			rad_suid_up();
			rcode = setsockopt(this->fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, sizeof(idx));
			rad_suid_down();
			if (rcode < 0) {
				ERROR("Failed binding to interface %s: %s",
				      sock->interface, fr_syserror(errno));
				return -1;
			}
		}
#endif

#ifdef HAVE_STRUCT_SOCKADDR_IN6
#ifdef HAVE_NET_IF_H
		/*
		 *	Otherwise generic IPv6: set the scope to the
		 *	interface, and hope that all of the read/write
		 *	routines respect that.
		 */
		else if (sock->my_ipaddr.af == AF_INET6) {
			if (sock->my_ipaddr.scope == 0) {
				sock->my_ipaddr.scope = idx;
			} /* else scope was already defined */
		} else
#endif
#endif

		/*
		 *	IPv4, or no socket options to bind to interface.
		 */
		{
			ERROR("Failed binding to interface %s: \"bind to device\" is unsupported", sock->interface);
			return -1;
		}
#endif	/* SO_BINDTODEVICE */
	}

#ifdef WITH_TCP
	if (sock->proto == IPPROTO_TCP) {
		int on = 1;

		if (setsockopt(this->fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) < 0) {
			ERROR("Failed to reuse address: %s", fr_syserror(errno));
			return -1;
		}
	}
#endif

#if defined(WITH_TCP) && defined(WITH_UDPFROMTO)
	else			/* UDP sockets get UDPfromto */
#endif

#ifdef WITH_UDPFROMTO
	/*
	 *	Initialize udpfromto for all sockets.
	 */
	if (udpfromto_init(this->fd) != 0) {
		ERROR("Failed initializing udpfromto: %s",
		       fr_syserror(errno));
		return -1;
	}
#endif

	/*
	 *	Set up sockaddr stuff.
	 */
	if (!fr_ipaddr2sockaddr(&sock->my_ipaddr, sock->my_port, &salocal, &salen)) {
		return -1;
	}

#ifdef HAVE_STRUCT_SOCKADDR_IN6
	if (sock->my_ipaddr.af == AF_INET6) {
		/*
		 *	Listening on '::' does NOT get you IPv4 to
		 *	IPv6 mapping.  You've got to listen on an IPv4
		 *	address, too.  This makes the rest of the server
		 *	design a little simpler.
		 */
#ifdef IPV6_V6ONLY

		if (IN6_IS_ADDR_UNSPECIFIED(&sock->my_ipaddr.ipaddr.ip6addr)) {
			int on = 1;

			if (setsockopt(this->fd, IPPROTO_IPV6, IPV6_V6ONLY,
				       (char *)&on, sizeof(on)) < 0) {
				ERROR("Failed setting socket to IPv6 "
				       "only: %s", fr_syserror(errno));				
				return -1;
			}
		}
#endif /* IPV6_V6ONLY */
	}
#endif /* HAVE_STRUCT_SOCKADDR_IN6 */

	if (sock->my_ipaddr.af == AF_INET) {
#if (defined(IP_MTU_DISCOVER) && defined(IP_PMTUDISC_DONT)) || defined(IP_DONTFRAG)
		int flag;
#endif

#if defined(IP_MTU_DISCOVER) && defined(IP_PMTUDISC_DONT)

		/*
		 *	Disable PMTU discovery.  On Linux, this
		 *	also makes sure that the "don't fragment"
		 *	flag is zero.
		 */
		flag = IP_PMTUDISC_DONT;
		if (setsockopt(this->fd, IPPROTO_IP, IP_MTU_DISCOVER,
			       &flag, sizeof(flag)) < 0) {
			ERROR("Failed disabling PMTU discovery: %s",
			       fr_syserror(errno));
			return -1;
		}
#endif

#if defined(IP_DONTFRAG)
		/*
		 *	Ensure that the "don't fragment" flag is zero.
		 */
		flag = 0;
		if (setsockopt(this->fd, IPPROTO_IP, IP_DONTFRAG,
			       &flag, sizeof(flag)) < 0) {
			ERROR("Failed setting don't fragment flag: %s",
			       fr_syserror(errno));
			return -1;
		}
#endif
	}

#ifdef WITH_DHCP
#ifdef SO_BROADCAST
	if (sock->broadcast) {
		int on = 1;

		if (setsockopt(this->fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on)) < 0) {
			ERROR("Can't set broadcast option: %s",
			       fr_syserror(errno));
			return -1;
		}
	}
#endif
#endif

#ifdef SO_RCVBUF
	if (sock->recv_buff > 0) {
		int opt;

		opt = sock->recv_buff;
		if (setsockopt(this->fd, SOL_SOCKET, SO_RCVBUF, &opt, sizeof(int)) < 0) {
			WARN("Failed setting 'recv_buf': %s", fr_syserror(errno));
		}
	}
#endif

	/*
	 *	May be binding to priviledged ports.
	 */
	if (sock->my_port != 0) {
		rad_suid_up();
		rcode = bind(this->fd, (struct sockaddr *) &salocal, salen);
		rad_suid_down();
		if (rcode < 0) {
			char buffer[256];

			this->print(this, buffer, sizeof(buffer));
			ERROR("Failed binding to %s: %s\n",
			       buffer, fr_syserror(errno));
			return -1;
		}

		/*
		 *	FreeBSD jail issues.  We bind to 0.0.0.0, but the
		 *	kernel instead binds us to a 1.2.3.4.  If this
		 *	happens, notice, and remember our real IP.
		 */
		{
			struct sockaddr_storage	src;
			socklen_t		sizeof_src = sizeof(src);

			memset(&src, 0, sizeof_src);
			if (getsockname(this->fd, (struct sockaddr *) &src,
					&sizeof_src) < 0) {
				ERROR("Failed getting socket name: %s",
				       fr_syserror(errno));
				return -1;
			}

			if (!fr_sockaddr2ipaddr(&src, sizeof_src,
						&sock->my_ipaddr, &sock->my_port)) {
				ERROR("Socket has unsupported address family");
				return -1;
			}
		}
	}

#ifdef WITH_TCP
	if (sock->proto == IPPROTO_TCP) {
		/*
		 *	If we dedicate a worker thread to each socket, then the socket is blocking.
		 *
		 *	Otherwise, all input TCP sockets are non-blocking.
		 */
		if (fr_nonblock(this->fd) < 0) {
			ERROR("Failed setting non-blocking on socket: %s",
			      fr_syserror(errno));
			return -1;
		}

		/*
		 *	Allow a backlog of 8 listeners, but only for incoming interfaces.
		 */
#ifdef WITH_PROXY
		if (this->type != RAD_LISTEN_PROXY)
#endif
		if (listen(this->fd, sock->backlog) < 0) {
			ERROR("Failed in listen(): %s", fr_syserror(errno));
			return -1;
		}

		this->listen = true;
	}
#endif

	/*
	 *	Mostly for proxy sockets.
	 */
	sock->other_ipaddr.af = sock->my_ipaddr.af;

	if (this->type == RAD_LISTEN_PROXY) {
		this->proxy_state_random[0] = fr_rand();
		this->proxy_state_random[1] = fr_rand();
	}

/*
 *	Don't screw up other people.
 */
#undef proto_for_port
#undef sock_type

	return 0;
}


static int _listener_free(rad_listen_t *this)
{
#ifdef WITH_TCP
	listen_socket_t *sock;
#endif

	/*
	 *	Other code may have eaten the FD.
	 */
	if (this->fd >= 0) close(this->fd);

	if (master_listen[this->type].free) {
		master_listen[this->type].free(this);
	}

	/*
	 *	No TCP means no TLS, either.  So we skip all of the
	 *	TCP / TLS stuff if it's not in the build.
	 */
#ifdef WITH_TCP
	/*
	 *	Some sockets can't use TCP, in which case we just return immediately.
	 */
	switch (this->type) {
	case RAD_LISTEN_DETAIL:
	case RAD_LISTEN_VQP:
	case RAD_LISTEN_DHCP:
	case RAD_LISTEN_MAX:
		return 0;

	case RAD_LISTEN_COMMAND:
		/*
		 *	Some command sockets are Unix sockets, we
		 *	don't do anything else for them.
		 */
		if (((fr_command_socket_t *) this->data)->magic != COMMAND_SOCKET_MAGIC) {
			return 0;
		}
		break;

	default:
		break;
	}

	/*
	 *	UDP sockets aren't connected, and aren't put into any
	 *	parent tree.
	 */
	sock = this->data;
	if (sock->proto == IPPROTO_UDP) return 0;

	/*
	 *	The event list holds a pointer to sock->ev, and tcp_socket_timer()
	 *	holds a pointer to this listener.  Proxy listeners are children of
	 *	proxy_ctx, and radius_event_free() frees proxy_ctx before it frees the
	 *	event list.  A timer still in the event list would then point at freed
	 *	memory.  Delete the timer here, so that it never outlives the listener.
	 */
	if (sock->ev && (this->type != RAD_LISTEN_COMMAND)) {
		fr_event_delete(radius_event_list_corral(EVENT_CORRAL_MAIN), &sock->ev);
	}

	/*
	 *	Remove the child from the parent tree.
	 */
	if (this->parent) {
		rbtree_deletebydata(this->parent->children, this);
		this->parent = NULL;
	}

	/*
	 *	Delete / close all of the children, too!
	 */
	if (this->children) {
		rbtree_walk(this->children, RBTREE_DELETE_ORDER, listener_unlink, this);
		rbtree_free(this->children);
		this->children = NULL;
	}

#ifdef WITH_TLS
	/*
	 *	Note that we do NOT free this->tls, as the
	 *	pointer is parented by its CONF_SECTION.  It
	 *	may be used by multiple listeners.
	 */
	if (this->tls) {
		rad_assert(talloc_parent(sock) == this);
		rad_assert(sock->ev == NULL);

		rad_assert(!sock->ssn || (talloc_parent(sock->ssn) == sock));
		rad_assert(!sock->request || (talloc_parent(sock->request) == sock));

		if (sock->home && sock->home->listeners) (void) rbtree_deletebydata(sock->home->listeners, this);
	}
#endif	/* WITH_TLS */

#ifdef HAVE_PTHREAD_H
	/*
	 *	The mutex is only ever allocated for TLS (incoming)
	 *	or proxy sockets; both keep it in a listen_socket_t.
	 *	Guard on the type so a command socket (whose "data"
	 *	is NOT a listen_socket_t) is never treated as one.
	 */
	{
		bool has_mutex = (this->type == RAD_LISTEN_PROXY);

#ifdef WITH_TLS
		if (this->tls) has_mutex = true;
#endif

		if (has_mutex && sock->mutex) pthread_mutex_destroy(sock->mutex);
	}
#endif	/* HAVE_PTHREAD_H */
#endif	/* WITH_TCP */

	return 0;
}


/*
 *	Allocate & initialize a new listener.
 */
static rad_listen_t *listen_alloc(TALLOC_CTX *ctx, RAD_LISTEN_TYPE type)
{
	rad_listen_t *this;

	this = talloc_zero(ctx, rad_listen_t);

	this->fd = -1;
	this->type = type;
	this->recv = master_listen[this->type].recv;
	this->send = master_listen[this->type].send;
	this->print = master_listen[this->type].print;

	if (type != RAD_LISTEN_PROXY) {
		this->encode = master_listen[this->type].encode;
		this->decode = master_listen[this->type].decode;
	} else {
		this->send = NULL; /* proxy packets shouldn't call this! */
		this->proxy_send = master_listen[this->type].send;
		this->proxy_encode = master_listen[this->type].encode;
		this->proxy_decode = master_listen[this->type].decode;
	}

	talloc_set_destructor(this, _listener_free);

	this->data = talloc_zero_array(this, uint8_t, master_listen[this->type].inst_size);

	return this;
}

#ifdef WITH_PROXY

/*
 *	We tried opening a connection to a home server, and failed.
 */
static void proxy_failed_open(home_server_t *home, time_t now)
{
	home->last_failed_open = now;

#ifdef WITH_TCP
	if (home->proto != IPPROTO_TCP) return;

	/*
	 *	Set the time first, so that a reader which sees the flag
	 *	always sees a valid time.
	 */
	home->tcp_failed_time = now;
	home->tcp_failed = true;

	/*
	 *	Back off exponentially, from one second up to
	 *	connect_fail_interval, with some jitter.  Also limit
	 *	the failures to a small number, as realms.c limits its
	 *	value to 86400.  And even that value is way too large.
	 */
	if (home->tcp_failed_count < 17) {
		home->tcp_failed_count++;
		home->tcp_failed_wait = 1 << (home->tcp_failed_count - 1);

		if (home->tcp_failed_wait > home->limit.connect_fail_interval) {
			home->tcp_failed_wait = home->limit.connect_fail_interval;
		}

		home->tcp_failed_wait += fr_rand() % (home->tcp_failed_wait / 4 + 1);
	}
#endif
}

#ifdef WITH_TCP
/*
 *	Finish a non-blocking connect() on a plain TCP proxy socket.
 *	Largely a clone of try_connect(), with some changes for TCP.
 *
 *	Returns -1 on failure, 1 when the socket is connected, and 2 when
 *	the connect() is still in progress.  The caller closes the socket
 *	on failure, as it does for the TLS try_connect().
 *
 *	The caller holds sock->mutex.
 */
static int tcp_try_connect(rad_listen_t *this)
{
	int error = 0;
	socklen_t len = sizeof(error);
	socklen_t salen;
	time_t now = time(NULL);
	listen_socket_t *sock = this->data;
	home_server_t *home = sock->home;
	struct sockaddr_storage ss;

	rad_assert(!sock->connected);

	/*
	 *	The connect timeout is copied from the home server by
	 *	proxy_new_listener().  A value of zero means that there is no
	 *	timeout.
	 */
	if (sock->limit.connect_timeout &&
	    ((sock->opened + sock->limit.connect_timeout) < now)) {
		ERROR("Timeout connecting to home server %s", home->log_name);
		goto failed;
	}

	/*
	 *	A failed connect() leaves its error in SO_ERROR.
	 */
	if (getsockopt(this->fd, SOL_SOCKET, SO_ERROR, (void *) &error, &len) < 0) {
		ERROR("Failed reading connect() status for home server %s: %s",
		      home->log_name, fr_syserror(errno));
		goto failed;
	}

	if (error != 0) {
		ERROR("Failed connecting to home server %s: %s", home->log_name, fr_syserror(error));
		goto failed;
	}

	if (fr_ipaddr2sockaddr(&sock->other_ipaddr, sock->other_port, &ss, &salen) < 0) {
		ERROR("Failed connecting to home server %s: %s", home->log_name, fr_strerror());
		goto failed;
	}

	/*
	 *	Calling connect() again is portable.  A connected socket
	 *	returns EISCONN, which means that the connection succeeded.
	 */
	if (connect(this->fd, (struct sockaddr *) &ss, salen) < 0) {
		switch (errno) {
		case EISCONN:
			break;

		case EINPROGRESS:
		case EALREADY:
			return 2;

		default:
			ERROR("Failed connecting to home server %s: %s", home->log_name, fr_syserror(errno));
			goto failed;
		}
	}

	sock->connected = true;
	home->tcp_failed = false;
	home_server_active_connections_increment(this);

	return 1;

failed:
	proxy_failed_open(home, now);
	return -1;
}

/*
 *	Size of sock->write_buf.  A RADIUS packet is typically 1K or
 *	less, so the buffer holds dozens of packets.
 */
#define TCP_WRITE_BUF_SIZE (65536)

/*
 *	Close a proxy socket.
 *
 *	Called with sock->mutex held, and unlocks the mutex.  We do NOT
 *	free the listener, as a request may still be using the listener.
 *	The listener is freed when all of the requests using it are done.
 *	Senders see the status and stop writing.
 */
static void proxy_tcp_close_locked(rad_listen_t *listener)
{
#ifdef HAVE_PTHREAD_H
	listen_socket_t *sock = listener->data;
#endif

	if (listener->status >= RAD_LISTEN_STATUS_EOL) {
		PTHREAD_MUTEX_UNLOCK(sock->mutex);
		return;
	}

	listener->status = RAD_LISTEN_STATUS_EOL;

	DEBUG3("Closing proxy connection");
	PTHREAD_MUTEX_UNLOCK(sock->mutex);

	/*
	 *	Tell the event handler that an FD has disappeared.
	 */
	radius_update_listener(listener);
}

/*
 *	Close a proxy socket from a caller which does not hold
 *	sock->mutex.
 */
static void proxy_tcp_close(rad_listen_t *listener)
{
#ifdef HAVE_PTHREAD_H
	listen_socket_t *sock = listener->data;
#endif

	PTHREAD_MUTEX_LOCK(sock->mutex);
	proxy_tcp_close_locked(listener);
}

/*
 *	Append a packet to sock->write_buf.  Returns false if the packet
 *	does not fit.  The caller drops the packet, and keeps the
 *	connection open.
 *
 *	Called with sock->mutex held.
 */
static bool tcp_write_append(listen_socket_t *sock, uint8_t const *data, size_t len)
{
	if (len > (TCP_WRITE_BUF_SIZE - sock->write_used)) return false;

	memcpy(sock->write_buf + sock->write_used, data, len);
	sock->write_used += len;

	return true;
}

static void tcp_write_available(fr_event_list_t *el, int fd, void *ctx);

/*
 *	Write sock->write_buf to the socket.
 *
 *	Called with sock->mutex held.  A short write or EWOULDBLOCK
 *	freezes the socket until the socket is writable.  The
 *	remaining data stays in sock->write_buf.
 */
static int CC_HINT(nonnull) tcp_socket_write(rad_listen_t *listener)
{
	ssize_t rcode;
	listen_socket_t *sock = listener->data;

	/*
	 *	It's not writable, so we don't bother writing to it.
	 */
	if (listener->blocked) return 0;

	if (!sock->write_used) return 0;

	rcode = write(listener->fd, sock->write_buf, sock->write_used);
	if (rcode < 0) {
		/*
		 *	Writing to the socket would cause it to block.
		 *	Mark it as "don't use" until it becomes writable.
		 */
		if ((errno == EWOULDBLOCK) || (errno == EAGAIN)) {
			tcp_socket_freeze(listener, tcp_write_available);
			return 0;
		}

		ERROR("Error writing to proxy socket: %s", fr_syserror(errno));
		return -1;
	}

	/*
	 *	All of the data was written.
	 */
	if ((size_t) rcode == sock->write_used) {
		sock->write_used = 0;
		return 0;
	}

	/*
	 *	Move the unwritten data to the start of the buffer, so
	 *	that the next append and write need no offset.
	 */
	sock->write_used -= rcode;
	memmove(sock->write_buf, sock->write_buf + rcode, sock->write_used);

	tcp_socket_freeze(listener, tcp_write_available);
	return 0;
}

/*
 *	The write handler.  Finishes the connect, writes the buffered
 *	data, and thaws the socket when the buffer is empty.
 */
static void tcp_write_available(UNUSED fr_event_list_t *el, UNUSED int fd, void *ctx)
{
	bool thaw;
	rad_listen_t *listener = ctx;
	listen_socket_t *sock = listener->data;

	PTHREAD_MUTEX_LOCK(sock->mutex);
	listener->blocked = false;

	if (!sock->connected) {
		int rcode;

		rcode = tcp_try_connect(listener);
		if (rcode <= 0) {
			proxy_tcp_close_locked(listener);
			return;
		}

		/*
		 *	Still connecting.  Stay frozen.
		 */
		if (rcode == 2) {
			listener->blocked = true;
			PTHREAD_MUTEX_UNLOCK(sock->mutex);
			return;
		}
	}

	if (tcp_socket_write(listener) < 0) {
		proxy_tcp_close_locked(listener);
		return;
	}

	/*
	 *	A short write has already frozen the socket, and the
	 *	data stays in the buffer.
	 */
	thaw = (sock->write_used == 0);

	/*
	 *	tcp_socket_thaw() returns early unless the socket is
	 *	blocked, and this handler cleared the flag above.
	 */
	listener->blocked = true;

	PTHREAD_MUTEX_UNLOCK(sock->mutex);

	if (thaw) tcp_socket_thaw(listener);
}

/*
 *	Size of sock->read_buf.  sock->read_buf holds one packet, and a
 *	RADIUS packet is never larger than MAX_PACKET_LEN.
 */
#define TCP_READ_BUF_SIZE (MAX_PACKET_LEN)

/*
 *	Read one packet from a proxy socket into sock->read_buf.
 *
 *	Returns the packet length when sock->read_buf holds a whole
 *	packet, 0 when more data is needed, and -1 when the caller
 *	closes the socket.  The read is in two stages.  The first
 *	stage reads the 4 byte header, which gives the packet length.
 *	The second stage reads the rest of the packet.  Because of the
 *	two stages, sock->read_buf never holds more than one packet.
 *
 *	Called with sock->mutex held.
 */
static ssize_t proxy_tcp_read(rad_listen_t *listener)
{
	int rcode;
	ssize_t len;
	size_t length;
	listen_socket_t *sock = listener->data;
	uint8_t *data = sock->read_buf;

	if (!sock->connected) {
		rcode = tcp_try_connect(listener);
		if (rcode <= 0) return rcode;

		if (rcode == 2) return 0; /* more waiting needed */
	}

	if (sock->read_used < 4) {
		len = recv(listener->fd, data + sock->read_used, 4 - sock->read_used, 0);
		if (len < 0) goto recv_error;

		/*
		 *	The home server closed the connection.
		 */
		if (len == 0) return -1;

		sock->read_used += len;
		if (sock->read_used < 4) return 0; /* read more data */
	}

	length = (data[2] << 8) | data[3];

	/*
	 *	The same limits as fr_tcp_read_packet().  A length outside
	 *	of the limits means that the stream is out of step with the
	 *	packet boundaries, so we close the socket.
	 */
	if ((length < 20 /* RADIUS_HDR_LEN */) || (length > TCP_READ_BUF_SIZE)) {
		ERROR("Discarding packet from home server %s: Invalid length %zu",
		      sock->home->log_name, length);
		return -1;
	}

	if (sock->read_used < length) {
		len = recv(listener->fd, data + sock->read_used, length - sock->read_used, 0);
		if (len < 0) goto recv_error;
		if (len == 0) return -1;

		sock->read_used += len;
		if (sock->read_used < length) return 0;
	}

	sock->read_used = 0;	/* we've now read the packet */
	return length;

recv_error:
	/*
	 *	The socket is non-blocking, so there is no data yet.
	 */
	if ((errno == EWOULDBLOCK) || (errno == EAGAIN)) return 0;

	/*
	 *	The home server reset the connection.  This is not an
	 *	error that we log.
	 */
	if ((errno != ECONNRESET) && (errno != ENOTCONN) && (errno != ETIMEDOUT)) {
		ERROR("Error reading from home server %s: %s", sock->home->log_name, fr_syserror(errno));
	}

	return -1;
}

/*
 *	Receive packets from a proxy socket.
 */
static int proxy_tcp_recv(rad_listen_t *listener)
{
	ssize_t		data_len;
	RADIUS_PACKET	*packet;
	listen_socket_t	*sock = listener->data;
	char		buffer[256];

	/*
	 *	Lock the mutex before checking listener->status.
	 *	Otherwise another thread can close the socket after the
	 *	check, but before the read.
	 */
	PTHREAD_MUTEX_LOCK(sock->mutex);
	if (listener->status != RAD_LISTEN_STATUS_KNOWN) {
		PTHREAD_MUTEX_UNLOCK(sock->mutex);
		return 0;
	}

	data_len = proxy_tcp_read(listener);
	if (data_len < 0) {
	fail:
		DEBUG("Home server %s port %d has closed connection",
		      ip_ntoh(&sock->other_ipaddr, buffer, sizeof(buffer)), sock->other_port);
		proxy_tcp_close_locked(listener);
		return 0;
	}

	if (data_len == 0) {
		PTHREAD_MUTEX_UNLOCK(sock->mutex);
		return 0;	/* not done yet */
	}

	packet = rad_alloc(sock, false);
	if (!packet) goto fail;

	/*
	 *	sock->read_buf holds only one packet.  Copy the packet out,
	 *	so that the next read can reuse sock->read_buf.
	 */
	packet->data = talloc_array(packet, uint8_t, data_len);
	if (!packet->data) {
		rad_free(&packet);
		goto fail;
	}

	memcpy(packet->data, sock->read_buf, data_len);
	packet->data_len = data_len;
	PTHREAD_MUTEX_UNLOCK(sock->mutex);

	packet->sockfd = listener->fd;
	packet->src_ipaddr = sock->other_ipaddr;
	packet->src_port = sock->other_port;
	packet->dst_ipaddr = sock->my_ipaddr;
	packet->dst_port = sock->my_port;
	packet->proto = sock->proto;

	/*
	 *	Check that the packet is well formed.  This also sets the
	 *	packet code, ID, and vector.
	 */
	if (!rad_packet_ok(packet, RAD_RECV_FLAG_NONE, NULL)) {
		ERROR("Invalid packet from %s port %d, closing socket: %s",
		      ip_ntoh(&packet->src_ipaddr, buffer, sizeof(buffer)),
		      packet->src_port, fr_strerror());
		rad_free(&packet);
		proxy_tcp_close(listener);
		return 0;
	}

	/*
	 *	FIXME: Client MIB updates?
	 */
	switch (packet->code) {
	case PW_CODE_ACCESS_ACCEPT:
	case PW_CODE_ACCESS_CHALLENGE:
	case PW_CODE_ACCESS_REJECT:
	case PW_CODE_PROTOCOL_ERROR:
		break;

#ifdef WITH_ACCOUNTING
	case PW_CODE_ACCOUNTING_RESPONSE:
		break;
#endif

	default:
		/*
		 *	FIXME: Update MIB for packet types?
		 */
		ERROR("Invalid packet code %d sent to a proxy port "
		       "from home server %s port %d - ID %d : IGNORED",
		       packet->code,
		       ip_ntoh(&packet->src_ipaddr, buffer, sizeof(buffer)),
		       packet->src_port, packet->id);
		rad_free(&packet);
		return 0;
	}

	/*
	 *	FIXME: Have it return an indication of packets that
	 *	are OK to ignore (dups, too late), versus ones that
	 *	aren't OK to ignore (unknown response, spoofed, etc.)
	 *
	 *	Close the socket on bad packets...
	 */
	if (!request_proxy_reply(listener, packet)) {
		rad_free(&packet);
		return 0;
	}

	sock->opened = sock->last_packet = time(NULL);

	return 1;
}

/*
 *	Send a packet to a home server.
 *
 *	Every packet goes into sock->write_buf first, so that a short
 *	write, and a connect() which has not finished, never leave a
 *	partial packet on the stream.  Returns 1 when the packet is
 *	buffered or written, 0 when the packet is dropped or not
 *	sent, and -1 when the socket is closed.
 */
static int proxy_tcp_send(rad_listen_t *listener, REQUEST *request)
{
	int rcode;
	listen_socket_t *sock = listener->data;

	VERIFY_REQUEST(request);

	rad_assert(request->proxy_listener == listener);
	rad_assert(listener->proxy_send == proxy_tcp_send);

	if ((listener->status != RAD_LISTEN_STATUS_INIT) &&
	    (listener->status != RAD_LISTEN_STATUS_KNOWN)) return 0;

	/*
	 *	Normal proxying calls us with the data already
	 *	encoded.  The "ping home server" code does not.  So,
	 *	if there's no packet, encode it here.
	 */
	if (!request->proxy->data) {
		request->proxy_listener->proxy_encode(request->proxy_listener, request);
	}

	rad_assert(sock->write_buf != NULL);

	PTHREAD_MUTEX_LOCK(sock->mutex);

	/*
	 *	The connect() has not finished.  Try to finish it, unless
	 *	the socket is already waiting for tcp_write_available().
	 */
	if (!sock->connected && !listener->blocked) {
		rcode = tcp_try_connect(listener);
		if (rcode <= 0) {
			proxy_tcp_close_locked(listener);
			return -1;
		}

		/*
		 *	Wait for the socket to become writable.  The
		 *	write handler finishes the connect() and then
		 *	writes the data that we buffer below.
		 */
		if (rcode == 2) tcp_socket_freeze(listener, tcp_write_available);
	}

	if (!tcp_write_append(sock, request->proxy->data, request->proxy->data_len)) {
		RATE_LIMIT(ERROR("Too much data buffered for home server %s: dropping packet",
				 request->home_server->log_name));
		PTHREAD_MUTEX_UNLOCK(sock->mutex);
		return 0;
	}

	/*
	 *	Does nothing when the socket is blocked.
	 */
	if (tcp_socket_write(listener) < 0) {
		proxy_tcp_close_locked(listener);
		return -1;
	}

	PTHREAD_MUTEX_UNLOCK(sock->mutex);

	return 1;
}
#endif	/* WITH_TCP */


/*
 *	Externally visible function for creating a new proxy LISTENER.
 *
 *	Not thread-safe, but all calls to it are protected by the
 *	proxy mutex in event.c
 */
rad_listen_t *proxy_new_listener(TALLOC_CTX *ctx, home_server_t *home)
{
	time_t now;
	rad_listen_t *this;
	listen_socket_t *sock;
	char buffer[256];

	if (!home) return NULL;

	rad_assert(home->virtual_server == NULL); /* we only open real sockets */

	if ((home->limit.max_connections > 0) &&
	    (home->limit.num_connections >= home->limit.max_connections)) {
		RATE_LIMIT(INFO("Home server %s has too many open connections (%d)",
				home->log_name, home->limit.max_connections));
		return NULL;
	}

	now = time(NULL);
	if (home->last_failed_open == now) {
		WARN("Suppressing attempt to open socket to 'down' home server");
		return NULL;
	}


#ifdef WITH_TCP
	/*
	 *	If we had TCP or TLS connection failures, then don't
	 *	open new connections until after the relevant time
	 *	period has passed.
	 */
	if (home_server_connect_blocked(home, now)) {
		RATE_LIMIT(INFO("Suppressing attempt to open new connection to home server %s, due to a previous connection failure",
				home->log_name));
		return NULL;
	}
#endif

	this = listen_alloc(ctx, RAD_LISTEN_PROXY);

	sock = this->data;
	sock->other_ipaddr = home->ipaddr;
	sock->other_port = 0;

	sock->my_ipaddr = home->src_ipaddr;
	sock->my_port = 0;
	sock->proto = home->proto;
	sock->opened = sock->last_packet = now;

	/*
	 *	Use the default proxy listener as a template for the others.
	 */
	if (sock->proto == IPPROTO_UDP) {
		if (proxy_default) {
			listen_socket_t *sock2 = proxy_default->data;

			this->filter_proxy_state = proxy_default->filter_proxy_state;
			this->cs = proxy_default->cs;

			sock->interface = sock2->interface;
			sock->recv_buff = sock2->recv_buff;
		}

		/*
		 *	A wildcard UDP socket can send to any server.  If we allocate a new listener with the
		 *	destination IP of _this_ home server, then it can't be used for other home servers.
		 *	We therefore check if the home server doesn't care about the source IP.  If so, we can
		 *	use a wildcard source IP.
		 *
		 *	This matches the default proxy listener, which also has a wildcard destination.
		 */
		if (fr_inaddr_any(&home->src_ipaddr)) {
			memset(&sock->other_ipaddr, 0, sizeof(sock->other_ipaddr));
			sock->other_ipaddr.af = home->ipaddr.af;
		}

		if (listen_bind(this) < 0) {
			listen_free(&this);
			home->last_failed_open = now;
			return NULL;
		}

		return this;
	}

	/*
	 *	For error messages.
	 */
	this->print(this, buffer, sizeof(buffer));
	this->proxy_state_random[0] = fr_rand();
	this->proxy_state_random[1] = fr_rand();

#ifdef WITH_TCP

	/*
	 *	Only TCP sockets are connected to a destination port.
	 */
	sock->other_port = home->port;
	sock->home = home;

	/*
	 *	A new proxy socket has no limits of its own: listen_alloc() zeroes sock->limit.  The
	 *	home server's limits are the only configuration, so the socket takes them as they are.
	 *	realm_home_server_sanitize() in realms.c has already enforced the minimum values, dropped an
	 *	idle_timeout larger than the lifetime, and set the 30s default idle_timeout when both
	 *	are zero.
	 */
	sock->limit.lifetime = home->limit.lifetime;
	sock->limit.idle_timeout = home->limit.idle_timeout;

	/*
	 *	tcp_socket_timer() closes a socket whose connect() has not finished by this time.
	 */
	sock->limit.connect_timeout = home->limit.connect_timeout;

	/*
	 *	Try to connect.
	 */
	this->fd = fr_socket_client_tcp(&home->src_ipaddr,
					&home->ipaddr, home->port,
					true,
					&sock->connected);
	if (this->fd < 0) {
		this->print(this, buffer,sizeof(buffer));
		ERROR("Failed opening new proxy socket '%s' : %s",
		      buffer, fr_strerror());
		proxy_failed_open(home, now);
		listen_free(&this);
		return NULL;
	}

#ifndef HAVE_KQUEUE
	if (this->fd >= FD_SETSIZE) {
		this->print(this, buffer,sizeof(buffer));
		ERROR("Failed opening new proxy socket '%s' : FD %d is larger than maximum %u",
		      buffer, this->fd, FD_SETSIZE);
		proxy_failed_open(home, now);
		listen_free(&this);
		return NULL;
	}
#endif

#ifdef SO_KEEPALIVE
	{
		int on = 1;

		if (setsockopt(this->fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on)) < 0) {
			ERROR("(TLS) Failed to set SO_KEEPALIVE: %s", fr_syserror(errno));
			goto error;
		}
	}
#endif

#ifdef TCP_NODELAY
	/*
	 *	Also set TCP_NODELAY, to force the data to be written quickly.
	 */
	{
		int on = 1;

		if (setsockopt(this->fd, SOL_TCP, TCP_NODELAY, &on, sizeof(on)) < 0) {
			ERROR("(TLS) Failed to set TCP_NODELAY: %s", fr_syserror(errno));
			goto error;
		}
	}
#endif

	/*
	 *	Plain TCP buffers writes and reads via buffers and a
	 *	mutex.  The TLS code below sets up its own.
	 */
#ifdef WITH_TLS
	if (!home->tls)
#endif
	{
		this->recv = proxy_tcp_recv;
		this->proxy_send = proxy_tcp_send;

#ifdef HAVE_PTHREAD_H
		sock->mutex = talloc_zero(sock, pthread_mutex_t);
		if (!sock->mutex) goto error;

		if (pthread_mutex_init(sock->mutex, NULL) < 0) goto error;
#endif

		sock->read_buf = talloc_array(sock, uint8_t, TCP_READ_BUF_SIZE);
		if (!sock->read_buf) goto error;

		sock->write_buf = talloc_array(sock, uint8_t, TCP_WRITE_BUF_SIZE);
		if (!sock->write_buf) goto error;
	}

#ifdef WITH_TLS
	if (!home->tls) goto find_port;

	DEBUG("(TLS) Trying new outgoing proxy connection to %s", buffer);

	/*
	 *	Set maximum packet size for outgoing connections, too.
	 */
	if (!sock->limit.max_packet_size) sock->limit.max_packet_size = home->limit.max_packet_size;
	if (!sock->limit.certificate_fail_interval) sock->limit.certificate_fail_interval = home->limit.certificate_fail_interval;

#ifdef WITH_RADIUSV11
	this->radiusv11 = home->tls->radiusv11;

	/*
	 *	When `radiusv1_1 = require` is set, the connection uses RADIUS/1.1, or else it's closed.  We
	 *	mark the socket as using RADIUS/1.1 now.
	 */
	sock->radiusv11 = (this->radiusv11 == FR_RADIUSV11_REQUIRE);
#endif

	rad_assert(home->listeners != NULL);

	if (!rbtree_insert(home->listeners, this)) {
		ERROR("(TLS) Failed adding tracking information for proxy socket '%s'", buffer);
		goto error;
	}

	/*
	 *	Start a new client connection.
	 */
	sock->ssn = tls_new_client_session(sock, home->tls, this->fd, &sock->certs);
	if (!sock->ssn) {
		ERROR("(TLS) Failed opening connection on proxy socket '%s'", buffer);
		goto error;
	}

	/*
	 *	MTU limits don't apply to RadSec - just use 32k so there's plenty of headroom
	 */
	sock->ssn->mtu = 1 << 15;

	SSL_set_ex_data(sock->ssn->ssl, FR_TLS_EX_INDEX_HOME, sock->home);

	/*
	 *	For TLS, sock->connected means that the handshake has
	 *	finished, and not that the TCP connect() has finished.
	 *	try_connect() sets sock->connected.
	 */
	sock->connected = false;

#ifdef WITH_RADIUSV11
	/*
	 *	Must not have alpn_checked yet.  This code only runs for blocking sockets.
	 */
	if (sock->ssn->connected && (fr_radiusv11_client_get_alpn(this) < 0)) {
		goto error;
	}
#endif

	sock->connect_timeout = home->connect_timeout;

	this->recv = proxy_tls_recv;
	this->proxy_send = proxy_tls_send;

#ifdef HAVE_PTHREAD_H
	sock->mutex = talloc_zero(sock, pthread_mutex_t);
	if (!sock->mutex) goto error;

	if (pthread_mutex_init(sock->mutex, NULL) < 0) goto error;
#endif

	/*
	 *	Make sure that this listener is associated with the home server.
	 *
	 *	Since it's TCP+TLS, this socket can only be associated with one home server.
	 */

#ifdef WITH_COA_TUNNEL
	if (home->recv_coa) {
		RADCLIENT *client;

		this->send_coa = true;

		/*
		 *	Don't set this->send_coa, as we are
		 *	not sending CoA-Request packets to
		 *	this home server.  Instead, we are
		 *	receiving CoA packets from this home
		 *	server.
		 */
		this->send = proxy_tls_send_reply;
		this->encode = master_listen[RAD_LISTEN_AUTH].encode;
		this->decode = master_listen[RAD_LISTEN_AUTH].decode;

		/*
		 *	Automatically create a client for this
		 *	home server.  There MAY be one already
		 *	one for that IP in the configuration
		 *	files, but there's no guarantee that
		 *	it exists.
		 *
		 *	The only real reason to use an
		 *	existing client is to track various
		 *	statistics.
		 */
		sock->client = client = talloc_zero(sock, RADCLIENT);
		client->ipaddr = sock->other_ipaddr;
		client->src_ipaddr = sock->my_ipaddr;
		client->longname = client->shortname = talloc_typed_strdup(client, home->name);
		client->secret = talloc_typed_strdup(client, home->secret);
		client->nas_type = "none";
		client->server = talloc_typed_strdup(client, home->recv_coa_server);
	}
#endif	/* WITH_COA_TUNNEL */

find_port:
#endif	/* WITH_TLS */

	/*
	 *	Figure out which port we were bound to.
	 */
	if (sock->my_port == 0) {
		struct sockaddr_storage	src;
		socklen_t		sizeof_src = sizeof(src);

		memset(&src, 0, sizeof_src);
		if (getsockname(this->fd, (struct sockaddr *) &src,
				&sizeof_src) < 0) {
			ERROR("Failed getting socket name for '%s': %s",
			      buffer, fr_syserror(errno));
		error:
			close(this->fd);
			proxy_failed_open(home, now);
#ifdef WITH_TLS
			if (home->listeners) rbtree_deletebydata(home->listeners, this);
#endif
			listen_free(&this);
			return NULL;
		}

		if (!fr_sockaddr2ipaddr(&src, sizeof_src,
					&sock->my_ipaddr, &sock->my_port)) {
			ERROR("Socket has unsupported address family for '%s'", buffer);
			goto error;
		}

		this->print(this, buffer, sizeof(buffer));
	}

	if (rad_debug_lvl >= 3) {
		DEBUG("Opened new proxy socket '%s'", buffer);
	}

	home->limit.num_connections++;

	/*
	 *	The connect() was successful. Mark the home server as
	 *	having no connection failures.
	 *
	 *	Note that the TCP handshake has not yet completed.  If
	 *	that negotiation fails, then the TCP code will set the
	 *	tls_failed flag, along with a new time.
	 */
#ifdef WITH_TLS
	home->tls_failed = false;
#endif

	/*
	 *	Plain TCP: if the connect() has not finished, then
	 *	tcp_try_connect() clears home->tcp_failed and counts the
	 *	connection when the connect() succeeds.
	 */
	if (sock->connected
#ifdef WITH_TLS
	    || home->tls
#endif
	    ) {
		home->tcp_failed = false;

		/*
		 *	Count the connection as open.  For TLS, this only
		 *	increments the active connections if the TLS
		 *	handshake has finished.
		 */
		home_server_active_connections_increment(this);
	}

	return this;
#endif	/* WITH_TCP */
}
#endif	/* WITH_PROXY */

static const FR_NAME_NUMBER listen_compare[] = {
#ifdef WITH_STATS
	{ "status",	RAD_LISTEN_NONE },
#endif
	{ "auth",	RAD_LISTEN_AUTH },
#ifdef WITH_COA_TUNNEL
	{ "auth+coa",	RAD_LISTEN_AUTH },
#endif
#ifdef WITH_ACCOUNTING
	{ "acct",	RAD_LISTEN_ACCT },
	{ "auth+acct",	RAD_LISTEN_AUTH },
#ifdef WITH_COA_TUNNEL
	{ "auth+acct+coa",	RAD_LISTEN_AUTH },
#endif
#endif
#ifdef WITH_DETAIL
	{ "detail",	RAD_LISTEN_DETAIL },
#endif
#ifdef WITH_PROXY
	{ "proxy",	RAD_LISTEN_PROXY },
#endif
#ifdef WITH_VMPS
	{ "vmps",	RAD_LISTEN_VQP },
#endif
#ifdef WITH_DHCP
	{ "dhcp",	RAD_LISTEN_DHCP },
#endif
#ifdef WITH_COMMAND_SOCKET
	{ "control",	RAD_LISTEN_COMMAND },
#endif
#ifdef WITH_COA
	{ "coa",	RAD_LISTEN_COA },
#endif
	{ NULL, 0 },
};

static int _free_proto_handle(fr_dlhandle *handle)
{
	dlclose(*handle);
	return 0;
}

static rad_listen_t *listen_parse(CONF_SECTION *cs, char const *server)
{
	int		type, rcode;
	char const	*listen_type;
	rad_listen_t	*this;
	CONF_PAIR	*cp;
	char const	*value;
	fr_dlhandle	handle;
	CONF_SECTION	*server_cs;
#ifdef WITH_TCP
	char const	*p;
#endif
	char		buffer[32];

	cp = cf_pair_find(cs, "type");
	if (!cp) {
		cf_log_err_cs(cs,
			   "No type specified in listen section");
		return NULL;
	}

	value = cf_pair_value(cp);
	if (!value) {
		cf_log_err_cp(cp,
			      "Type cannot be empty");
		return NULL;
	}

	snprintf(buffer, sizeof(buffer), "proto_%s", value);
	handle = fr_dlopenext(buffer);
	if (handle) {
		fr_protocol_t	*proto;
		fr_dlhandle	*marker;

		proto = dlsym(handle, buffer);
		if (!proto) {
#if 0
			cf_log_err_cs(cs,
				      "Failed linking to protocol %s : %s\n",
				      value, dlerror());
#endif
			dlclose(handle);
			return NULL;
		}

		type = fr_str2int(listen_compare, value, -1);
		rad_assert(type >= 0); /* shouldn't be able to compile an invalid type */

		memcpy(&master_listen[type], proto, sizeof(*proto));

		/*
		 *	Ensure handle gets closed if config section gets freed
		 */
		marker = talloc(cs, fr_dlhandle);
		*marker = handle;
		talloc_set_destructor(marker, _free_proto_handle);

		if (master_listen[type].magic !=  RLM_MODULE_INIT) {
			ERROR("Failed to load protocol '%s', it has the wrong version.",
			       master_listen[type].name);
			return NULL;
		}
	}

	cf_log_info(cs, "listen {");

	listen_type = NULL;
	rcode = cf_item_parse(cs, "type", FR_ITEM_POINTER(PW_TYPE_STRING, &listen_type), "");
	if (rcode < 0) return NULL;
	if (rcode == 1) {
		cf_log_err_cs(cs,
			   "No type specified in listen section");
		return NULL;
	}

	type = fr_str2int(listen_compare, listen_type, -1);
	if (type < 0) {
		cf_log_err_cs(cs,
			   "Invalid type \"%s\" in listen section.",
			   listen_type);
		return NULL;
	}

	/*
	 *	DHCP and VMPS *must* be loaded dynamically.
	 */
	if (master_listen[type].magic !=  RLM_MODULE_INIT) {
		ERROR("Cannot load protocol '%s', as the required library does not exist",
		      master_listen[type].name);
		return NULL;
	}

	/*
	 *	Allow listen sections in the default config to
	 *	refer to a server.
	 */
	if (!server) {
		rcode = cf_item_parse(cs, "virtual_server", FR_ITEM_POINTER(PW_TYPE_STRING, &server), NULL);
		if (rcode < 0) return NULL;
	}

#ifdef WITH_PROXY
	/*
	 *	We were passed a virtual server, so the caller is
	 *	defining a proxy listener inside of a virtual server.
	 *	This isn't allowed right now.
	 */
	else if (type == RAD_LISTEN_PROXY) {
		ERROR("Error: listen type \"proxy\" Cannot appear in a virtual server section");
		return NULL;
	}
#endif

	/*
	 *	Set up cross-type data.
	 */
	this = listen_alloc(cs, type);
	this->server = server;

	/*
	 *	Add special flags '+' for "auth+acct".
	 */
	p = strchr(listen_type, '+');
	if (p) {
		if (strncmp(p + 1, "acct", 4) == 0) {
			this->dual = true;
#ifdef WITH_COA_TUNNEL
			p += 5;
		}

		if (strcmp(p, "+coa") == 0) {
			this->send_coa = true;
#endif
		}

		/*
		 *	Else it has to be valid, because the table
		 *	above at listen_compare[] limits the accepted
		 *	types.
		 */
	}

	/*
	 *	Call per-type parser.
	 */
	if (master_listen[type].parse(cs, this) < 0) {
		listen_free(&this);
		return NULL;
	}

	server_cs = cf_section_sub_find_name2(main_config.config, "server",
					      this->server);
	if (!server_cs && this->server) {
		cf_log_err_cs(cs, "No such server \"%s\"", this->server);
		listen_free(&this);
		return NULL;
	}

#ifdef WITH_COA_TUNNEL
	if (this->send_coa) {
		CONF_SECTION	*coa;

		if (!this->tls) {
			cf_log_err_cs(cs, "TLS is required in order to use \"+coa\"");
			listen_free(&this);
			return NULL;
		}

		/*
		 *	Parse the configuration if it exists.
		 */
		coa = cf_section_sub_find(cs, "coa");
		if (coa) {
			rcode = cf_section_parse(coa, this, coa_config);
			if (rcode < 0) {
				listen_free(&this);
				return NULL;
			}
		}

		/*
		 *	Use the same boundary checks as for home
		 *	server. See realm_home_server_sanitize().
		 */
		FR_INTEGER_BOUND_CHECK("coa_irt", this->coa_irt, >=, 1);
		FR_INTEGER_BOUND_CHECK("coa_irt", this->coa_irt, <=, 5);

		FR_INTEGER_BOUND_CHECK("coa_mrc", this->coa_mrc, <=, 20);

		FR_INTEGER_BOUND_CHECK("coa_mrt", this->coa_mrt, <=, 30);

		FR_INTEGER_BOUND_CHECK("coa_mrd", this->coa_mrd, >=, 5);
		FR_INTEGER_BOUND_CHECK("coa_mrd", this->coa_mrd, <=, 60);

		FR_INTEGER_BOUND_CHECK("max_keys", this->coa_max_keys, >=, 1);
		FR_INTEGER_BOUND_CHECK("max_keys", this->coa_max_keys, <=, 65536);
	}
#endif	/* WITH_COA_TUNNEL */

	cf_log_info(cs, "}");

	return this;
}


/*
 *	Generate a list of listeners.  Takes an input list of
 *	listeners, too, so we don't close sockets with waiting packets.
 */
int listen_init(CONF_SECTION *config, rad_listen_t **head,
#ifndef WITH_TLS
		UNUSED
#endif
		bool spawn_flag)
{
	CONF_SECTION	*cs = NULL;
	rad_listen_t	**last;
	rad_listen_t	*this;
	fr_ipaddr_t	server_ipaddr;
	uint16_t	auth_port = 0;

	/*
	 *	We shouldn't be called with a pre-existing list.
	 */
	rad_assert(head && (*head == NULL));

	memset(&server_ipaddr, 0, sizeof(server_ipaddr));

	last = head;
	server_ipaddr.af = AF_UNSPEC;

	/*
	 *	If the port is specified on the command-line,
	 *	it over-rides the configuration file.
	 *
	 *	FIXME: If argv[0] == "vmpsd", then don't listen on auth/acct!
	 */
	if (main_config.port > 0) {
		auth_port = main_config.port;

		/*
		 *	-p X but no -i Y on the command-line.
		 */
		if (main_config.myip.af == AF_UNSPEC) {
			ERROR("The command-line says \"-p %d\", but there is no associated IP address to use",
			      main_config.port);
			return -1;
		}
	}

	/*
	 *	If the IP address was configured on the command-line,
	 *	use that as the "bind_address"
	 */
	if (main_config.myip.af != AF_UNSPEC) {
		listen_socket_t *sock;
		char const *server = NULL;

		memcpy(&server_ipaddr, &main_config.myip,
		       sizeof(server_ipaddr));

		/*
		 *	The listeners use the virtual server named by
		 *	"-n", or else "default".
		 */
		cs = cf_section_sub_find_name2(config, "server",
					       main_config.name);
		if (!cs) cs = cf_section_sub_find_name2(config, "server",
							"default");
		if (cs) server = cf_section_name2(cs);

#ifdef WITH_VMPS
		if (strcmp(main_config.name, "vmpsd") == 0) {
			this = listen_alloc(config, RAD_LISTEN_VQP);
			if (!auth_port) auth_port = 1589;
		} else
#endif
			this = listen_alloc(config, RAD_LISTEN_AUTH);

		sock = this->data;

		sock->my_ipaddr = server_ipaddr;
		sock->my_port = auth_port;

		sock->clients = client_list_parse_section(config, false);
		if (!sock->clients) {
			cf_log_err_cs(config,
				   "Failed to find any clients for this listen section");
			listen_free(&this);
			return -1;
		}

		if (listen_bind(this) < 0) {
			listen_free(head);
			ERROR("There appears to be another RADIUS server running on the authentication port %d", sock->my_port);
			listen_free(&this);
			return -1;
		}
		auth_port = sock->my_port;	/* may have been updated in listen_bind */
		this->server = server;

		*last = this;
		last = &(this->next);

#ifdef WITH_VMPS
		/*
		 *	No acct for vmpsd
		 */
		if (strcmp(main_config.name, "vmpsd") == 0) goto add_sockets;
#endif

#ifdef WITH_ACCOUNTING
		/*
		 *	Open Accounting Socket.
		 *
		 *	If we haven't already gotten acct_port from
		 *	/etc/services, then make it auth_port + 1.
		 */
		this = listen_alloc(config, RAD_LISTEN_ACCT);
		sock = this->data;

		/*
		 *	Create the accounting socket.
		 *
		 *	The accounting port is always the
		 *	authentication port + 1
		 */
		sock->my_ipaddr = server_ipaddr;
		sock->my_port = auth_port + 1;

		sock->clients = client_list_parse_section(config, false);
		if (!sock->clients) {
			cf_log_err_cs(config,
				   "Failed to find any clients for this listen section");
			return -1;
		}

		if (listen_bind(this) < 0) {
			listen_free(&this);
			listen_free(head);
			ERROR("There appears to be another RADIUS server running on the accounting port %d", sock->my_port);
			return -1;
		}

		this->server = server;

		*last = this;
		last = &(this->next);
#endif
	}

	/*
	 *	They specified an IP on the command-line, ignore
	 *	all listen sections except the one in '-n'.
	 */
	if (main_config.myip.af != AF_UNSPEC) {
		CONF_SECTION *subcs;
		char const *name2;

		cs = cf_section_sub_find_name2(config, "server",
					       main_config.name);
		if (!cs) goto add_sockets;

		name2 = cf_section_name2(cs);
		if (!name2) goto add_sockets;

		/*
		 *	Should really abstract this code...
		 */
		for (subcs = cf_subsection_find_next(cs, NULL, "listen");
		     subcs != NULL;
		     subcs = cf_subsection_find_next(cs, subcs, "listen")) {
			this = listen_parse(subcs, name2);
			if (!this) {
				listen_free(head);
				return -1;
			}

			*last = this;
			last = &(this->next);
		} /* loop over "listen" directives in server <foo> */

		goto add_sockets;
	}

	/*
	 *	Walk through the "listen" sections, if they exist.
	 */
	for (cs = cf_subsection_find_next(config, NULL, "listen");
	     cs != NULL;
	     cs = cf_subsection_find_next(config, cs, "listen")) {
		this = listen_parse(cs, NULL);
		if (!this) {
			listen_free(head);
			return -1;
		}

		*last = this;
		last = &(this->next);
	}

	/*
	 *	Check virtual servers for "listen" sections, too.
	 *
	 *	FIXME: Move to virtual server init?
	 */
	for (cs = cf_subsection_find_next(config, NULL, "server");
	     cs != NULL;
	     cs = cf_subsection_find_next(config, cs, "server")) {
		CONF_SECTION *subcs;
		char const *name2 = cf_section_name2(cs);

		for (subcs = cf_subsection_find_next(cs, NULL, "listen");
		     subcs != NULL;
		     subcs = cf_subsection_find_next(cs, subcs, "listen")) {
			this = listen_parse(subcs, name2);
			if (!this) {
				listen_free(head);
				return -1;
			}

			*last = this;
			last = &(this->next);
		} /* loop over "listen" directives in virtual servers */
	} /* loop over virtual servers */

add_sockets:
	/*
	 *	No sockets to receive packets, this is an error.
	 *	proxying is pointless.
	 */
	if (!*head) {
		ERROR("The server is not configured to listen on any ports.  Cannot start");
		return -1;
	}

	/*
	 *	Print out which sockets we're listening on, and
	 *	add them to the event list.
	 */
	for (this = *head; this != NULL; this = this->next) {
#ifdef WITH_TLS
		if (!check_config && !spawn_flag && this->tls) {
			cf_log_err_cs(this->cs, "Threading must be enabled for TLS sockets to function properly");
			cf_log_err_cs(this->cs, "You probably need to do '%s -fxx -l stdout' for debugging",
				      main_config.name);
			return -1;
		}
#endif
		if (!check_config) {
			radius_update_listener(this);
		}
	}

	/*
	 *	Haven't defined any sockets.  Die.
	 */
	if (!*head) return -1;

#ifdef WITH_COA_TUNNEL
	if (listen_coa_init() < 0) return -1;
#endif

	return 0;
}

/*
 *	Free a linked list of listeners;
 */
void listen_free(rad_listen_t **head)
{
	rad_listen_t *this;

	if (!head || !*head) return;

	this = *head;
	while (this) {
		rad_listen_t *next = this->next;
		talloc_free(this);
		this = next;
	}

	*head = NULL;
}

#ifdef WITH_STATS
RADCLIENT_LIST *listener_find_client_list(fr_ipaddr_t const *ipaddr, uint16_t port, int proto)
{
	rad_listen_t *this;

	for (this = main_config.listen; this != NULL; this = this->next) {
		listen_socket_t *sock;

		if ((this->type != RAD_LISTEN_AUTH)
#ifdef WITH_ACCOUNTING
		    && (this->type != RAD_LISTEN_ACCT)
#endif
#ifdef WITH_COA
		    && (this->type != RAD_LISTEN_COA)
#endif
		    ) continue;

		sock = this->data;

		if (sock->my_port != port) continue;
		if (sock->proto != proto) continue;
		if (fr_ipaddr_cmp(ipaddr, &sock->my_ipaddr) != 0) continue;

		return sock->clients;
	}

	return NULL;
}
#endif

rad_listen_t *listener_find_byipaddr(fr_ipaddr_t const *ipaddr, uint16_t port, int proto)
{
	rad_listen_t *this;

	for (this = main_config.listen; this != NULL; this = this->next) {
		listen_socket_t *sock;

		sock = this->data;

		if (sock->my_port != port) continue;
		if (sock->proto != proto) continue;
		if (fr_ipaddr_cmp(ipaddr, &sock->my_ipaddr) != 0) continue;

		return this;
	}

	/*
	 *	Failed to find a specific one.  Find INADDR_ANY
	 */
	for (this = main_config.listen; this != NULL; this = this->next) {
		listen_socket_t *sock;

		sock = this->data;

		if (sock->my_port != port) continue;
		if (sock->proto != proto) continue;
		if (!fr_inaddr_any(&sock->my_ipaddr)) continue;

		return this;
	}

	return NULL;
}

#ifdef WITH_COA_TUNNEL
/*
 *	This is easier than putting ifdef's everywhere.  And
 *	realistically, there aren't many systems which have OpenSSL,
 *	but not pthreads.
 */
#ifndef HAVE_PTHREAD_H
#error CoA tunnels require pthreads
#endif

#include <pthread.h>

static rbtree_t *coa_tree = NULL;

/*
 *	We have an RB tree of keys, and within each key, a hash table
 *	of one or more listeners associated with that key.
 */
typedef struct {
	char const     	*key;
	fr_hash_table_t	*ht;

	pthread_mutex_t	mutex;		/* per key, to lower contention */
} coa_key_t;

typedef struct {
	coa_key_t	*coa_key;
	rad_listen_t	*listener;
} coa_entry_t;

static int coa_key_cmp(void const *one, void const *two)
{
	coa_key_t const *a = one;
	coa_key_t const *b = two;

	return strcmp(a->key, b->key);
}

/*
 *	Only called on exit.  Freeing the hash frees the entries of
 *	connections which are still open, so their destructor must not
 *	touch the key.
 */
static int coa_entry_forget(UNUSED void *ctx, void *data)
{
	coa_entry_t *entry = data;

	entry->coa_key = NULL;
	return 0;
}

static void coa_key_free(void *data)
{
	coa_key_t *coa_key = data;

	(void) fr_hash_table_walk(coa_key->ht, coa_entry_forget, NULL);
	pthread_mutex_destroy(&coa_key->mutex);
	fr_hash_table_free(coa_key->ht);
	talloc_free(coa_key);
}

static uint32_t coa_entry_hash(void const *data)
{
	coa_entry_t const *a = (coa_entry_t const *) data;

	return fr_hash(&a->listener, sizeof(a->listener));
}

static int coa_entry_cmp(void const *one, void const *two)
{
	coa_entry_t const *a = one;
	coa_entry_t const *b = two;

	return memcmp(&a->listener, &b->listener, sizeof(a->listener));
}

/*
 *	Delete the entry, without holding the parents lock.
 */
static void coa_entry_free(void *data)
{
	talloc_free(data);
}

static int coa_entry_destructor(coa_entry_t *entry)
{
	entry->listener->num_keys--;

	if (!entry->coa_key) return 0;

	pthread_mutex_lock(&entry->coa_key->mutex);
	fr_hash_table_yank(entry->coa_key->ht, entry);
	pthread_mutex_unlock(&entry->coa_key->mutex);

	return 0;
}

static int listen_coa_init(void)
{
	/*
	 *	We will be looking up listeners by key.  Each key
	 *	points us to a list of listeners.  Each key has it's
	 *	own mutex, so that it's thread-safe.
	 */
	coa_tree = rbtree_create(NULL, coa_key_cmp, coa_key_free, RBTREE_FLAG_LOCK);
	if (!coa_tree) {
		ERROR("Failed creating internal tracking tree for Originating-Realm-Key");
		return -1;
	}

	return 0;
}

void listen_coa_free(void)
{
	/*
	 *	Keys are never removed from the tree, and connections
	 *	which are still open at exit still have entries.
	 */
	rbtree_free(coa_tree);
	coa_tree = NULL;
}

/*
 *	Check for an active listener by key.
 */
static bool listen_coa_exists(rad_listen_t *this, char const *key)
{
	coa_key_t my_key, *coa_key;
	coa_entry_t my_entry, *entry;

	/*
	 *	Find the key.  If we can't find it, then error out.
	 */
	memcpy(&my_key.key, &key, sizeof(key)); /* const issues */
	coa_key = rbtree_finddata(coa_tree, &my_key);
	if (!coa_key) return false;

	my_entry.listener = this;
	pthread_mutex_lock(&coa_key->mutex);
	entry = fr_hash_table_finddata(coa_key->ht, &my_entry);
	pthread_mutex_unlock(&coa_key->mutex);

	return (entry != NULL);
}

/*
 *	Adds a listener to the hash of listeners, based on key.
 */
bool listen_coa_add(rad_listen_t *this, char const *key)
{
	int tries = 0;
	coa_key_t my_key, *coa_key;
	coa_entry_t *entry;

	rad_assert(this->send_coa);
	rad_assert(this->parent);

	/*
	 *	A connection can carry many keys, but each one once.
	 */
	if (listen_coa_exists(this, key)) return false;

	if (this->num_keys >= this->coa_max_keys) {
		listen_socket_t *sock = this->data;

		RATE_LIMIT(WARN("Ignoring key %s from client %s: the connection already has %u keys",
				key, sock->client->shortname, this->num_keys));
		return false;
	}

	/*
	 *	Find the key.  If we can't find it, then create it.
	 */
	my_key.key = key;

retry:
	coa_key = rbtree_finddata(coa_tree, &my_key);
	if (!coa_key) {
		coa_key = talloc_zero(NULL, coa_key_t);
		if (!coa_key) return false;
		coa_key->key = talloc_strdup(coa_key, key);
		if (!coa_key->key) {
		fail:
			talloc_free(coa_key);
			return false;
		}

		/*
		 *	Create the hash table of listeners.
		 */
		coa_key->ht = fr_hash_table_create(coa_entry_hash, coa_entry_cmp, coa_entry_free);
		if (!coa_key->ht) goto fail;

		if (!rbtree_insert(coa_tree, coa_key)) {
			talloc_free(coa_key);

			/*
			 *	The lookups are mutex protected, but
			 *	if there's time between the lookup and
			 *	the insert, another thread may have
			 *	created the node.  In which case we
			 *	try again.
			 */
			tries++;
			if (tries < 3) goto retry;
			return false;
		}

		(void) pthread_mutex_init(&coa_key->mutex, NULL);
	}

	entry = talloc_zero(this, coa_entry_t);
	if (!entry) return false;
	talloc_set_destructor(entry, coa_entry_destructor);

	entry->coa_key = coa_key;
	entry->listener = this;

	/*
	 *	Insert the entry into the hash table.
	 */
	pthread_mutex_lock(&coa_key->mutex);
	fr_hash_table_insert(coa_key->ht, entry);
	pthread_mutex_unlock(&coa_key->mutex);

	/*
	 *	Remember the first key, for %{listen:Originating-Realm-Key}.
	 */
	if (!this->key) this->key = coa_key->key;

	this->num_keys++;
	return true;
}

/*
 *	Find an active listener by key.
 *
 *	This function will update request->home_server, and
 *	request->proxy_listener.
 *
 *	Returns 0 on success, -1 if the key is unknown or every
 *	connection with that key has gone, and -2 if the live
 *	connections with that key cannot take a request.
 */
int listen_coa_find(REQUEST *request, char const *key)
{
	coa_key_t my_key, *coa_key;
	rad_listen_t *this, *found;
	listen_socket_t *sock;
	fr_hash_iter_t iter;
	coa_entry_t *entry;
	int live;

	/*
	 *	Find the key.  If we can't find it, then error out.
	 */
	memcpy(&my_key.key, &key, sizeof(key)); /* const issues */
	coa_key = rbtree_finddata(coa_tree, &my_key);
	if (!coa_key) return -1;

	/*
	 *	We've found it.  Now find a listener which has free
	 *	IDs.  i.e. where the number of used IDs is less tahn
	 *	256.
	 */
	found = NULL;
	live = 0;
	pthread_mutex_lock(&coa_key->mutex);
	for (entry = fr_hash_table_iter_init(coa_key->ht, &iter);
	     entry != NULL;
	     entry = fr_hash_table_iter_next(coa_key->ht, &iter)) {
		this = entry->listener;

		/*
		 *	A listener which is closing still carries the
		 *	key until it is freed.  It is not a connection
		 *	the request can wait for.
		 */
		if (this->dead) continue;

		live++;

		if (this->blocked) continue;

		if (!found) {
			if (this->num_ids_used < 256) {
				found = this;
			}

			/*
			 *	Skip listeners which have all used IDs.
			 */
			continue;
		}

		/*
		 *	Try to spread the load across all available
		 *	sockets.
		 */
		if (found->num_ids_used > this->num_ids_used) {
			found = this;
			continue;
		}

		/*
		 *	If they are equal, pick one at random.
		 *
		 *	@todo - pick one with equal probability from
		 *	among the ones with the same IDs used.  This
		 *	algorithm prefers the first one.
		 */
		if (found->num_ids_used == this->num_ids_used) {
			if ((fr_rand() & 0x01) == 0) {
				found = this;
				continue;
			}
		}
	}

	pthread_mutex_unlock(&coa_key->mutex);

	/*
	 *	The key is known, but no connection carries it any
	 *	more: that is "not routable", not "busy".  Busy is
	 *	for live connections which have no free IDs, or
	 *	which are blocked on write.
	 */
	if (!found) return live ? -2 : -1;

	request->proxy_listener = found;

	sock = found->data;
	request->home_server = sock->home;
	return 0;
}

/*
 *	Delete a listener entry.
 */
void listen_coa_delete(rad_listen_t *this, char const *key)
{
	coa_key_t my_key, *coa_key;
	coa_entry_t my_entry, *entry;

	/*
	 *	Find the key.  If we can't find it, then error out.
	 */
	memcpy(&my_key.key, &key, sizeof(key)); /* const issues */
	coa_key = rbtree_finddata(coa_tree, &my_key);
	if (!coa_key) return;

	my_entry.listener = this;
	pthread_mutex_lock(&coa_key->mutex);
	entry = fr_hash_table_finddata(coa_key->ht, &my_entry);
	if (entry) {
		fr_hash_table_yank(coa_key->ht, entry);
		entry->coa_key = NULL;
	}
	pthread_mutex_unlock(&coa_key->mutex);

	/*
	 *	The destructor would lock the key again.
	 */
	if (entry) talloc_free(entry);
}


static void listener_coa_update(rad_listen_t *this, VALUE_PAIR *vps)
{
	VALUE_PAIR *vp;
	vp_cursor_t cursor;

	fr_cursor_init(&cursor, &vps);

	/*
	 *	Add or delete Operator-Name realms
	 */
	while ((vp = fr_cursor_next_by_num(&cursor, PW_OPERATOR_NAME, 0, TAG_ANY)) != NULL) {
		if (vp->vp_length <= 1) continue;

		if (vp->vp_strvalue[0] == '+') {
			(void) listen_coa_add(this, vp->vp_strvalue + 1);
			continue;
		}

		if (vp->vp_strvalue[0] == '-') {
			listen_coa_delete(this, vp->vp_strvalue + 1);
			continue;
		}
	}
}
#endif

#ifdef WITH_PROXY
#ifdef WITH_TCP
void home_server_active_connections_increment(rad_listen_t *this)
{
	listen_socket_t *sock = this->data;
	home_server_t *home;

	fr_assert(this->type == RAD_LISTEN_PROXY);

	if (sock->proto != IPPROTO_TCP) return;

	/*
	 *	Already counted.  Do nothing, so that callers don't have
	 *	to track which transitions they have already done.
	 */
	if (sock->connection_counted) return;

	/*
	 *	The socket is not usable until sock->connected is set.
	 *	For plain TCP, tcp_try_connect() sets sock->connected when
	 *	the connect() finishes.  For TLS, try_connect() sets
	 *	sock->connected when the handshake finishes.  The caller
	 *	calls this function again when that happens.
	 */
	if (!sock->connected) return;

	fr_assert(sock->home);
	home = sock->home;

	sock->connection_counted = true;
	home->active_connections++;

#ifdef WITH_RADIUSV11
	if (sock->radiusv11) {
		home->limit_outstanding = UINT32_MAX;
		return;
	}
#endif

	home->limit_outstanding = home->active_connections * 256;
}

void home_server_active_connections_decrement(rad_listen_t *this)
{
	listen_socket_t *sock = this->data;
	home_server_t *home;

	fr_assert(this->type == RAD_LISTEN_PROXY);

	if (sock->proto != IPPROTO_TCP) return;

	/*
	 *	Never counted, or already un-counted.  A connection
	 *	can be frozen or closed before the TLS handshake
	 *	finishes, in which case it was never added to the
	 *	active_connections count.
	 */
	if (!sock->connection_counted) return;

	fr_assert(sock->home);
	home = sock->home;

	sock->connection_counted = false;
	fr_assert(home->active_connections > 0);
	home->active_connections--;

#ifdef WITH_RADIUSV11
	if (sock->radiusv11) {
		home->limit_outstanding = (home->active_connections > 0) ? UINT32_MAX : 0;
		return;
	}
#endif

	home->limit_outstanding = home->active_connections * 256;
}
#endif
#endif
