#pragma once
/*
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */
#ifdef WITH_TLS
/**
 * $Id$
 *
 * @file lib/tls/dtls.h
 * @brief Datagram Transport Layer Security (DTLS)
 *
 * Everything here is reached only when the session runs over a datagram
 * transport.  The TLS code which both transports share stays in session.c
 * and connection.c, and branches on the transport where it has to.
 *
 * @copyright 2026 Network RADIUS SAS (legal@networkradius.com)
 */
RCSIDH(dtls_h, "$Id$")

#include "openssl_user_macros.h"

#include "session.h"
#include "connection.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Maximum size of a DTLS ClientHello
 *
 * It has to fit not only on the current Ethernet link, but also more generically across the wider Internet
 * without being fragmented.  Which means 576 in practice.  We use 1.5K here just to be a bit paranoid.
 */
#define FR_TLS_DTLS_CLIENTHELLO_MAX (1536)

int		fr_dtls_session_init(fr_tls_session_t *tls_session, fr_tls_conf_t const *conf);


void		fr_dtls_timer_update(fr_tls_connection_t *conn);

int		fr_dtls_cookie_init(void);

int		fr_dtls_cookie_generate_cb(SSL *ssl, unsigned char *cookie, unsigned int *cookie_len);

int		fr_dtls_cookie_verify_cb(SSL *ssl, unsigned char const *cookie, unsigned int cookie_len);

#ifdef __cplusplus
}
#endif
#endif /* WITH_TLS */
