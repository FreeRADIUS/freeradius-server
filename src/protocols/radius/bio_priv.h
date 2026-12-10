#pragma once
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

/**
 * $Id$
 *
 * @file protocols/radius/bio_priv.h
 * @brief Declarations which are private to libfreeradius-radius-bio
 *
 * fr_radius_bio_global_init() loads the dictionary pointers.  attrs.h has the same names, but the pointers
 * in attrs.h are private to libfreeradius-radius.  A file MUST NOT include both headers.
 *
 * The public header bio.h does not include server headers.  The configuration rules are declared here,
 * because the declaration needs `conf_parser_t`.  Other code reaches the rules through
 * `libfreeradius_radius_bio_protocol.config`.
 *
 * @copyright 2026 Network RADIUS SAS (legal@networkradius.com)
 */
RCSIDH(radius_bio_priv_h, "$Id$")

#include <freeradius-devel/util/dict.h>
#include <freeradius-devel/server/cf_parse.h>
#include <freeradius-devel/server/tmpl.h>

extern HIDDEN fr_dict_t const *dict_radius;

extern HIDDEN fr_dict_attr_t const *attr_packet_type;

extern HIDDEN conf_parser_t const fr_radius_bio_config[];
