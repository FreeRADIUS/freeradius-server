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
 * @file lib/bio/network.c
 * @brief BIO patricia trie filtering handlers
 *
 * @copyright 2024 Network RADIUS SAS (legal@networkradius.com)
 */

#include <freeradius-devel/util/value.h>
#include <freeradius-devel/util/trie.h>

#include <freeradius-devel/bio/network.h>

/** Check if the source of a packet or connection is allowed by the network trie
 *
 *  @param trie		created by fr_bio_network_trie_alloc().
 *  @param sockaddr	the source address of the packet or connection.
 *  @param socklen	the length of the source address.
 *  @return
 *	- true if the source address is allowed.
 *	- false if the source address is denied, is not in the trie, or is not an IP address.
 */
bool fr_bio_network_trie_allow(fr_trie_t const *trie, struct sockaddr const *sockaddr, socklen_t socklen)
{
	fr_ipaddr_t ipaddr;

	if (fr_ipaddr_from_sockaddr(&ipaddr, NULL, (struct sockaddr_storage const *) sockaddr, socklen) < 0) return false;

	return (fr_trie_find_prefix_by_key(trie, &ipaddr.addr, ipaddr.prefix) == FR_BIO_NETWORK_ALLOW);
}

/** Create a patricia trie for doing network filtering.
 *
 */
fr_trie_t *fr_bio_network_trie_alloc(TALLOC_CTX *ctx, int af, fr_ipaddr_t const *allow, fr_ipaddr_t const *deny)
{
	size_t i, num;
	fr_trie_t *trie;

	trie = fr_trie_alloc(ctx, NULL, NULL);
	if (!trie) return NULL;

	num = talloc_array_length(allow);
	fr_assert(num > 0);

	for (i = 0; i < num; i++) {
		bool *value;

		/*
		 *	Can't add v4 networks to a v6 socket, or vice versa.
		 */
		if (allow[i].af != af) {
			fr_strerror_printf("Address family in entry %zu - 'allow = %pV' "
					   "does not match 'ipaddr'", i + 1, fr_box_ipaddr(allow[i]));
		fail:
			talloc_free(trie);
			return NULL;
		}

		/*
		 *	Catch duplicants, and also catch the case where we insert a /16, and then later try to
		 *	insert a /24 inside of that.
		 *
		 *	If instead we insert a /24, and then later a /16, we won't catch that.
		 */
		value = fr_trie_find_prefix_by_key(trie, &allow[i].addr, allow[i].prefix);
		if (value) {
			fr_strerror_printf("Cannot add duplicate / overlapping entry 'allow = %pV'",
					   fr_box_ipaddr(allow[i]));
			goto fail;
		}

		/*
		 *	Insert the network into the trie.  Lookups will return a bool ptr of allow / deny.
		 */
		if (fr_trie_insert_by_key(trie, &allow[i].addr, allow[i].prefix, FR_BIO_NETWORK_ALLOW) < 0) {
			fr_strerror_printf("Failed adding 'allow = %pV' to filtering rules", fr_box_ipaddr(allow[i]));
			goto fail;
		}
	}

	/*
	 *	And now check denied networks.
	 */
	num = talloc_array_length(deny);
	if (!num) return trie;

	/*
	 *	Since the default is to deny, you can only add a "deny" inside of a previous "allow".
	 */
	for (i = 0; i < num; i++) {
		bool *value;

		/*
		 *	Can't add v4 networks to a v6 socket, or vice versa.
		 */
		if (deny[i].af != af) {
			fr_strerror_printf("Address family in entry %zu - 'deny = %pV' "
					   "does not match 'ipaddr'", i + 1, fr_box_ipaddr(deny[i]));
			goto fail;
		}

		/*
		 *	Exact duplicates are forbidden.
		 */
		value = fr_trie_find_by_key(trie, &deny[i].addr, deny[i].prefix);
		if (value) {
			fr_strerror_printf("Cannot add duplicate entry 'deny = %pV'", fr_box_ipaddr(deny[i]));
			goto fail;
		}

		/*
		 *	A "deny" can only be within a previous "allow".
		 */
		value = fr_trie_find_prefix_by_key(trie, &deny[i].addr, deny[i].prefix);
		if (!value) {
			fr_strerror_printf("The network in entry %zu - 'deny = %pV' is not "
					   "contained within a previous 'allow'", i + 1, fr_box_ipaddr(deny[i]));
			goto fail;
		}

		/*
		 *	A "deny" cannot be within a previous "deny".
		 */
		if (value == FR_BIO_NETWORK_DENY) {
			fr_strerror_printf("The network in entry %zu - 'deny = %pV' overlaps "
					   "with another 'deny' rule", i + 1, fr_box_ipaddr(deny[i]));
			goto fail;
		}

		/*
		 *	Insert the rule into the trie.
		 */
		if (fr_trie_insert_by_key(trie, &deny[i].addr, deny[i].prefix, FR_BIO_NETWORK_DENY) < 0) {
			fr_strerror_printf("Failed adding 'deny = %pV' to filtering rules", fr_box_ipaddr(deny[i]));
			goto fail;
		}
	}

	return trie;
}
