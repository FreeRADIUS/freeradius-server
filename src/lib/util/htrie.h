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

/** Structures and prototypes for hash / rbtree / patricia trie structures
 *
 * @file src/lib/util/htrie.h
 *
 * @copyright 2021 The FreeRADIUS server project
 */
RCSIDH(htrie_h, "$Id$")

#ifdef __cplusplus
extern "C" {
#endif

#include <freeradius-devel/util/hash.h>
#include <freeradius-devel/util/rb.h>
#include <freeradius-devel/util/trie.h>
#include <freeradius-devel/util/types.h>

typedef struct fr_htrie_s fr_htrie_t;

typedef int (*fr_htrie_find_t)(void **found, void *ht, void const *data);

typedef int (*fr_htrie_insert_t)(void *ht, void const *data);

typedef int (*fr_htrie_replace_t)(void **old, void *ht, void const *data);

typedef int (*fr_htrie_remove_t)(void **removed, void *ht, void const *data);

typedef int (*fr_htrie_delete_t)(void *ht, void const *data);

typedef uint32_t (*fr_htrie_num_elements_t)(void *ht);

typedef struct {
	union {
		fr_rb_iter_inorder_t	rb;	//!< only in order
		fr_hash_iter_t		hash;	//!< effectively random
	};
} fr_htrie_iter_t;

typedef void *(*fr_htrie_iter_func_t)(void *ht, void *iter);

typedef enum : uint8_t {
	FR_HTRIE_INVALID = 0,
	FR_HTRIE_HASH,		//!< Data is stored in a hash.
	FR_HTRIE_RB,		//!< Data is stored in a rb tree.
	FR_HTRIE_TRIE,		//!< Data is stored in a prefix trie.
	FR_HTRIE_AUTO,		//!< Automatically choose the best type.
				///< Must be not be passed to fr_htrie_alloc().
				///< If the user selects this, you must
				///< call fr_htrie_hint() to determine the
				///< best type.
} fr_htrie_type_t;

extern fr_table_num_sorted_t const fr_htrie_type_table[];
extern size_t fr_htrie_type_table_len;

/** How a lookup matches the key of an item with the key which the caller passed
 *
 * A module which lets the user choose stores this value, and passes the
 * value to fr_htrie_find_match().
 */
typedef enum : uint8_t {
	FR_HTRIE_MATCH_AUTO = 0,	//!< The user did not choose.  fr_htrie_match_resolve()
					///< turns this value into FR_HTRIE_MATCH_PREFIX for a
					///< prefix trie, and FR_HTRIE_MATCH_EXACT otherwise.
	FR_HTRIE_MATCH_EXACT,		//!< The key of the item is equal to the key.
	FR_HTRIE_MATCH_PREFIX,		//!< The item has the longest key which is a prefix
					///< of the key.  Only a prefix trie can do this.
} fr_htrie_match_t;

extern fr_table_num_sorted_t const fr_htrie_match_table[];
extern size_t fr_htrie_match_table_len;

/** Which functions are used for the different operations
 *
 */
typedef struct {
	fr_htrie_find_t		find;		//!< Find the item whose key is equal to the key.
	fr_htrie_find_t		find_prefix;	//!< Find the item with the longest key which is a
						///< prefix of the key.  NULL unless the store is a
						///< prefix trie, which orders the keys by prefix.
	fr_htrie_insert_t	insert;		//!< Insert a new item into the store.
	fr_htrie_replace_t	replace;	//!< Replace an existing item in store.
	fr_htrie_remove_t	remove;		//!< Remove an item from the store.
	fr_htrie_delete_t	delete;		//!< Remove (and possibly free) and item from the store.
	fr_htrie_find_t		first_prefix;	//!< Find the first item whose key begins with a prefix.
						///< NULL unless the store is a prefix trie, which
						///< orders the keys by prefix.
	fr_htrie_num_elements_t	num_elements;	//!< Number of elements currently in the store.
	fr_htrie_iter_func_t	iter_init;	//!< Initialize an iterator
	fr_htrie_iter_func_t	iter_next;	//!< go to the next element in an iterator
} fr_htrie_funcs_t;

/** A hash/rb/prefix trie abstraction
 *
 */
struct fr_htrie_s {
	fr_htrie_type_t		type;		//!< type of the htrie
	void			*store;		//!< What we're using to store node data
	fr_htrie_funcs_t	funcs;		//!< Function pointers for the various operations.
};

fr_htrie_t *fr_htrie_alloc(TALLOC_CTX *ctx,
			   fr_htrie_type_t type,
			   fr_hash_t hash_data,
			   fr_cmp_t cmp_data,
			   fr_trie_key_t get_key,
			   fr_free_t free_data);

/** Find the data whose key is equal to the key of data
 *
 */
static inline CC_HINT(nonnull) int fr_htrie_find(void **found, fr_htrie_t *ht, void const *data)
{
	return ht->funcs.find(found, ht->store, data);
}

/** Find the data with the longest key which is a prefix of the key of data
 *
 * A key is a prefix of itself, so data with an equal key is found.
 *
 * Only a htrie of type 'trie' can match a prefix.  A caller whose htrie
 * may be of another type must check the type, and call fr_htrie_find().
 *
 * @return
 *	- 0 on success.  found is NULL when no key is a prefix of the key of data.
 *	- <0 on error, or when the htrie is not a prefix trie.
 */
static inline CC_HINT(nonnull) int fr_htrie_find_prefix(void **found, fr_htrie_t *ht, void const *data)
{
	if (!ht->funcs.find_prefix) {
		fr_strerror_const("Only a htrie of type 'trie' can find a prefix");
		*found = NULL;
		return -1;
	}

	return ht->funcs.find_prefix(found, ht->store, data);
}

/** Choose how to match when the user did not choose
 *
 * @param[in] type	of the htrie.
 * @param[in] match	which the user configured, or FR_HTRIE_MATCH_AUTO.
 * @return
 *	- match, if the user chose.
 *	- FR_HTRIE_MATCH_PREFIX for a prefix trie.
 *	- FR_HTRIE_MATCH_EXACT for any other type.
 */
static inline fr_htrie_match_t fr_htrie_match_resolve(fr_htrie_type_t type, fr_htrie_match_t match)
{
	if (match != FR_HTRIE_MATCH_AUTO) return match;

	return (type == FR_HTRIE_TRIE) ? FR_HTRIE_MATCH_PREFIX : FR_HTRIE_MATCH_EXACT;
}

/** Check that a htrie of a type can match the way the user chose
 *
 * @return
 *	- 0 if the htrie can.
 *	- <0 if the user chose FR_HTRIE_MATCH_PREFIX, and the htrie is not a prefix trie.
 */
static inline int fr_htrie_match_check(fr_htrie_type_t type, fr_htrie_match_t match)
{
	if ((match == FR_HTRIE_MATCH_PREFIX) && (type != FR_HTRIE_TRIE)) {
		fr_strerror_const("Only a htrie of type 'trie' can match by prefix");
		return -1;
	}

	return 0;
}

/** Find data in a htrie, matching the way the caller chose
 *
 * @param[out] found	the data, or NULL.
 * @param[in] ht	to search in.
 * @param[in] data	which has the key.
 * @param[in] match	FR_HTRIE_MATCH_EXACT or FR_HTRIE_MATCH_PREFIX.  Pass a
 *			configured value through fr_htrie_match_resolve() first.
 */
static inline CC_HINT(nonnull) int fr_htrie_find_match(void **found, fr_htrie_t *ht, void const *data,
							fr_htrie_match_t match)
{
	fr_assert(match != FR_HTRIE_MATCH_AUTO);

	if (match == FR_HTRIE_MATCH_PREFIX) return fr_htrie_find_prefix(found, ht, data);

	return fr_htrie_find(found, ht, data);
}

/** Insert data into a htrie
 *
 */
static inline CC_HINT(nonnull) int fr_htrie_insert(fr_htrie_t *ht, void const *data)
{
	return ht->funcs.insert(ht->store, data);
}

/** Replace data in a htrie, freeing previous data if free_data cb was passed to fr_htrie_alloc
 *
 */
static inline CC_HINT(nonnull(2,3)) int fr_htrie_replace(void **old, fr_htrie_t *ht, void const *data)
{
	return ht->funcs.replace(old, ht->store, data);
}

/** Remove data from a htrie without freeing it
 *
 */
static inline CC_HINT(nonnull(2,3)) int fr_htrie_remove(void **removed, fr_htrie_t *ht, void const *data)
{
	return ht->funcs.remove(removed, ht->store, data);
}

/** Delete data from a htrie, freeing it if free_data cb was passed to fr_htrie_alloc
 *
 */
static inline CC_HINT(nonnull) int fr_htrie_delete(fr_htrie_t *ht, void const *data)
{
	return ht->funcs.delete(ht->store, data);
}

/** Find the first item whose key begins with the key of data
 *
 * A caller which removes each item that this function finds, and calls
 * this function again, visits every item whose key begins with the prefix.
 *
 * @return
 *	- 0 on success.  found is NULL when no item begins with the prefix.
 *	- <0 on error, or when the htrie is not a prefix trie.
 */
static inline CC_HINT(nonnull) int fr_htrie_first_prefix(void **found, fr_htrie_t *ht, void const *data)
{
	if (!ht->funcs.first_prefix) {
		fr_strerror_const("Only a htrie of type 'trie' can find the first item with a prefix");
		*found = NULL;
		return -1;
	}

	return ht->funcs.first_prefix(found, ht->store, data);
}

/** Return the number of elements in the htrie
 *
 */
static inline CC_HINT(nonnull) int fr_htrie_num_elements(fr_htrie_t *ht)
{
	return ht->funcs.num_elements(ht->store);
}

/** Initialize an iterator
 *
 */
static inline CC_HINT(nonnull) void *fr_htrie_iter_init(fr_htrie_t *ht, fr_htrie_iter_t *iter)
{
	fr_assert(ht->funcs.iter_init != NULL);		/* not currently defined for patricia tries */

	return ht->funcs.iter_init(ht->store, iter);
}

/** Return the next element of an iterator
 *
 */
static inline CC_HINT(nonnull) void *fr_htrie_iter_next(fr_htrie_t *ht, fr_htrie_iter_t *iter)
{
	fr_assert(ht->funcs.iter_next != NULL);		/* not currently defined for patricia tries */

	return ht->funcs.iter_next(ht->store, iter);
}

static inline fr_htrie_type_t fr_htrie_hint(fr_type_t type)
{
	switch (type) {
	case FR_TYPE_STRING:
	case FR_TYPE_OCTETS:
		return FR_HTRIE_HASH;

	/* IPv4/v6 IP and prefix */
	case FR_TYPE_IP:
		return FR_HTRIE_TRIE;

	case FR_TYPE_IFID:
	case FR_TYPE_ETHERNET:
	case FR_TYPE_INTEGER:
	case FR_TYPE_FLOAT32:
	case FR_TYPE_FLOAT64:
		return FR_HTRIE_RB;

	case FR_TYPE_ATTR:
	case FR_TYPE_NON_LEAF:
		break;
	}

	return FR_HTRIE_INVALID;
}

/** Return a static string containing the type name
 *
 * @param[in] type to return name for.
 * @return name of the type
 *
 * @hidecallergraph
 */
static inline char const *fr_htrie_type_to_str(fr_htrie_type_t type)
{
	return fr_table_str_by_value(fr_htrie_type_table, type, "<INVALID>");
}

#ifdef __cplusplus
}
#endif
