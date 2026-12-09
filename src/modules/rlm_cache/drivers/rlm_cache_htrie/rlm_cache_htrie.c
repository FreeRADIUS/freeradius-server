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
 * @file rlm_cache_htrie.c
 * @brief Simple htrie based cache.
 *
 * @copyright 2024 Arran Cudbard-Bell <a.cudbardb@freeradius.org>
 * @copyright 2014 The FreeRADIUS server project
 */
#include <freeradius-devel/server/base.h>
#include <freeradius-devel/util/debug.h>
#include <freeradius-devel/util/htrie.h>
#include "../../rlm_cache.h"

static int cf_htrie_type_parse(TALLOC_CTX *ctx, void *out, void *parent, CONF_ITEM *ci, conf_parser_t const *rule);
static int cf_htrie_key_parse(TALLOC_CTX *ctx, void *out, tmpl_rules_t const *t_rules, CONF_ITEM *ci,
			      call_env_ctx_t const *cec, UNUSED call_env_parser_t const *rule);

typedef struct {
	fr_htrie_t		*cache;		//!< Tree for looking up cache keys.
	fr_heap_t		*heap;		//!< For managing entry expiry.

	pthread_mutex_t		mutex;		//!< Protect the tree from multiple readers/writers.
} rlm_cache_htrie_mutable_t;

typedef struct {
	fr_type_t			ktype;		//!< When htrie is "auto", we use this type to decide
							///< what type of tree to use.

	fr_htrie_type_t			htype;		//!< The htrie type we'll be using
	bool				htrie_auto;	//!< Whether the user wanted to automatically configure
							///< the htrie.

	rlm_cache_htrie_mutable_t	*mutable;	//!< Mutable instance data.
} rlm_cache_htrie_t;

typedef struct {
	rlm_cache_entry_t	fields;		//!< Entry data.
	fr_heap_index_t		heap_id;	//!< Offset used for expiry heap.
} rlm_cache_htrie_entry_t;

static conf_parser_t driver_config[] = {
	{ FR_CONF_OFFSET("type", rlm_cache_htrie_t, htype), .dflt = "auto",
	  .func = cf_htrie_type_parse,
	  .uctx = &(cf_table_parse_ctx_t){ .table = fr_htrie_type_table, .len = &fr_htrie_type_table_len }  },
	CONF_PARSER_TERMINATOR
};

/** Custom htrie type parsing function
 *
 * Sets a bool, so we known if the original type was "auto", so we can constantly re-evaluate
 * the htrie type based on the key type.
 */
int cf_htrie_type_parse(TALLOC_CTX *ctx, void *out, void *parent, CONF_ITEM *ci, conf_parser_t const *rule)
{
	rlm_cache_htrie_t	*inst = talloc_get_type_abort(parent, rlm_cache_htrie_t);
	int ret;

	ret = cf_table_parse_uint8(ctx, out, parent, ci, rule);
	if (unlikely(ret < 0)) return ret;

	/*
	 *	Record this now, so when we overwrite this
	 *	value later, we know to keep checking the
	 *	htrie type value for consistency.
	 */
	if (*(fr_htrie_type_t *)out == FR_HTRIE_AUTO) inst->htrie_auto = true;

	return 0;
}

/** Custom key parsing function for checking compatibility of key types
 *
 * This function does two things:
 * - It selects a htrie type based on the key type.
 * - It checks that all keys are compatible with each other.
 */
static int cf_htrie_key_parse(TALLOC_CTX *ctx, void *out, tmpl_rules_t const *t_rules, CONF_ITEM *ci,
			      call_env_ctx_t const *cec, call_env_parser_t const *rule)
{
	rlm_cache_t		const *parent = talloc_get_type_abort_const(cec->mi->data, rlm_cache_t);
	rlm_cache_htrie_t	*inst = talloc_get_type_abort(parent->driver_submodule->data, rlm_cache_htrie_t);
	tmpl_t			*key_tmpl;
	fr_type_t		our_ktype, old_ktype;
	bool			set_type = false;

	/*
	 *	Call the standard pair parsing function
	 */
	if (unlikely(call_env_parse_pair(ctx, &key_tmpl, t_rules, ci, cec, rule) < 0)) return -1;
	our_ktype = tmpl_expanded_type(key_tmpl);

	/*
	 *	We need the user to tell us what the key type is for ambiguous expansions
	 */
	if (fr_type_is_void(our_ktype)) {
		cf_log_err(ci, "Key type is unspecified.  Add a cast to set a specific type");
		return -1;
	}

	/*
	 *	If we don't have a key type already, then just set it to the first key type we see
	 */
	if (fr_type_is_void(inst->ktype) || fr_type_is_null(inst->ktype)) {
		inst->ktype = our_ktype;
		set_type = true;
	/*
	 *	Check if we can cast this key type, to the key type we've already seen
	 */
	} else if (!fr_type_cast(our_ktype, inst->ktype)) {
		cf_log_err(ci, "Incompatible key types '%s' and '%s', cast to a more broadly compatible "
			   "type such as 'string'", fr_type_to_str(inst->ktype), fr_type_to_str(our_ktype));
		return -1;
	}

	/*
	 *	See if we should promote inst->ktype
	 */
	old_ktype = inst->ktype;
	inst->ktype = fr_type_promote(inst->ktype, our_ktype);
	fr_assert(!fr_type_is_void(inst->ktype));

	/*
	 *	The user set the htrie type.  Don't replace that type
	 *	with the type for the key.
	 */
	if (!inst->htrie_auto) goto finish;

	/*
	 *	If the ktype hasn't changed, then don't bother figuring
	 *	out the htrie type.
	 */
	if ((old_ktype == inst->ktype) && !set_type) goto finish;

	/*
	 *	We need to figure out the htrie type based on the key type
	 */
	inst->htype = fr_htrie_hint(inst->ktype);
	if (inst->htype == FR_HTRIE_INVALID) {
		cf_log_err(ci, "Invalid data type '%s' for htrie key.  "
			   "Cast to another type, or manually specify 'type", fr_type_to_str(inst->ktype));
		return -1;
	}

	cf_log_info(ci, "Automatically setting htrie type to '%s' based on key type '%s'",
		    fr_htrie_type_to_str(inst->htype), fr_type_to_str(inst->ktype));

finish:
	*(void **)out = key_tmpl;
	return 0;
}

/** Compare two entries by expiry time
 *
 * There may be multiple entries with the same expiry time.
 */
static fr_cmp_ret_t cache_heap_cmp(void const *one, void const *two)
{
	rlm_cache_entry_t const *a = one, *b = two;

	return fr_unix_time_cmp(a->expires, b->expires);
}

/** Custom allocation function for the driver
 *
 * Allows allocation of cache entry structures with additional fields.
 *
 * @copydetails cache_entry_alloc_t
 */
static rlm_cache_entry_t *cache_entry_alloc(UNUSED rlm_cache_config_t const *config, UNUSED void *instance,
					    request_t *request)
{
	rlm_cache_htrie_entry_t *c;

	c = talloc_zero(NULL, rlm_cache_htrie_entry_t);
	if (!c) {
		RERROR("Failed allocating cache entry");
		return NULL;
	}

	return (rlm_cache_entry_t *)c;
}

/** Remove an entry from the tree and from the expiry heap, and free the entry
 *
 */
static void cache_entry_free(rlm_cache_htrie_mutable_t *mutable, rlm_cache_entry_t *c)
{
	fr_heap_extract(&mutable->heap, c);
	fr_htrie_delete(mutable->cache, c);
	talloc_free(c);
}

/** Signature of fr_htrie_find() and fr_htrie_find_prefix()
 */
typedef int (*cache_htrie_find_t)(void **found, fr_htrie_t *ht, void const *data);

/** Locate a cache entry with one of the htrie lookups
 *
 * @param[out] out	the entry, or NULL.
 * @param[in] mutable	Mutable instance data.
 * @param[in] request	The current request.
 * @param[in] key	to look up.
 * @param[in] find	fr_htrie_find() or fr_htrie_find_prefix().
 * @return
 *	- #CACHE_ERROR - If the lookup failed.
 *	- #CACHE_OK - If an entry was found.
 *	- #CACHE_MISS - If no entry was found.
 */
static cache_status_t cache_entry_find_with(rlm_cache_entry_t **out, rlm_cache_htrie_mutable_t *mutable,
					    request_t *request, fr_value_box_t const *key, cache_htrie_find_t find)
{
	rlm_cache_entry_t find_entry = {};
	rlm_cache_entry_t *c;

	fr_assert(mutable->cache);

	*out = NULL;

	/*
	 *	Clear out old entries
	 */
	c = fr_heap_peek(mutable->heap);
	if (c && (fr_unix_time_lt(c->expires, fr_time_to_unix_time(request->packet->timestamp)))) {
		cache_entry_free(mutable, c);
	}

	fr_value_box_copy_shallow(NULL, &find_entry.key, key);

	/*
	 *	Is there an entry for this key?
	 *
	 *	A comparator error must not read as a miss: a miss
	 *	triggers "insert as new", which would shadow the
	 *	existing entry.
	 */
	if (unlikely(find((void **)&c, mutable->cache, &find_entry) < 0)) {
		RPEDEBUG("Cache lookup failed");
		return CACHE_ERROR;
	}
	if (!c) return CACHE_MISS;

	*out = c;

	return CACHE_OK;
}

/** Locate the cache entry whose key is equal to a key
 *
 * @note handle not used except for sanity checks.
 *
 * @copydetails cache_entry_find_t
 */
static cache_status_t cache_entry_find(rlm_cache_entry_t **out, UNUSED void **rctx_out,
				       UNUSED rlm_cache_config_t const *config, void *instance,
				       request_t *request, UNUSED void *handle, fr_value_box_t const *key)
{
	rlm_cache_htrie_t *driver = talloc_get_type_abort(instance, rlm_cache_htrie_t);

	return cache_entry_find_with(out, driver->mutable, request, key, fr_htrie_find);
}

/** Locate the cache entry with the longest key which is a prefix of a key
 *
 * For example, an address finds the entry for its subnet.
 *
 * @note handle not used except for sanity checks.
 *
 * @copydetails cache_entry_find_t
 */
static cache_status_t cache_entry_find_prefix(rlm_cache_entry_t **out, UNUSED void **rctx_out,
					      UNUSED rlm_cache_config_t const *config, void *instance,
					      request_t *request, UNUSED void *handle, fr_value_box_t const *key)
{
	rlm_cache_htrie_t *driver = talloc_get_type_abort(instance, rlm_cache_htrie_t);

	return cache_entry_find_with(out, driver->mutable, request, key, fr_htrie_find_prefix);
}

/** Free the entry whose key is equal to a key, and remove the entry from the data store
 *
 * @param[in] mutable	Mutable instance data.
 * @param[in] request	The current request.
 * @param[in] key	of the entry to expire.
 * @return
 *	- #CACHE_ERROR - If the lookup failed.
 *	- #CACHE_OK - If the entry was expired.
 *	- #CACHE_MISS - If the entry didn't exist, so couldn't be expired.
 */
static cache_status_t cache_entry_expire_exact(rlm_cache_htrie_mutable_t *mutable, request_t *request,
					       fr_value_box_t const *key)
{
	rlm_cache_entry_t find = {};
	rlm_cache_entry_t *c;

	fr_value_box_copy_shallow(NULL, &find.key, key);

	if (unlikely(fr_htrie_find((void **)&c, mutable->cache, &find) < 0)) {
		RPEDEBUG("Cache lookup failed");
		return CACHE_ERROR;
	}
	if (!c) return CACHE_MISS;

	cache_entry_free(mutable, c);

	return CACHE_OK;
}

/** Free the entry whose key is equal to a key, and remove the entry from the data store
 *
 * @note handle not used except for sanity checks.
 *
 * @copydetails cache_entry_expire_t
 */
static cache_status_t cache_entry_expire(UNUSED void **rctx_out, UNUSED rlm_cache_config_t const *config, void *instance,
					 request_t *request, UNUSED void *handle,
					 fr_value_box_t const *key)
{
	rlm_cache_htrie_t *driver = talloc_get_type_abort(instance, rlm_cache_htrie_t);

	if (!request) return CACHE_ERROR;

	return cache_entry_expire_exact(driver->mutable, request, key);
}

/** Free every entry whose key begins with a key, and remove the entries from the data store
 *
 * Returns #CACHE_OK if at least one entry was expired, and #CACHE_MISS
 * if no entry began with the key.
 *
 * @note handle not used except for sanity checks.
 *
 * @copydetails cache_entry_expire_t
 */
static cache_status_t cache_entry_expire_prefix(UNUSED void **rctx_out, UNUSED rlm_cache_config_t const *config,
						void *instance, request_t *request, UNUSED void *handle,
						fr_value_box_t const *key)
{
	rlm_cache_htrie_t		*driver = talloc_get_type_abort(instance, rlm_cache_htrie_t);
	rlm_cache_htrie_mutable_t	*mutable = driver->mutable;
	rlm_cache_entry_t		find = {};
	rlm_cache_entry_t		*c;
	uint64_t			expired = 0;

	if (!request) return CACHE_ERROR;

	fr_value_box_copy_shallow(NULL, &find.key, key);

	for (;;) {
		if (unlikely(fr_htrie_first_prefix((void **)&c, mutable->cache, &find) < 0)) {
			RPEDEBUG("Cache lookup failed");
			return CACHE_ERROR;
		}
		if (!c) break;

		cache_entry_free(mutable, c);
		expired++;
	}

	RDEBUG3("Expired %" PRIu64 " entries by prefix", expired);

	return expired ? CACHE_OK : CACHE_MISS;
}

/** Insert a new entry into the data store
 *
 * @note handle not used except for sanity checks.
 *
 * @copydetails cache_entry_insert_t
 */
static cache_status_t cache_entry_insert(UNUSED void **rctx_out, UNUSED rlm_cache_config_t const *config, void *instance,
					 request_t *request, NDEBUG_UNUSED void *handle,
					 rlm_cache_entry_t const *c)
{
	cache_status_t status;

	rlm_cache_htrie_t *driver = talloc_get_type_abort(instance, rlm_cache_htrie_t);
	rlm_cache_htrie_mutable_t *mutable = driver->mutable;

	fr_assert(handle == request);

	if (!request) return CACHE_ERROR;

	/*
	 *	Allow overwriting.  Only the entry with the same key is
	 *	in the way, so expire that entry and no other.
	 */
	if (fr_htrie_insert(mutable->cache, c) != 0) {
		status = cache_entry_expire_exact(mutable, request, &c->key);
		if ((status != CACHE_OK) && !fr_cond_assert(0)) return CACHE_ERROR;

		if (fr_htrie_insert(mutable->cache, c) != 0) {
			RERROR("Failed adding entry");

			return CACHE_ERROR;
		}
	}

	if (fr_heap_insert(&mutable->heap, UNCONST(rlm_cache_entry_t *, c)) < 0) {
		fr_htrie_delete(mutable->cache, c);
		RERROR("Failed adding entry to expiry heap");

		return CACHE_ERROR;
	}

	return CACHE_OK;
}

/** Update the TTL of an entry
 *
 * @note handle not used except for sanity checks.
 *
 * @copydetails cache_entry_set_ttl_t
 */
static cache_status_t cache_entry_set_ttl(UNUSED rlm_cache_config_t const *config, void *instance,
					  request_t *request, UNUSED void *handle,
					  rlm_cache_entry_t *c)
{
	rlm_cache_htrie_t *driver = talloc_get_type_abort(instance, rlm_cache_htrie_t);
	rlm_cache_htrie_mutable_t *mutable = driver->mutable;

#ifdef NDEBUG
	if (!request) return CACHE_ERROR;
#endif

	if (!fr_cond_assert(fr_heap_extract(&mutable->heap, c) == 0)) {
		RERROR("Entry not in heap");
		return CACHE_ERROR;
	}

	if (fr_heap_insert(&mutable->heap, c) < 0) {
		fr_htrie_delete(mutable->cache, c);	/* make sure we don't leak entries... */
		RERROR("Failed updating entry TTL.  Entry was forcefully expired");
		return CACHE_ERROR;
	}
	return CACHE_OK;
}

/** Return the number of entries in the cache
 *
 * @note handle not used except for sanity checks.
 *
 * @copydetails cache_entry_count_t
 */
static uint64_t cache_entry_count(UNUSED rlm_cache_config_t const *config, void *instance,
				  request_t *request, UNUSED void *handle)
{
	rlm_cache_htrie_t *driver = talloc_get_type_abort(instance, rlm_cache_htrie_t);

	if (!request) return CACHE_ERROR;

	return fr_htrie_num_elements(driver->mutable->cache);
}

/** Match by prefix for a prefix trie when the user did not choose
 *
 * A cache whose key is a subnet then finds the subnet for an address
 * without more configuration.
 *
 * @copydetails cache_match_default_t
 */
static cache_match_t cache_match_default(UNUSED rlm_cache_config_t const *config, void *instance)
{
	rlm_cache_htrie_t *driver = talloc_get_type_abort(instance, rlm_cache_htrie_t);

	return (driver->htype == FR_HTRIE_TRIE) ? CACHE_MATCH_PREFIX : CACHE_MATCH_EXACT;
}

/** Lock the htrie
 *
 * @note handle not used except for sanity checks.
 *
 * @copydetails cache_acquire_t
 */
static int cache_acquire(void **handle, UNUSED rlm_cache_config_t const *config, void *instance,
			 request_t *request)
{
	rlm_cache_htrie_t *driver = talloc_get_type_abort(instance, rlm_cache_htrie_t);

	pthread_mutex_lock(&driver->mutable->mutex);

	*handle = request;		/* handle is unused, this is just for sanity checking */

	RDEBUG3("Mutex acquired");

	return 0;
}

/** Release an entry unlocking any mutexes
 *
 * @note handle not used except for sanity checks.
 *
 * @copydetails cache_release_t
 */
static void cache_release(UNUSED rlm_cache_config_t const *config, void *instance, request_t *request,
			  UNUSED rlm_cache_handle_t *handle)
{
	rlm_cache_htrie_t *driver = talloc_get_type_abort(instance, rlm_cache_htrie_t);

	pthread_mutex_unlock(&driver->mutable->mutex);

	RDEBUG3("Mutex released");
}

/** Cleanup a cache_htrie instance
 *
 */
static int mod_detach(module_detach_ctx_t const *mctx)
{
	rlm_cache_htrie_t *driver = talloc_get_type_abort(mctx->mi->data, rlm_cache_htrie_t);
	rlm_cache_htrie_mutable_t *mutable = driver->mutable;

	if (!mutable) return 0;

	if (mutable->cache) {
		rlm_cache_entry_t *c;

		while ((c = fr_heap_peek(mutable->heap))) cache_entry_free(mutable, c);
	}

	pthread_mutex_destroy(&mutable->mutex);
	talloc_free(mutable);

	return 0;
}

static fr_cmp_ret_t _value_cmp(void const *a, void const *b) {
	fr_value_box_t	const *one = a;
	fr_value_box_t	const *two = b;
	return fr_value_box_cmp(one, two);
}

/** Create a new cache_htrie instance
 *
 * @param[in] mctx		Data required for instantiation.
 * @return
 *	- 0 on success.
 *	- -1 on failure.
 */
static int mod_instantiate(module_inst_ctx_t const *mctx)
{
	rlm_cache_htrie_t		*driver = talloc_get_type_abort(mctx->mi->data, rlm_cache_htrie_t);
	rlm_cache_t const		*cache = talloc_get_type_abort_const(mctx->mi->parent->data, rlm_cache_t);
	rlm_cache_htrie_mutable_t	*mutable;
	int ret;

	/*
	 *	An instance with htype of FR_HTRIE_AUTO has not been used
	 *	in any policy - so instantiation can be short circuited.
	 */
	if (driver->htype == FR_HTRIE_AUTO) return 0;

	/*
	 *	Only a prefix trie orders the keys by prefix.  A key of
	 *	type string or octets gets a hash when the type is
	 *	"auto", so the user must ask for a trie.
	 */
	if (((cache->config.match_load == CACHE_MATCH_PREFIX) || (cache->config.match_store == CACHE_MATCH_PREFIX) ||
	     (cache->config.match_clear == CACHE_MATCH_PREFIX)) && (driver->htype != FR_HTRIE_TRIE)) {
		cf_log_err(mctx->mi->conf, "Refusing 'match { ... = prefix }' with htrie type '%s'.  Set 'type = trie'",
			   fr_htrie_type_to_str(driver->htype));
		return -1;
	}

	MEM(mutable = talloc_zero(NULL, rlm_cache_htrie_mutable_t));

	/*
	 *	The cache.
	 */
	mutable->cache = fr_htrie_alloc(mutable, driver->htype,
				       (fr_hash_t)fr_value_box_hash,
				       _value_cmp,
				       (fr_trie_key_t)fr_value_box_to_key, NULL);
	if (!mutable->cache) {
		PERROR("Failed to create cache");
	error:
		talloc_free(mutable);
		return -1;
	}

	/*
	 *	The heap of entries to expire.
	 */
	mutable->heap = fr_heap_talloc_alloc(mutable, cache_heap_cmp, rlm_cache_htrie_entry_t, heap_id, 0);
	if (!mutable->heap) {
		ERROR("Failed to create heap for the cache");
		goto error;
	}

	if ((ret = pthread_mutex_init(&mutable->mutex, NULL)) < 0) {
		ERROR("Failed initializing mutex: %s", fr_syserror(ret));
		goto error;
	}

	driver->mutable = mutable;

	return 0;
}

extern rlm_cache_driver_t rlm_cache_htrie;
rlm_cache_driver_t rlm_cache_htrie = {
	.common = {
		.magic		= MODULE_MAGIC_INIT,
		.name		= "cache_htrie",
		.config		= driver_config,
		.instantiate	= mod_instantiate,
		.detach		= mod_detach,
		.inst_size	= sizeof(rlm_cache_htrie_t),
		.inst_type	= "rlm_cache_htrie_t",
	},
	.alloc		= cache_entry_alloc,

	.find		= cache_entry_find,
	.find_prefix	= cache_entry_find_prefix,
	.insert		= cache_entry_insert,
	.expire		= cache_entry_expire,
	.expire_prefix	= cache_entry_expire_prefix,
	.set_ttl	= cache_entry_set_ttl,
	.count		= cache_entry_count,

	.match_default	= cache_match_default,

	.acquire	= cache_acquire,
	.release	= cache_release,

	.key_parse	= cf_htrie_key_parse
};
