/*
 *   This program is is free software; you can redistribute it and/or modify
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
 * @file rlm_rate_limit.c
 * @brief Rate limiting processing following rejects
 *
 * @copyright 2026 Network RADIUS SAS (legal@networkradius.com)
 */
RCSID("$Id$")

#include <freeradius-devel/server/base.h>
#include <freeradius-devel/server/module_rlm.h>
#include <freeradius-devel/io/listen.h>

extern module_rlm_t rlm_rate_limit;

/*
 *	The default configuration will use all 256 subtables, but may
 *	be configured to use fewer to simplify testing
 */
#define MAX_NUM_SUBTABLES		(256)

/*
 *	A subtable, together with an associated expiry list and mutex.
 */
typedef struct {
	int			id;
	fr_rb_tree_t		*tree;
	fr_dlist_head_t		expiry_list;
	fr_time_t		last_checked;
#ifdef HAVE_PTHREAD_H
	pthread_mutex_t		mutex;
#endif
} rlm_rate_limit_table_t;

typedef struct {
	char				*key;
	size_t				key_len;

	fr_time_t			expires;

	int				last_id;	//!< Track the last RADIUS ID for the last request to
							///< differentiate retransmissions versus new requests (at
							///< least for serialised authentication attempts).

	fr_time_t			last_reject;	//!< Time that last reject was processed.

	fr_time_t			last_request;	//!< Time that last request was received from the client.

	bool				active;		//!< We only actively suppress after processing two
							///< Access-Rejects within the same second.

	uint32_t       			count;		//!< Rough count of number of times the rate has been
							///< exceeded since suppression began.

	rlm_rate_limit_table_t		*table;		//!< Table containing this entry so we can lookup relevant
							///< expiry_list and mutex during rbtree callbacks

	fr_dlist_t			entry;		//!< In expiry list.
	fr_rb_node_t			node;		//!< In lookup tree.
} rlm_rate_limit_entry_t;

typedef struct {
	rlm_rate_limit_table_t		tables[MAX_NUM_SUBTABLES];
} rlm_rate_limit_mutable_t;

typedef struct {
	uint32_t			max_entries;
	fr_time_delta_t			idle_timeout;
	uint32_t			num_subtables;
	uint32_t			count;
	fr_time_delta_t			window;
	rlm_rate_limit_mutable_t	*mutable;
} rlm_rate_limit_t;

typedef struct {
	fr_value_box_t			username;
	fr_value_box_t			device;
	tmpl_t 				*reply_attr;
} rate_limit_env_t;

static const call_env_method_t method_env = {
	FR_CALL_ENV_METHOD_OUT(rate_limit_env_t),
	.env = (call_env_parser_t[]) {
		{ FR_CALL_ENV_OFFSET("username", FR_TYPE_STRING, CALL_ENV_FLAG_BARE_WORD_ATTRIBUTE | CALL_ENV_FLAG_NULLABLE, rate_limit_env_t, username),
			.pair.dflt = "User-Name", .pair.dflt_quote = T_BARE_WORD },
		{ FR_CALL_ENV_OFFSET("device", FR_TYPE_STRING, CALL_ENV_FLAG_BARE_WORD_ATTRIBUTE | CALL_ENV_FLAG_NULLABLE, rate_limit_env_t, device),
			.pair.dflt = "Calling-Station-Id", .pair.dflt_quote = T_BARE_WORD },
		{ FR_CALL_ENV_PARSE_ONLY_OFFSET("reply_attr", FR_TYPE_STRING, CALL_ENV_FLAG_ATTRIBUTE, rate_limit_env_t, reply_attr) },
		CALL_ENV_TERMINATOR
	},
};

static const conf_parser_t module_config[] = {
	{ FR_CONF_OFFSET("max_entries", rlm_rate_limit_t, max_entries), .dflt = "2048" },
	{ FR_CONF_OFFSET("idle_timeout", rlm_rate_limit_t, idle_timeout), .dflt = "10s" },
	{ FR_CONF_OFFSET_FLAGS("num_subtables", CONF_FLAG_HIDDEN, rlm_rate_limit_t, num_subtables), .dflt = "256" },
	{ FR_CONF_OFFSET("window", rlm_rate_limit_t, window), .dflt = "1s"},
	{ FR_CONF_OFFSET("count", rlm_rate_limit_t, count), .dflt = "1"},
	CONF_PARSER_TERMINATOR
};

static fr_dict_t const *dict_freeradius;

extern fr_dict_autoload_t rlm_rate_limit_dict[];
fr_dict_autoload_t rlm_rate_limit_dict[] = {
	{ .out = &dict_freeradius, .proto = "freeradius" },
	DICT_AUTOLOAD_TERMINATOR
};

static fr_dict_attr_t const *attr_rate_limit;

extern fr_dict_attr_autoload_t rlm_rate_limit_dict_attr[];
fr_dict_attr_autoload_t rlm_rate_limit_dict_attr[] = {
	{ .out = &attr_rate_limit, .name = "Rate-Limit", .type = FR_TYPE_BOOL, .dict = &dict_freeradius },
	DICT_AUTOLOAD_TERMINATOR
};

static rlm_rate_limit_table_t* derive_key_and_table(request_t *request, rlm_rate_limit_t *inst, rate_limit_env_t *env,
						    char *key, size_t *key_len) {

	uint32_t	hash;
	char		hash_hex[9];
	char		*p;

	fr_assert(*key_len >= 6);	/* Satisfy analyser */

	if (env->username.type != FR_TYPE_STRING) {
		RDEBUG2("Not rate limiting a request without a username");
		return NULL;
	}
	if (env->device.type != FR_TYPE_STRING) {
		RDEBUG2("Not rate limiting a request without a device");
		return NULL;
	}

	/*
	 *	Should not happen since the buffer we are given is sufficient: 512 = 253 + 253 + 6
	 *	The actual key uses 6 (hash prefix) + 1 (len) + vp1 + 1 (len) + vp2 = 8 + vp1 + vp2
	 */
	if (unlikely(8 + env->username.vb_length + env->device.vb_length > *key_len)) {
		RDEBUG("Not rate limiting a request where the key expansion is too large.");
		return NULL;
	}

	/*
	 *	key will be "HHHHHHL{username}L{device}"
	 *
	 *	We prefix the key with a hash of the username and
	 *	device, which makes the RB tree generally
	 *	much more balanced.
	 *
	 *	We prefix the username and device strings
	 *	with their lengths, so that we can later print out
	 *	information about the keys which are limited or not
	 *	limited.
	 */
	p = key + 6;
	*(p++) = env->username.vb_length;
	memcpy(p, env->username.vb_strvalue, env->username.vb_length);
	p += env->username.vb_length;

	*(p++) = env->device.vb_length;
	memcpy(p, env->device.vb_strvalue, env->device.vb_length);
	*key_len = 8 + env->username.vb_length + env->device.vb_length;

	/*
	 *	Stable map of the key to a 4-octet value. Provides
	 *	a better distribution of keys in the RB tree.
	 */
	hash = fr_hash(key + 6, (*key_len) - 6);

	/*
	 *	First three octets are used as a prefix of the key,
	 *	since usernames have much in common.
	 */
	snprintf(hash_hex, 9, "%08X", hash);
	memcpy(key, hash_hex, 6);

	/*
	 *	The last octet used to pick one of the tables.
	 */
	return &inst->mutable->tables[(hash & 0xff) % inst->num_subtables];

}

/*
 *	Check whether we have recently seen repeated Access-Rejects for this username
 *      and device, and if this is a new request then return reject.
 */
static unlang_action_t CC_HINT(nonnull) mod_check(unlang_result_t *p_result, module_ctx_t const *mctx, request_t *request)
{
	rlm_rate_limit_t	*inst = talloc_get_type_abort(mctx->mi->data, rlm_rate_limit_t);
	rate_limit_env_t	*env = talloc_get_type_abort(mctx->env_data, rate_limit_env_t);
	char			key[512 + 8];
	size_t			key_len = sizeof(key);
	rlm_rate_limit_table_t	*table;
	rlm_rate_limit_entry_t	*entry, my_entry;

	/*
	 *	Nothing in the packet lets us find the correct table.
	 */
	if (!(table = derive_key_and_table(request, inst, env, key, &key_len))) RETURN_UNLANG_NOOP;

	my_entry.key = key;
	my_entry.key_len = key_len;

	pthread_mutex_lock(&table->mutex);

	fr_rb_find((void **)&entry, table->tree, &my_entry);

	/*
	 *	If nothing is found, then once a second we clean up
	 *	old entries.
	 */
	if (!entry) {
		fr_time_t now;

		if (fr_rb_num_elements(table->tree) == 0) {
			pthread_mutex_unlock(&table->mutex);
			RETURN_UNLANG_NOOP;
		}

		/*
		 *	We've already cleaned up the list this second,
		 *	don't do it again.
		 */
		if (fr_time_to_sec(table->last_checked) == fr_time_to_sec(request->async->recv_time)) {
			pthread_mutex_unlock(&table->mutex);
			RETURN_UNLANG_NOOP;
		}

		/*
		 *	Grab the first entry, and see if it has
		 *	expired.
		 */
		entry = fr_dlist_head(&table->expiry_list);

		table->last_checked = now = fr_time();

		if (!entry || fr_time_gt(entry->expires, now)) {
			pthread_mutex_unlock(&table->mutex);
			RETURN_UNLANG_NOOP;
		}

		/*
		 *	Delete the entry.
		 */
		fr_dlist_remove(&table->expiry_list, entry);
		goto expires;
	}

	if (fr_time_lteq(entry->expires, request->async->recv_time)) {
		char const *name, *device;

		fr_dlist_remove(&table->expiry_list, entry);

	expires:
		name = entry->key + 6;
		device = name + *name + 1;

		if (entry->active) INFO("Rate-Limit expired for username = %.*s, device = %.*s",
					(int) *name, name + 1, (int) *device, device + 1);

		fr_rb_delete(table->tree, entry);
		pthread_mutex_unlock(&table->mutex);
		RETURN_UNLANG_NOOP;
	}

	/*
	 *	Limit only when active and for new requests, not for
	 *	retransmissions.
	 */
	if (!entry->active || (entry->last_id == request->packet->id)) {
		pthread_mutex_unlock(&table->mutex);
		RETURN_UNLANG_NOOP;
	}

	/*
	 *	Don't rate limit packets which are outside of the window.
	 */
	if (fr_time_delta_gt(fr_time_sub(request->async->recv_time, entry->last_request), inst->window)) {
		entry->last_request = request->async->recv_time;
		entry->active = false;
		entry->count = 0;
		pthread_mutex_unlock(&table->mutex);
		RETURN_UNLANG_NOOP;
	}

	entry->last_request = request->async->recv_time;

	/*
	 *	Don't rate limit until we get enough hits.
	 */
	if (entry->count < inst->count) {
		pthread_mutex_unlock(&table->mutex);
		RETURN_UNLANG_NOOP;
	}

	entry->count++;
	RDEBUG2("Active rate limit entry %.*s (%d) matched for new request. "
		"Instance %u.", 6, entry->key, entry->table->id, entry->count);

	/*
	 *	Extend the suppression period for misbehaving devices that are continuing
	 *	to send rapid requests (within the same second), i.e. they are not waiting
	 *	for our (delayed) responses.
	 *
	 *	We don't do this unless the requests are very
	 *	frequent, otherwise suppression would continue for so
	 *	long as the end stations continues to periodically
	 *	retry, which is likely not what we want.
	 */
	if (fr_time_to_sec(entry->expires) < fr_time_to_sec(fr_time_add(request->async->recv_time, inst->idle_timeout))) {
		entry->expires = fr_time_add(request->async->recv_time, inst->idle_timeout);

		fr_dlist_remove(&table->expiry_list, entry);
		fr_dlist_insert_tail(&table->expiry_list, entry);
		RDEBUG3("Active rate limit entry %.*s (%d) extended", 6, entry->key, entry->table->id);
	}

	pthread_mutex_unlock(&table->mutex);

	if (env->reply_attr) {
		tmpl_t	reply_rhs;
		map_t	reply_map = (map_t) {
			.lhs = env->reply_attr,
			.op = T_OP_SET,
			.rhs = &reply_rhs
		};

		tmpl_init_shallow(&reply_rhs, TMPL_TYPE_DATA, T_BARE_WORD, "", 0, NULL);
		fr_value_box_strdup_shallow(&reply_map.rhs->data.literal, NULL, "Rate limit exceeded", false);
		if (map_to_request(request, &reply_map, map_to_vp, NULL) < 0) {
			REDEBUG("Failed creating Reply-Message");
		}
	}

	RETURN_UNLANG_REJECT;
}

/*
 *	Record events for (username + device) a key and store the ID.
 *
 *      Trigger suppression after receiving two events within the same second.
 */
static unlang_action_t CC_HINT(nonnull) mod_store(unlang_result_t *p_result, module_ctx_t const *mctx, request_t *request)
{
	rlm_rate_limit_t	*inst = talloc_get_type_abort(mctx->mi->data, rlm_rate_limit_t);
	rate_limit_env_t	*env = talloc_get_type_abort(mctx->env_data, rate_limit_env_t);
	char			key[512 + 8];
	size_t			key_len = sizeof(key);
	rlm_rate_limit_table_t	*table;
	rlm_rate_limit_entry_t	*entry, my_entry;

	if (!(table = derive_key_and_table(request, inst, env, key, &key_len))) RETURN_UNLANG_NOOP;

	my_entry.key = (char *)key;
	my_entry.key_len = key_len;

	pthread_mutex_lock(&table->mutex);

	fr_rb_find((void **)&entry, table->tree, &my_entry);
	if (!entry) {

		/*
		 *	Too many entries in the table.  Delete the oldest one.
		 */
		if (fr_rb_num_elements(table->tree) > inst->max_entries) {
			rlm_rate_limit_entry_t *old;

			old = fr_dlist_head(&table->expiry_list);
			if (old) {
				fr_dlist_remove(&table->expiry_list, old);
				fr_rb_delete(table->tree, old);
			}
		}

		MEM(entry = talloc(NULL, rlm_rate_limit_entry_t));

		*entry = (rlm_rate_limit_entry_t) {
			.key_len = key_len,
			.table = table,
			.active = false,
			.count = 1,
			.last_id = request->packet->id
		};

		MEM(entry->key = talloc_memdup(entry, key, key_len));

		entry->last_request = entry->last_reject = request->async->recv_time;

		/*
		 *	Initial expiry time set to the window within which `count`
		 *	events need to occur in order to activate the entry.
		 */
		entry->expires = fr_time_add(request->async->recv_time, inst->window);

		/*
		 *	Save it.
		 */
		if (fr_rb_insert(table->tree, entry) != 0) {
			pthread_mutex_unlock(&table->mutex);
			talloc_free(entry);
			RETURN_UNLANG_FAIL;
		}
		RDEBUG3("Inactive rate limit entry %.*s (%d) saved", 6, entry->key, entry->table->id);

	} else {

		/*
		 *	Trigger suppression after `count` events for different requests
		 *	(not retransmissions) are received within the same window.
		 */
		if (!entry->active && (entry->last_id != request->packet->id) &&
		    fr_time_gt(entry->expires, request->async->recv_time)) {

			entry->count++;

			if (entry->count >= inst->count) {
				fr_pair_t	*vp;
				char const	*name, *device;

				RDEBUG2("Rate limit entry %.*s (%d) activated", 6, entry->key, entry->table->id);
				MEM(pair_append_control(&vp, attr_rate_limit) == 0);
				vp->vp_bool = true;

				name = entry->key + 6;
				device = name + *name + 1;
				entry->active = true;

				INFO("Rate-Limit enabled for username = %.*s, device = %.*s",
				     (int) *name, name + 1,
				     (int) *device, device + 1);
			}
		} else {
			RDEBUG3("Rate limit entry %.*s (%d) updated", 6, entry->key, entry->table->id);
		}

		entry->last_request = entry->last_reject = request->async->recv_time;
		entry->last_id = request->packet->id;

		if (entry->active) entry->expires = fr_time_add(request->async->recv_time, inst->idle_timeout);
	}

	fr_dlist_remove(&table->expiry_list, entry);
	fr_dlist_insert_tail(&table->expiry_list, entry);
	pthread_mutex_unlock(&table->mutex);

	RETURN_UNLANG_OK;
}

static fr_cmp_ret_t cmp_table_entry(void const *one, void const *two)
{
	rlm_rate_limit_entry_t const *a = (rlm_rate_limit_entry_t const *) one;
	rlm_rate_limit_entry_t const *b = (rlm_rate_limit_entry_t const *) two;
	fr_cmp_ret_t rcode;

	rcode = CMP(a->key_len, b->key_len);
	if (rcode != 0) return rcode;

	return CMP(memcmp(a->key, b->key, a->key_len), 0);
}

/*
 *	Called from fr_rb_delete (under table->mutex) or
 *	when the tree is freed during mod_detach (no concurrent access).
 *
 *	The caller must have already unlinked the entry from the
 *	dlist, or be in a context where no mutex is needed (detach).
 *	The fr_dlist_entry_unlink here handles the detach case and
 *	is a safe no-op if the entry was already unlinked.
 */
static void free_table_entry(void *data)
{
	rlm_rate_limit_entry_t *entry = (rlm_rate_limit_entry_t *) data;

	fr_dlist_entry_unlink(&entry->entry);
	talloc_free(entry);
}

static int mod_instantiate(module_inst_ctx_t const *mctx)
{
	rlm_rate_limit_t *inst = talloc_get_type_abort(mctx->mi->data, rlm_rate_limit_t);
	int i;

	FR_INTEGER_BOUND_CHECK("max_entries", inst->max_entries, <=, ((uint32_t) 1) << 20);
	FR_INTEGER_BOUND_CHECK("max_entries", inst->max_entries, >=, 1);

	FR_TIME_DELTA_BOUND_CHECK("idle_timeout", inst->idle_timeout, <=, fr_time_delta_from_sec(60));
	FR_TIME_DELTA_BOUND_CHECK("idle_timeout", inst->idle_timeout, >=, fr_time_delta_from_sec(1));

	FR_TIME_DELTA_BOUND_CHECK("window", inst->window, >=, fr_time_delta_from_sec(1));
	FR_TIME_DELTA_BOUND_CHECK("window", inst->window, <=, fr_time_delta_from_sec(5));

	FR_INTEGER_BOUND_CHECK("count", inst->count, >=, 1);
	FR_INTEGER_BOUND_CHECK("count", inst->count, <=, 5);

	FR_INTEGER_BOUND_CHECK("num_subtables", inst->num_subtables, <=, MAX_NUM_SUBTABLES);
	FR_INTEGER_BOUND_CHECK("num_subtables", inst->num_subtables, >=, 1);

	/*
	 *	Don't worry the user about sub-tables.
	 */
	inst->max_entries /= inst->num_subtables;

	MEM(inst->mutable = talloc(NULL, rlm_rate_limit_mutable_t));

	/*
	 *	Create a set of tables containing an rbtree, with
	 *	associated expiry list and mutex
	 *
	 *	Multiple such structures mitigates lock contention.
	 */
	for (i = 0; i < (int)inst->num_subtables; i++) {

		rlm_rate_limit_table_t *table = &inst->mutable->tables[i];

		table->id = i;

		if (!(table->tree = fr_rb_inline_talloc_alloc(inst->mutable, rlm_rate_limit_entry_t, node,
							      cmp_table_entry, free_table_entry))) {
			cf_log_err(mctx->mi->conf, "Failed creating internal data structure for tracking table %d", i);
			goto fail;
		}

		fr_dlist_init(&table->expiry_list, rlm_rate_limit_entry_t, entry);
#ifdef HAVE_PTHREAD_H
		if (pthread_mutex_init(&table->mutex, NULL) < 0) {
			talloc_free(table->tree);		/* We just allocated this */
			cf_log_err(mctx->mi->conf, "Failed creating mutex for tracking table %d", i);
			goto fail;
		}
#endif

	}

	return 0;

fail:

	/*
	 *  Release what we allocated prior to failure.
	 *
	 */
	for (i--; i >= 0; i--) {
#ifdef HAVE_PTHREAD_H
		pthread_mutex_destroy(&inst->mutable->tables[i].mutex);
#endif
		talloc_free(inst->mutable->tables[i].tree);
	}

	TALLOC_FREE(inst->mutable);

	return -1;

}

static int mod_detach(module_detach_ctx_t const *mctx)
{
	rlm_rate_limit_t *inst = talloc_get_type_abort(mctx->mi->data, rlm_rate_limit_t);
	int i;

	for (i = 0; i < (int)inst->num_subtables; i++) {
#ifdef HAVE_PTHREAD_H
		pthread_mutex_destroy(&inst->mutable->tables[i].mutex);
#endif
		talloc_free(inst->mutable->tables[i].tree);
	}

	talloc_free(inst->mutable);

	return 0;
}

/*
 *	The module name should be the only globally exported symbol.
 *	That is, everything else should be 'static'.
 *
 *	If the module needs to temporarily modify it's instantiation
 *	data, the type should be changed to MODULE_TYPE_THREAD_UNSAFE.
 *	The server will then take care of ensuring that the module
 *	is single-threaded.
 */
module_rlm_t rlm_rate_limit = {
	.common = {
		.magic		= MODULE_MAGIC_INIT,
		.name		= "rate_limit",
		.inst_size	= sizeof(rlm_rate_limit_t),
		.config		= module_config,
		.instantiate	= mod_instantiate,
		.detach		= mod_detach,
	},
	.method_group = {
		.bindings = (module_method_binding_t[]){
			{ .section = SECTION_NAME("check", CF_IDENT_ANY), .method = mod_check, .method_env = &method_env },
			{ .section = SECTION_NAME("store", CF_IDENT_ANY), .method = mod_store, .method_env = &method_env },

			{ .section = SECTION_NAME("recv", CF_IDENT_ANY), .method = mod_check, .method_env = &method_env },
			{ .section = SECTION_NAME("send", CF_IDENT_ANY), .method = mod_store, .method_env = &method_env },

			MODULE_BINDING_TERMINATOR
		}
	}
};
