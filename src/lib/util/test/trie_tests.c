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

/** Tests for the trie data structure
 *
 * @file src/lib/util/test/trie_tests.c
 *
 * @copyright 2026 Network RADIUS SAS (legal@networkradius.com)
 */
#include "acutest_common_init.h"
#include "acutest_helpers.h"

#include <freeradius-devel/util/trie.h>
#include <freeradius-devel/util/htrie.h>
#include <freeradius-devel/util/inet.h>

/*
 *	Test basic trie creation.
 */
static void test_trie_alloc(void)
{
	fr_trie_t *ft;

	ft = fr_trie_alloc(NULL, NULL, NULL);
	TEST_ASSERT(ft != NULL);

	talloc_free(ft);
}

/*
 *	Test insert and exact lookup by key.
 */
static void test_trie_insert_lookup(void)
{
	fr_trie_t	*ft;
	char const     	*data1 = "hello";
	char const	*data2 = "world";
	char const	*data3 = "test";
	void		*found;
	uint8_t		key1[4] = { 10, 0, 0, 0 };
	uint8_t		key2[4] = { 10, 0, 1, 0 };
	uint8_t		key3[4] = { 192, 168, 0, 0 };
	uint8_t		missing[4] = { 172, 16, 0, 0 };

	ft = fr_trie_alloc(NULL, NULL, NULL);
	TEST_ASSERT(ft != NULL);

	TEST_CASE("Insert keys");
	TEST_CHECK(fr_trie_insert_by_key(ft, key1, 32, data1) == 0);
	TEST_CHECK(fr_trie_insert_by_key(ft, key2, 32, data2) == 0);
	TEST_CHECK(fr_trie_insert_by_key(ft, key3, 32, data3) == 0);

	TEST_CASE("Exact lookup finds correct data");
	found = fr_trie_find_prefix_by_key(ft, key1, 32);
	TEST_CHECK(found == data1);

	found = fr_trie_find_prefix_by_key(ft, key2, 32);
	TEST_CHECK(found == data2);

	found = fr_trie_find_prefix_by_key(ft, key3, 32);
	TEST_CHECK(found == data3);

	TEST_CASE("Lookup non-existent key returns NULL");
	found = fr_trie_find_prefix_by_key(ft, missing, 32);
	TEST_CHECK(found == NULL);

	talloc_free(ft);
}

/*
 *	Test duplicate insertion fails.
 */
static void test_trie_insert_duplicate(void)
{
	fr_trie_t	*ft;
	char const	*data1 = "first";
	char const	*data2 = "second";
	uint8_t		key[4] = { 10, 0, 0, 1 };

	ft = fr_trie_alloc(NULL, NULL, NULL);
	TEST_ASSERT(ft != NULL);

	TEST_CASE("First insert succeeds");
	TEST_CHECK(fr_trie_insert_by_key(ft, key, 32, data1) == 0);

	TEST_CASE("Duplicate insert fails");
	TEST_CHECK(fr_trie_insert_by_key(ft, key, 32, data2) < 0);

	TEST_CASE("Original data is preserved");
	TEST_CHECK(fr_trie_find_prefix_by_key(ft, key, 32) == data1);

	talloc_free(ft);
}

/*
 *	Test prefix (longest match) lookups.
 */
static void test_trie_longest_prefix(void)
{
	fr_trie_t	*ft;
	char const	*net8  = "10/8";
	char const	*net16 = "10.0/16";
	char const	*net24 = "10.0.0/24";
	void		*found;

	ft = fr_trie_alloc(NULL, NULL, NULL);
	TEST_ASSERT(ft != NULL);

	/*
	 *	Insert prefixes of different lengths.
	 *	10.0.0.0/8, 10.0.0.0/16, 10.0.0/24
	 */
	TEST_CASE("Insert and find overlapping prefixes of 3 different lengths");
	{
		uint8_t	k8[]  = { 10 };
		uint8_t	k16[] = { 10, 0 };
		uint8_t	k24[] = { 10, 0, 0 };

		TEST_CHECK(fr_trie_insert_by_key(ft, k8, 8, net8) == 0);
		found = fr_trie_find_by_key(ft, k8, 8);
		TEST_CHECK(found == net8);

		TEST_CHECK(fr_trie_insert_by_key(ft, k16, 16, net16) == 0);
		found = fr_trie_find_by_key(ft, k8, 8);
		TEST_CHECK(found == net8);
		found = fr_trie_find_by_key(ft, k16, 16);
		TEST_CHECK(found == net16);

		TEST_CHECK(fr_trie_insert_by_key(ft, k24, 24, net24) == 0);
		found = fr_trie_find_by_key(ft, k8, 8);
		TEST_CHECK(found == net8);
		found = fr_trie_find_by_key(ft, k16, 16);
		TEST_CHECK(found == net16);
		found = fr_trie_find_by_key(ft, k24, 24);
		TEST_CHECK(found == net24);
	}

	TEST_CASE("Longest prefix lookup for 10.0.0.5 returns 10.0.0/24");
	{
		uint8_t host[] = { 10, 0, 0, 5 };
		found = fr_trie_find_prefix_by_key(ft, host, 32);
		TEST_CHECK(found == net24);
	}

	TEST_CASE("Longest prefix lookup for 10.0.1.5 returns 10.0/16");
	{
		uint8_t host[] = { 10, 0, 1, 5 };
		found = fr_trie_find_prefix_by_key(ft, host, 32);
		TEST_CHECK(found == net16);
	}

	TEST_CASE("Longest prefix lookup for 10.1.0.1 returns 10/8");
	{
		uint8_t host[] = { 10, 1, 0, 1 };
		found = fr_trie_find_prefix_by_key(ft, host, 32);
		TEST_CHECK(found == net8);
	}

	TEST_CASE("No match for 192.168.0.1");
	{
		uint8_t host[] = { 192, 168, 0, 1 };
		found = fr_trie_find_prefix_by_key(ft, host, 32);
		TEST_CHECK(found == NULL);
	}

	talloc_free(ft);
}

/*
 *	Test remove by key.
 */
static void test_trie_remove(void)
{
	fr_trie_t	*ft;
	char const	*data1 = "first";
	char const	*data2 = "second";
	void		*removed;
	uint8_t		key1[] = { 10, 0, 0, 1 };
	uint8_t		key2[] = { 10, 0, 0, 2 };

	ft = fr_trie_alloc(NULL, NULL, NULL);
	TEST_ASSERT(ft != NULL);

	TEST_CHECK(fr_trie_insert_by_key(ft, key1, 32, data1) == 0);
	TEST_CHECK(fr_trie_insert_by_key(ft, key2, 32, data2) == 0);

	TEST_CASE("Remove returns the data");
	removed = fr_trie_remove_by_key(ft, key1, 32);
	TEST_CHECK(removed == data1);

	TEST_CASE("Removed key is no longer found");
	TEST_CHECK(fr_trie_find_prefix_by_key(ft, key1, 32) == NULL);

	TEST_CASE("Other key is still present");
	TEST_CHECK(fr_trie_find_prefix_by_key(ft, key2, 32) == data2);

	TEST_CASE("Remove non-existent key returns NULL");
	removed = fr_trie_remove_by_key(ft, key1, 32);
	TEST_CHECK(removed == NULL);

	talloc_free(ft);
}

typedef struct {
	int		count;
	uint8_t		keys[32][4];
	size_t		keylens[32];
} walk_ctx_t;

static int walk_callback(uint8_t const *key, size_t keylen, UNUSED void *data, void *uctx)
{
	walk_ctx_t *ctx = uctx;

	if (ctx->count < 32) {
		memcpy(ctx->keys[ctx->count], key, (keylen + 7) / 8);
		ctx->keylens[ctx->count] = keylen;
		ctx->count++;
	}

	return 0;
}

/*
 *	Test walk (iteration) over the trie.
 */
static void test_trie_walk(void)
{
	fr_trie_t	*ft;
	walk_ctx_t	ctx;
	char const	*data[] = { "a", "b", "c" };
	uint8_t		k1[] = { 10, 0, 0, 0 };
	uint8_t		k2[] = { 10, 0, 1, 0 };
	uint8_t		k3[] = { 192, 168, 0, 0 };

	ft = fr_trie_alloc(NULL, NULL, NULL);
	TEST_ASSERT(ft != NULL);

	TEST_CHECK(fr_trie_insert_by_key(ft, k1, 32, data[0]) == 0);
	TEST_CHECK(fr_trie_insert_by_key(ft, k2, 32, data[1]) == 0);
	TEST_CHECK(fr_trie_insert_by_key(ft, k3, 32, data[2]) == 0);

	memset(&ctx, 0, sizeof(ctx));

	TEST_CASE("Walk visits all entries");
	fr_trie_walk(ft, &ctx, walk_callback);
	TEST_CHECK(ctx.count == 3);
	TEST_MSG("expected 3 entries, got %d", ctx.count);

	talloc_free(ft);
}

/*
 *	Test with many entries to exercise trie growth.
 */
static void test_trie_many(void)
{
	fr_trie_t	*ft;
	int		i;
	char		*values[256];

	ft = fr_trie_alloc(NULL, NULL, NULL);
	TEST_ASSERT(ft != NULL);

	TEST_CASE("Insert 256 /32 entries under 10.0.0.0/8");
	for (i = 0; i < 256; i++) {
		uint8_t key[] = { 10, 0, 0, (uint8_t)i };

		values[i] = talloc_asprintf(ft, "host-%d", i);
		TEST_CHECK(fr_trie_insert_by_key(ft, key, 32, values[i]) == 0);
		TEST_MSG("insert host-%d failed", i);
	}

	TEST_CASE("Lookup all 256 entries");
	for (i = 0; i < 256; i++) {
		uint8_t key[] = { 10, 0, 0, (uint8_t)i };
		void *found = fr_trie_find_prefix_by_key(ft, key, 32);

		TEST_CHECK(found == values[i]);
		TEST_MSG("lookup host-%d failed", i);
	}

	TEST_CASE("Remove all 256 entries");
	for (i = 0; i < 256; i++) {
		uint8_t key[] = { 10, 0, 0, (uint8_t)i };
		void *removed = fr_trie_remove_by_key(ft, key, 32);

		TEST_CHECK(removed == values[i]);
		TEST_MSG("remove host-%d failed", i);
	}

	TEST_CASE("All entries removed, lookups return NULL");
	for (i = 0; i < 256; i++) {
		uint8_t key[] = { 10, 0, 0, (uint8_t)i };
		TEST_CHECK(fr_trie_find_prefix_by_key(ft, key, 32) == NULL);
	}

	talloc_free(ft);
}

/*
 *	Test prefix insertion at bit boundaries (not byte-aligned).
 */
static void test_trie_bit_prefix(void)
{
	fr_trie_t	*ft;
	char const	*net20 = "10.0.0.0/20";
	char const	*net28 = "10.0.0.0/28";
	void		*found;

	ft = fr_trie_alloc(NULL, NULL, NULL);
	TEST_ASSERT(ft != NULL);

	/*
	 *	Insert non-byte-aligned prefixes.
	 */
	{
		uint8_t	k20[] = { 10, 0, 0 };	/* first 20 bits */
		uint8_t	k28[] = { 10, 0, 0, 0 };	/* first 28 bits */

		TEST_CHECK(fr_trie_insert_by_key(ft, k20, 20, net20) == 0);
		TEST_CHECK(fr_trie_insert_by_key(ft, k28, 28, net28) == 0);
	}

	TEST_CASE("Lookup 10.0.0.5 returns /28");
	{
		uint8_t host[] = { 10, 0, 0, 5 };
		found = fr_trie_find_prefix_by_key(ft, host, 32);
		TEST_CHECK(found == net28);
	}

	TEST_CASE("Lookup 10.0.1.5 returns /20");
	{
		uint8_t host[] = { 10, 0, 1, 5 };
		found = fr_trie_find_prefix_by_key(ft, host, 32);
		TEST_CHECK(found == net20);
	}

	talloc_free(ft);
}

/*
 *	Model based tests.
 *
 *	Each test runs a long, reproducible sequence of random operations
 *	against a trie and against a model.  The model is a flat array of
 *	keys which is searched by brute force, so the model has no
 *	structure to get wrong.  After every operation the result from the
 *	trie must equal the result from the model.
 */
#define MODEL_MAX_ENTRIES	(512)
#define MODEL_MAX_KEY_BYTES	(16)

typedef struct {
	uint8_t		key[MODEL_MAX_KEY_BYTES];	//!< Key, with the unused trailing bits set to zero.
	size_t		keylen;				//!< Length of the key in bits.
	bool		visited;			//!< Set by a walk.
} model_entry_t;

typedef struct {
	model_entry_t	entry[MODEL_MAX_ENTRIES];
	size_t		num;
} model_t;

typedef struct {
	char const	*name;		//!< Shown when a check fails.
	uint32_t	seed;		//!< For the random number generator.
	int		ops;		//!< How many operations to run.
	size_t		min_bits;	//!< Shortest key.
	size_t		max_bits;	//!< Longest key.
	size_t		step_bits;	//!< Key lengths are a multiple of this.
	uint8_t		alphabet;	//!< How many different values a key byte can have.
						//!< A small alphabet gives keys which share prefixes.
} model_cfg_t;

static uint32_t model_rand_state;

/** xorshift32, so that a failure reproduces on every platform
 */
static uint32_t model_rand(void)
{
	uint32_t x = model_rand_state;

	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;

	return model_rand_state = x;
}

/** Are the leading bits of two keys equal?
 */
static bool model_bits_equal(uint8_t const *a, uint8_t const *b, size_t bits)
{
	size_t bytes = bits >> 3;
	size_t rest = bits & 0x07;

	if (bytes && (memcmp(a, b, bytes) != 0)) return false;
	if (!rest) return true;

	return ((a[bytes] ^ b[bytes]) >> (8 - rest)) == 0;
}

/** Set the bits after the end of a key to zero
 */
static void model_key_mask(uint8_t *key, size_t keylen)
{
	size_t bytes = keylen >> 3;
	size_t rest = keylen & 0x07;

	if (rest) {
		key[bytes] &= (uint8_t) (0xff << (8 - rest));
		bytes++;
	}
	if (bytes < MODEL_MAX_KEY_BYTES) memset(key + bytes, 0, MODEL_MAX_KEY_BYTES - bytes);
}

static void model_key_random(uint8_t *key, size_t *keylen, model_cfg_t const *cfg)
{
	size_t i;
	size_t steps = ((cfg->max_bits - cfg->min_bits) / cfg->step_bits) + 1;

	*keylen = cfg->min_bits + ((model_rand() % steps) * cfg->step_bits);

	for (i = 0; i < MODEL_MAX_KEY_BYTES; i++) key[i] = (uint8_t) (model_rand() % cfg->alphabet);

	model_key_mask(key, *keylen);
}

/** Order two entries, for a store which needs a comparator
 */
static fr_cmp_ret_t model_entry_cmp(void const *one, void const *two)
{
	model_entry_t const	*a = one;
	model_entry_t const	*b = two;
	int			ret = memcmp(a->key, b->key, sizeof(a->key));

	if (ret != 0) return CMP(ret, 0);

	return CMP(a->keylen, b->keylen);
}

/** Find the entry with exactly this key
 */
static model_entry_t *model_find(model_t *model, uint8_t const *key, size_t keylen)
{
	size_t i;

	for (i = 0; i < model->num; i++) {
		model_entry_t *e = &model->entry[i];

		if ((e->keylen == keylen) && model_bits_equal(e->key, key, keylen)) return e;
	}

	return NULL;
}

/** Find the entry with the longest key which is a prefix of this key
 */
static model_entry_t *model_find_longest(model_t *model, uint8_t const *key, size_t keylen)
{
	size_t		i;
	model_entry_t	*found = NULL;

	for (i = 0; i < model->num; i++) {
		model_entry_t *e = &model->entry[i];

		if (e->keylen > keylen) continue;
		if (!model_bits_equal(e->key, key, e->keylen)) continue;
		if (found && (found->keylen >= e->keylen)) continue;

		found = e;
	}

	return found;
}

typedef struct {
	model_t		*model;
	size_t		count;		//!< How many entries the walk visited.
	int		bad;		//!< How many visits did not match the model.
} model_walk_ctx_t;

/** Check one visited entry against the model, and mark the entry as visited
 */
static int model_walk_cb(uint8_t const *key, size_t keylen, void *data, void *uctx)
{
	model_walk_ctx_t	*ctx = uctx;
	model_entry_t		*e = model_find(ctx->model, key, keylen);

	ctx->count++;

	if (!e || (data != e) || e->visited) {
		ctx->bad++;
		return 0;
	}

	e->visited = true;

	return 0;
}

/** Compare a whole trie walk with the model
 */
static void model_check_walk(fr_trie_t *ft, model_t *model, model_cfg_t const *cfg, int op)
{
	size_t			i;
	model_walk_ctx_t	ctx = { .model = model };

	for (i = 0; i < model->num; i++) model->entry[i].visited = false;

	TEST_CHECK(fr_trie_walk(ft, &ctx, model_walk_cb) == 0);
	TEST_CHECK(ctx.bad == 0);
	TEST_MSG("%s op %d: walk visited %d entries which are not in the model, or visited them twice", cfg->name, op, ctx.bad);
	TEST_CHECK(ctx.count == model->num);
	TEST_MSG("%s op %d: walk visited %zu entries, the model has %zu", cfg->name, op, ctx.count, model->num);
}

/** Compare a prefix walk with the model
 */
static void model_check_walk_prefix(fr_trie_t *ft, model_t *model, model_cfg_t const *cfg, int op,
				    uint8_t const *prefix, size_t prefixlen)
{
	size_t			i, expected = 0;
	model_walk_ctx_t	ctx = { .model = model };

	for (i = 0; i < model->num; i++) {
		model_entry_t *e = &model->entry[i];

		e->visited = false;
		if ((e->keylen >= prefixlen) && model_bits_equal(e->key, prefix, prefixlen)) expected++;
	}

	TEST_CHECK(fr_trie_walk_prefix(ft, prefix, prefixlen, &ctx, model_walk_cb) == 0);
	TEST_CHECK(ctx.bad == 0);
	TEST_MSG("%s op %d: prefix walk (%zu bits) visited %d entries which are not in the model, or visited them twice",
		 cfg->name, op, prefixlen, ctx.bad);
	TEST_CHECK(ctx.count == expected);
	TEST_MSG("%s op %d: prefix walk (%zu bits) visited %zu entries, the model has %zu", cfg->name, op, prefixlen,
		 ctx.count, expected);

	/*
	 *	Every visited entry must begin with the prefix.  With the
	 *	count above, this also proves that no entry was missed.
	 */
	for (i = 0; i < model->num; i++) {
		model_entry_t *e = &model->entry[i];

		if (!e->visited) continue;

		TEST_CHECK((e->keylen >= prefixlen) && model_bits_equal(e->key, prefix, prefixlen));
		TEST_MSG("%s op %d: prefix walk (%zu bits) visited an entry which does not begin with the prefix",
			 cfg->name, op, prefixlen);
	}
}

static void model_run(model_cfg_t const *cfg)
{
	fr_trie_t	*ft;
	model_t		*model;
	int		op;

	ft = fr_trie_alloc(NULL, NULL, NULL);
	TEST_ASSERT(ft != NULL);

	model = talloc_zero(ft, model_t);
	TEST_ASSERT(model != NULL);

	model_rand_state = cfg->seed;

	for (op = 0; op < cfg->ops; op++) {
		uint8_t		key[MODEL_MAX_KEY_BYTES];
		size_t		keylen;
		model_entry_t	*e;
		void		*found;
		uint32_t	what = model_rand() % 100;

		/*
		 *	Half of the time use a key which is in the model,
		 *	so that removes and exact matches hit.
		 */
		if (model->num && (model_rand() & 0x01)) {
			e = &model->entry[model_rand() % model->num];
			memcpy(key, e->key, sizeof(key));
			keylen = e->keylen;
		} else {
			model_key_random(key, &keylen, cfg);
		}

		e = model_find(model, key, keylen);

		/*
		 *	Insert.  A duplicate key must be refused.
		 */
		if (what < 40) {
			if (e) {
				TEST_CHECK(fr_trie_insert_by_key(ft, key, keylen, e) < 0);
				TEST_MSG("%s op %d: insert of a duplicate key (%zu bits) succeeded", cfg->name, op, keylen);

			} else if (model->num < MODEL_MAX_ENTRIES) {
				e = &model->entry[model->num];
				memcpy(e->key, key, sizeof(e->key));
				e->keylen = keylen;

				TEST_CHECK(fr_trie_insert_by_key(ft, key, keylen, e) == 0);
				TEST_MSG("%s op %d: insert (%zu bits) failed - %s", cfg->name, op, keylen, fr_strerror());
				model->num++;
			}

		/*
		 *	Remove.  The trie must return the data which was
		 *	inserted, or NULL when the key is not there.
		 */
		} else if (what < 70) {
			found = fr_trie_remove_by_key(ft, key, keylen);
			TEST_CHECK(found == e);
			TEST_MSG("%s op %d: remove (%zu bits) returned %p, expected %p", cfg->name, op, keylen, found, e);

			if (e) {
				/*
				 *	model_find() only returns an entry when the model has one.
				 */
				TEST_ASSERT(model->num > 0);

				*e = model->entry[model->num - 1];
				model->num--;

				/*
				 *	The last entry moved, so the trie
				 *	must point to where the entry is now.
				 */
				if (e != &model->entry[model->num]) {
					found = fr_trie_remove_by_key(ft, e->key, e->keylen);
					TEST_CHECK(found == &model->entry[model->num]);
					TEST_MSG("%s op %d: remove of the moved entry returned %p, expected %p", cfg->name,
						 op, found, &model->entry[model->num]);
					TEST_CHECK(fr_trie_insert_by_key(ft, e->key, e->keylen, e) == 0);
					TEST_MSG("%s op %d: insert of the moved entry failed - %s", cfg->name, op,
						 fr_strerror());
				}
			}

		/*
		 *	Exact match.
		 */
		} else if (what < 80) {
			found = fr_trie_find_by_key(ft, key, keylen);
			TEST_CHECK(found == e);
			TEST_MSG("%s op %d: match (%zu bits) returned %p, expected %p", cfg->name, op, keylen, found, e);

		/*
		 *	Longest prefix match.
		 */
		} else if (what < 90) {
			e = model_find_longest(model, key, keylen);
			found = fr_trie_find_prefix_by_key(ft, key, keylen);
			TEST_CHECK(found == e);
			TEST_MSG("%s op %d: lookup (%zu bits) returned %p, expected %p", cfg->name, op, keylen, found, e);

		/*
		 *	Walk the entries which begin with a prefix of the
		 *	key.  The prefix may end on any bit.
		 */
		} else if (what < 98) {
			size_t prefixlen = model_rand() % (keylen + 1);

			model_key_mask(key, prefixlen);
			model_check_walk_prefix(ft, model, cfg, op, key, prefixlen);

		/*
		 *	Walk the whole trie.
		 */
		} else {
			model_check_walk(ft, model, cfg, op);
		}

		if (acutest_test_failures_ > 0) break;
	}

	/*
	 *	Remove every entry which is left, and check that the trie
	 *	is empty.
	 */
	while (model->num && (acutest_test_failures_ == 0)) {
		model_entry_t *e = &model->entry[--model->num];

		TEST_CHECK(fr_trie_remove_by_key(ft, e->key, e->keylen) == e);
		TEST_MSG("%s: final remove of a %zu bit key failed", cfg->name, e->keylen);
	}
	if (acutest_test_failures_ == 0) model_check_walk(ft, model, cfg, cfg->ops);

	talloc_free(ft);
}

/*
 *	Keys of whole bytes with a two letter alphabet, which is the shape
 *	of the string keys that share long prefixes.
 */
static void test_trie_model_strings(void)
{
	model_run(&(model_cfg_t){ .name = "strings", .seed = 0x2545f491, .ops = 20000,
				  .min_bits = 8, .max_bits = 96, .step_bits = 8, .alphabet = 2 });
}

/*
 *	Keys of any length in bits, so that a key can end inside a node.
 */
static void test_trie_model_bits(void)
{
	model_run(&(model_cfg_t){ .name = "bits", .seed = 0x9e3779b9, .ops = 20000,
				  .min_bits = 1, .max_bits = 64, .step_bits = 1, .alphabet = 4 });
}

/*
 *	Short keys with every byte value, so that the nodes fill up.
 */
static void test_trie_model_dense(void)
{
	model_run(&(model_cfg_t){ .name = "dense", .seed = 0x1b873593, .ops = 20000,
				  .min_bits = 1, .max_bits = 16, .step_bits = 1, .alphabet = 255 });
}

/*
 *	Long keys with every byte value, so that the paths are long and
 *	the keys share little.
 */
static void test_trie_model_sparse(void)
{
	model_run(&(model_cfg_t){ .name = "sparse", .seed = 0x85ebca6b, .ops = 20000,
				  .min_bits = 8, .max_bits = 128, .step_bits = 4, .alphabet = 255 });
}

/*
 *	The data API.  The trie reads the key from the entry, and frees
 *	the entry with a callback.
 */
static int	model_free_count;

static int model_get_key(uint8_t **out, size_t *outlen, void const *data)
{
	model_entry_t const *e = data;

	*out = UNCONST(uint8_t *, e->key);
	*outlen = e->keylen;

	return 0;
}

/** Count the free, and mark the entry so that the test can see which entries the trie freed
 */
static void model_free_data(void *data)
{
	model_entry_t *e = data;

	e->visited = true;
	model_free_count++;
}

/*
 *	Delete every entry below a prefix, and compare what the trie
 *	freed, and what the trie kept, with the model.
 */
static void test_trie_delete_prefix(void)
{
	fr_trie_t	*ft;
	model_t		*model;
	int		round;
	model_cfg_t	cfg = { .name = "delete_prefix", .seed = 0xc2b2ae35,
				.min_bits = 1, .max_bits = 48, .step_bits = 1, .alphabet = 3 };

	ft = fr_trie_alloc(NULL, model_get_key, model_free_data);
	TEST_ASSERT(ft != NULL);

	model = talloc_zero(ft, model_t);
	TEST_ASSERT(model != NULL);

	model_rand_state = cfg.seed;

	for (round = 0; (round < 400) && (acutest_test_failures_ == 0); round++) {
		size_t		i, expected = 0, kept = 0;
		int		ret;
		model_entry_t	prefix;
		model_walk_ctx_t ctx = { .model = model };

		/*
		 *	Fill the trie.  The entries stay where they are in
		 *	the array, because the trie points to them.
		 */
		model->num = 0;
		for (i = 0; i < 200; i++) {
			model_entry_t *e = &model->entry[model->num];

			model_key_random(e->key, &e->keylen, &cfg);
			if (model_find(model, e->key, e->keylen)) continue;

			e->visited = false;
			TEST_CHECK(fr_trie_insert(ft, e) == 0);
			TEST_MSG("round %d: insert failed - %s", round, fr_strerror());
			model->num++;
		}

		/*
		 *	Take the prefix from an entry, so that the prefix
		 *	matches something.  Every tenth round use a random
		 *	prefix, which usually does not match anything.
		 */
		if ((round % 10) == 9) {
			model_key_random(prefix.key, &prefix.keylen, &cfg);
		} else {
			prefix = model->entry[model_rand() % model->num];
		}
		prefix.keylen = model_rand() % (prefix.keylen + 1);
		model_key_mask(prefix.key, prefix.keylen);

		for (i = 0; i < model->num; i++) {
			model_entry_t *e = &model->entry[i];

			if ((e->keylen >= prefix.keylen) && model_bits_equal(e->key, prefix.key, prefix.keylen)) expected++;
		}

		model_free_count = 0;
		ret = fr_trie_delete_prefix(ft, &prefix);
		TEST_CHECK(ret == (int) expected);
		TEST_MSG("round %d: delete of a %zu bit prefix returned %d, expected %zu", round, prefix.keylen, ret, expected);
		TEST_CHECK(model_free_count == (int) expected);
		TEST_MSG("round %d: delete freed %d entries, expected %zu", round, model_free_count, expected);

		/*
		 *	The trie must have freed exactly the entries which
		 *	begin with the prefix.
		 */
		for (i = 0; i < model->num; i++) {
			model_entry_t	*e = &model->entry[i];
			bool		match = (e->keylen >= prefix.keylen) && model_bits_equal(e->key, prefix.key, prefix.keylen);

			TEST_CHECK(e->visited == match);
			TEST_MSG("round %d: entry %zu (%zu bits) was %s, prefix is %zu bits", round, i, e->keylen,
				 e->visited ? "freed and does not begin with the prefix" : "kept and begins with the prefix",
				 prefix.keylen);

			if (!match) kept++;
		}

		/*
		 *	Every entry which was kept is still in the trie, and
		 *	nothing else is.
		 */
		for (i = 0; i < model->num; i++) {
			model_entry_t	*e = &model->entry[i];
			void		*found = NULL;

			if (e->visited) {
				e->keylen = SIZE_MAX;	/* so that the walk callback cannot find a freed entry */
				continue;
			}

			TEST_CHECK((fr_trie_find(&found, ft, e) == 0) && (found == e));
			TEST_MSG("round %d: entry %zu (%zu bits) is missing after the delete", round, i, e->keylen);
		}

		TEST_CHECK(fr_trie_walk(ft, &ctx, model_walk_cb) == 0);
		TEST_CHECK(ctx.bad == 0);
		TEST_MSG("round %d: the walk after the delete found %d entries which the model does not have", round, ctx.bad);
		TEST_CHECK(ctx.count == kept);
		TEST_MSG("round %d: the trie has %zu entries after the delete, expected %zu", round, ctx.count, kept);

		/*
		 *	A prefix of zero bits empties the trie for the next round.
		 */
		prefix.keylen = 0;
		model_free_count = 0;
		ret = fr_trie_delete_prefix(ft, &prefix);
		TEST_CHECK(ret == (int) kept);
		TEST_MSG("round %d: emptying the trie removed %d entries, expected %zu", round, ret, kept);
		TEST_CHECK(model_free_count == (int) kept);
	}

	talloc_free(ft);
}

/*
 *	Only a prefix trie can find by prefix.  A caller removes the
 *	items which begin with a prefix by finding the first item, and
 *	deleting that item, until no item is found.
 */
static void test_htrie_first_prefix(void)
{
	fr_htrie_t	*ht;
	model_t		*model;
	model_entry_t	*a, *b, *c, prefix;
	void		*found = NULL;
	int		removed = 0;

	/*
	 *	The clang static analyser does not see that TEST_ASSERT() aborts
	 *	the test, and reports the writes to the entries below as writes
	 *	through NULL.  The analyser models the exit of MEM() as never
	 *	returning.
	 */
	MEM(model = talloc_zero(NULL, model_t));

	a = &model->entry[0];
	b = &model->entry[1];
	c = &model->entry[2];
	memcpy(a->key, "user1/aa", 8); a->keylen = 64;
	memcpy(b->key, "user1/bb", 8); b->keylen = 64;
	memcpy(c->key, "user2/aa", 8); c->keylen = 64;
	memset(&prefix, 0, sizeof(prefix));
	memcpy(prefix.key, "user1/", 6); prefix.keylen = 48;

	TEST_CASE("A htrie of type trie finds the items which begin with the prefix, in key order");
	ht = fr_htrie_alloc(model, FR_HTRIE_TRIE, NULL, NULL, model_get_key, NULL);
	TEST_ASSERT(ht != NULL);

	TEST_CHECK(fr_htrie_insert(ht, c) == 0);
	TEST_CHECK(fr_htrie_insert(ht, b) == 0);
	TEST_CHECK(fr_htrie_insert(ht, a) == 0);

	TEST_CHECK((fr_htrie_first_prefix(&found, ht, &prefix) == 0) && (found == a));

	while ((fr_htrie_first_prefix(&found, ht, &prefix) == 0) && found) {
		TEST_CHECK(found == ((removed == 0) ? a : b));
		TEST_CHECK(fr_htrie_delete(ht, found) == 0);
		removed++;

		if (removed > 2) break;
	}
	TEST_CHECK(removed == 2);
	TEST_MSG("removed %d items, expected 2", removed);

	TEST_CHECK((fr_htrie_find(&found, ht, c) == 0) && (found == c));

	TEST_CASE("A htrie of type trie finds the item whose key is the longest prefix of a key");
	{
		model_entry_t longer;

		memset(&longer, 0, sizeof(longer));
		memcpy(longer.key, "user2/aa:bb", 11); longer.keylen = 88;

		TEST_CHECK((fr_htrie_find_prefix(&found, ht, &longer) == 0) && (found == c));
		TEST_CHECK((fr_htrie_find(&found, ht, &longer) == 0) && (found == NULL));
	}
	talloc_free(ht);

	TEST_CASE("A htrie of type rb returns an error");
	ht = fr_htrie_alloc(model, FR_HTRIE_RB, NULL, model_entry_cmp, NULL, NULL);
	TEST_ASSERT(ht != NULL);

	TEST_CHECK(fr_htrie_insert(ht, c) == 0);
	TEST_CHECK(fr_htrie_first_prefix(&found, ht, &prefix) < 0);
	TEST_CHECK(found == NULL);
	TEST_CHECK(fr_htrie_find_prefix(&found, ht, c) < 0);
	TEST_CHECK(found == NULL);
	TEST_CHECK((fr_htrie_find(&found, ht, c) == 0) && (found == c));
	TEST_CHECK(fr_htrie_num_elements(ht) == 1);

	talloc_free(model);
}

TEST_LIST = {
	{ "trie_alloc",			test_trie_alloc },
	{ "trie_insert_lookup",		test_trie_insert_lookup },
	{ "trie_insert_duplicate",	test_trie_insert_duplicate },
	{ "trie_longest_prefix",	test_trie_longest_prefix },
	{ "trie_remove",		test_trie_remove },
	{ "trie_walk",			test_trie_walk },
	{ "trie_many",			test_trie_many },
	{ "trie_bit_prefix",		test_trie_bit_prefix },
	{ "trie_model_strings",		test_trie_model_strings },
	{ "trie_model_bits",		test_trie_model_bits },
	{ "trie_model_dense",		test_trie_model_dense },
	{ "trie_model_sparse",		test_trie_model_sparse },
	{ "trie_delete_prefix",		test_trie_delete_prefix },
	{ "htrie_first_prefix",		test_htrie_first_prefix },
	TEST_TERMINATOR
};
