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

/** Write a file of random commands for the trie test binary
 *
 * The trie test binary checks the structure of the trie after every
 * command, which the unit tests in `src/lib/util/test/trie_tests.c`
 * cannot do.  A file of commands that a person wrote covers the cases
 * that the person thought of.  This program writes a long sequence of
 * random commands, with the result that each command must print.  The
 * results come from a flat array which is searched by brute force, so
 * the results do not depend on the trie.
 *
 * The same seed always writes the same file.  `test.mk` passes one
 * fixed seed for a local build, so that a local run repeats.  In CI
 * `test.mk` passes the id of the CI run, so that each CI run tests a
 * different sequence.
 *
 * To repeat the sequence of a CI run which failed:
 *
 *	make test.trie TRIE_TEST_SEED=<seed>
 *
 * The seed is in the name of the test, `trie-random-<seed>.txt`.
 *
 * @file src/tests/trie/trie_random.c
 *
 * @copyright 2026 Network RADIUS SAS (legal@networkradius.com)
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_ENTRIES	(250)
#define MAX_KEY_LEN	(7)
#define NUM_COMMANDS	(3000)

typedef struct {
	char	key[MAX_KEY_LEN + 1];	//!< Key, as a string.
	int	value;			//!< Printed as the data of the entry.
} entry_t;

static entry_t	entries[MAX_ENTRIES];
static int	num_entries;
static uint32_t	rand_state;

/** xorshift32, so that a seed writes the same file on every platform
 */
static uint32_t rand_next(void)
{
	uint32_t x = rand_state;

	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;

	return rand_state = x;
}

/** Write a random key
 *
 *  The keys use a two letter alphabet so that the keys share prefixes,
 *  and so that nodes gain and lose edges as keys come and go.
 */
static void key_random(char *key)
{
	size_t i;
	size_t len = 1 + (rand_next() % MAX_KEY_LEN);

	for (i = 0; i < len; i++) key[i] = (rand_next() & 0x01) ? 'a' : 'b';
	key[len] = '\0';
}

static int entry_cmp(void const *one, void const *two)
{
	entry_t const *a = one;
	entry_t const *b = two;

	return strcmp(a->key, b->key);
}

/** Find the entry with exactly this key
 */
static entry_t *entry_find(char const *key)
{
	int i;

	for (i = 0; i < num_entries; i++) {
		if (strcmp(entries[i].key, key) == 0) return &entries[i];
	}

	return NULL;
}

/** Find the entry with the longest key which is a prefix of this key
 */
static entry_t *entry_find_longest(char const *key)
{
	int	i;
	entry_t	*found = NULL;

	for (i = 0; i < num_entries; i++) {
		size_t len = strlen(entries[i].key);

		if (strncmp(entries[i].key, key, len) != 0) continue;
		if (found && (strlen(found->key) >= len)) continue;

		found = &entries[i];
	}

	return found;
}

static void entry_remove(entry_t *e)
{
	printf("remove\t%s\t%d\nverify\n", e->key, e->value);

	*e = entries[--num_entries];
}

int main(int argc, char **argv)
{
	int		i, command;
	int		next_value = 1;
	unsigned long	seed;
	char		*end;

	if (argc != 2) {
		fprintf(stderr, "Usage: %s <seed>\n", argv[0]);
		return EXIT_FAILURE;
	}

	seed = strtoul(argv[1], &end, 10);
	if ((end == argv[1]) || (*end != '\0')) {
		fprintf(stderr, "%s: seed '%s' is not a number\n", argv[0], argv[1]);
		return EXIT_FAILURE;
	}

	/*
	 *	xorshift32 stays at zero when the state is zero.
	 */
	rand_state = (uint32_t) seed;
	if (!rand_state) rand_state = 1;

	printf("#\n#  Random commands written by trie_random with seed %lu.\n#\n", seed);

	for (command = 0; command < NUM_COMMANDS; command++) {
		char		key[MAX_KEY_LEN + 1];
		entry_t		*e;
		uint32_t	what = rand_next() % 100;

		/*
		 *	Half of the time use a key which is in the trie,
		 *	so that a remove and an exact match hit.
		 */
		if (num_entries && (rand_next() & 0x01)) {
			strcpy(key, entries[rand_next() % (uint32_t) num_entries].key);
		} else {
			key_random(key);
		}

		e = entry_find(key);

		/*
		 *	The test binary fails on an insert of a duplicate
		 *	key, and on a remove of a key which is not in the
		 *	trie.  Do not write those commands.
		 */
		if (what < 40) {
			if (e || (num_entries == MAX_ENTRIES)) continue;

			e = &entries[num_entries++];
			strcpy(e->key, key);
			e->value = next_value++;

			printf("insert\t%s\t%d\nverify\n", e->key, e->value);

		} else if (what < 70) {
			if (!e) continue;

			entry_remove(e);

		} else if (what < 80) {
			if (e) {
				printf("match\t%s\t%d\n", key, e->value);
			} else {
				printf("match\t%s\t{}\n", key);
			}

		} else if (what < 90) {
			e = entry_find_longest(key);
			if (e) {
				printf("lookup\t%s\t%d\n", key, e->value);
			} else {
				printf("lookup\t%s\t{}\n", key);
			}

		/*
		 *	The test binary lists the entries below a prefix in
		 *	key order.
		 */
		} else {
			bool	first = true;
			size_t	len = 1 + (rand_next() % strlen(key));

			key[len] = '\0';
			qsort(entries, (size_t) num_entries, sizeof(entries[0]), entry_cmp);

			printf("prefix\t%s\t", key);
			for (i = 0; i < num_entries; i++) {
				if (strncmp(entries[i].key, key, len) != 0) continue;

				printf("%s%d", first ? "" : ",", entries[i].value);
				first = false;
			}
			printf("%s\n", first ? "{}" : "");
		}
	}

	printf("\n#\n#  Remove every entry which is left.\n#\n");
	while (num_entries > 0) entry_remove(&entries[0]);
	printf("print\t{}\n");

	return EXIT_SUCCESS;
}
