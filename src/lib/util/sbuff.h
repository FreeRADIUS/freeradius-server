#pragma once
/*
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
 */

/** A generic buffer structure for string printing and parsing strings
 *
 * Because doing manual length checks is error prone and a waste of everyones time.
 *
 * @file src/lib/util/sbuff.h
 *
 * @copyright 2020 Arran Cudbard-Bell <a.cudbardb@freeradius.org>
 */
RCSIDH(sbuff_h, "$Id$")

#  ifdef __cplusplus
extern "C" {
#  endif

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <sys/types.h>

/** Represents number of bytes parsed or location of parse error
 *
 * Number of bytes parsed will be >= 0.
 *
 * If a parse error occurs the value will be the negative offset
 * of the error -1.  i.e. offset 0 will be -1.
 *
 * This is to disambiguate between 0 bytes parsed and error at
 * offset 0.
 */
typedef ssize_t fr_slen_t;
typedef struct fr_sbuff_s fr_sbuff_t;
typedef struct fr_sbuff_ptr_s fr_sbuff_marker_t;

#include <freeradius-devel/util/atexit.h>
#include <freeradius-devel/util/strerror.h>
#include <freeradius-devel/util/table.h>
#include <freeradius-devel/util/talloc.h>

/** Whether the buffer is currently extendable and whether it was extended
 *
 */
DIAG_OFF(attributes)
DIAG_OFF(cast-align)
typedef enum CC_HINT(flag_enum) : uint8_t {
	FR_SBUFF_FLAG_NONE			= 0x00,		//!< No extension status.
	FR_SBUFF_FLAG_EXTENDED			= 0x01,		//!< The last call to extend function actually extended the buffer.
	FR_SBUFF_FLAG_EXTEND_ERROR		= 0x02		//!< The last call to an extend function resulted in an error.
								///< Error should be provided using fr_strerror_const/fr_strerror_printf
								///< by the extension function.
} fr_sbuff_extend_status_t;
DIAG_OFF(attributes)

/** Extension callback
 *
 * Retrieves additional data from a source and adds it to a buffer.
 */
typedef size_t(*fr_sbuff_extend_t)(fr_sbuff_extend_status_t *status, fr_sbuff_t *sbuff, size_t req_extension);

/** For a given extension function, returns whether it is at EOF
 *
 */
typedef bool(*fr_sbuff_eof_t)(fr_sbuff_t *sbuff);


struct fr_sbuff_ptr_s {
	union {
		char const *p_i;				//!< Immutable position pointer.
		char *p;					//!< Mutable position pointer.
	};
	fr_sbuff_marker_t	*next;					//!< Next m in the list.
	fr_sbuff_t		*parent;				//!< Owner of the marker
};

struct fr_sbuff_s {
	union {
		char const *buff_i;				//!< Immutable buffer pointer.
		char *buff;					//!< Mutable buffer pointer.
	};

	union {
		char const *start_i;				//!< Immutable start pointer.
		char *start;					//!< Mutable start pointer.
	};

	union {
		char const *end_i;				//!< Immutable end pointer.
		char *end;					//!< Mutable end pointer.
	};

	union {
		char const *p_i;				//!< Immutable position pointer.
		char *p;					//!< Mutable position pointer.
	};

	char const *err;					//!< Where the last error occurred.

	unsigned int   			is_const:1;		//!< Can't be modified.
	unsigned int   			adv_parent:1;		//!< If true, advance the parent.
	size_t				shifted;		//!< How many bytes this sbuff has been
								///< shifted since its creation.

	fr_sbuff_extend_t		extend;			//!< Function to re-populate or extend
								///< the buffer.

	fr_sbuff_eof_t			eof;			//!< Function to determine if the buffer is at EOF.

	void				*uctx;			//!< Extend uctx data.

	fr_sbuff_t			*parent;		//!< sbuff this sbuff was copied from.

	fr_sbuff_marker_t		*m;			//!< Pointers to update if the underlying
								///< buffer changes.
};

/** Talloc sbuff extension structure
 *
 * Holds the data necessary for creating dynamically
 * extensible buffers.
 */
typedef struct {
	TALLOC_CTX		*ctx;			//!< Context to alloc new buffers in.
	size_t			init;			//!< How much to allocate initially.
	size_t			max;			//!< Maximum size of the buffer.
} fr_sbuff_uctx_talloc_t;

/** File sbuff extension structure
 *
 * Holds the data necessary for creating dynamically
 * extensible file buffers.
 */
typedef struct {
	FILE			*file;			//!< FILE * we're reading from.
	char			*buff_end;		//!< The true end of the buffer.
	size_t			max;			//!< Maximum number of bytes to read.
	size_t			shifted;		//!< How much we've read from this file.
	bool			eof;			//!< are we at EOF?
} fr_sbuff_uctx_file_t;

/** Terminal element with pre-calculated lengths
 *
 */
typedef struct {
	char const		*str;			//!< Terminal string
	size_t			len;			//!< Length of string
} fr_sbuff_term_elem_t;

/** Set of terminal elements
 *
 *  The elements MUST be listed in sorted order.  If the inputs are
 *  not sorted, then all kinds of things will break.
 */
typedef struct {
	size_t			len;			//!< Length of the list.
	fr_sbuff_term_elem_t	*elem;			//!< A sorted list of terminal strings.
} fr_sbuff_term_t;

/** Initialise a terminal structure with a single string
 *
 * @param[in] _str	terminal string.
 */
#define FR_SBUFF_TERM(_str) \
(fr_sbuff_term_t){ \
	.len = 1, \
	.elem = (fr_sbuff_term_elem_t[]){ L(_str) }, \
}

/** Initialise a terminal structure with a list of sorted strings
 *
 * Strings must be lexicographically sorted.
 *
 * @param[in] ...	Lexicographically sorted list of terminal strings.
 */
#define FR_SBUFF_TERMS(...) \
(fr_sbuff_term_t){ \
	.len = (sizeof((fr_sbuff_term_elem_t[]){ __VA_ARGS__ }) / sizeof(fr_sbuff_term_elem_t)), \
	.elem = (fr_sbuff_term_elem_t[]){ __VA_ARGS__ }, \
}

/*
 *	We can't put this into a typedef:
 *
 *	  typedef bool sbuff_char_class_t[static UINT8_MAX + 1];
 *
 *	So we use a macro instead.
 */
#define SBUFF_CHAR_CLASS UINT8_MAX + 1

/** Set of parsing rules for *unescape_until functions
 *
 */
typedef struct {
	char const	*name;				//!< Name for rule set to aid we debugging.

	char		chr;				//!< Character at the start of an escape sequence.
	char		subs[SBUFF_CHAR_CLASS];		//!< Special characters and their substitutions.
							///< Indexed by the printable representation i.e.
							///< 'n' for \n.
	bool		skip[SBUFF_CHAR_CLASS];		//!< Characters that are escaped, but left in the
							///< output along with the escape character.
							///< This is useful where we need to interpret escape
							///< sequences for parsing, but where the string will
							///< be passed off to a 3rd party library which will
							///< need to interpret the same sequences.

	bool		do_hex;				//!< Process hex sequences i.e. @verbatim\x<hex><hex>.@endverbatim
	bool		do_oct;				//!< Process oct sequences i.e. @verbatim\<oct><oct><oct>.@endverbatim
} fr_sbuff_unescape_rules_t;

/** Set of parsing rules for *unescape_until functions
 *
 */
typedef struct {
	char const	*name;				//!< Name for rule set to aid we debugging.

	char		chr;				//!< Character at the start of an escape sequence.

	char		subs[SBUFF_CHAR_CLASS];		//!< Special characters and their substitutions.
							///< Indexed by the binary representation i.e.
							///< 0x0a for \n.
	bool		esc[SBUFF_CHAR_CLASS];		//!< Characters that should be translated to hex or
							///< octal escape sequences.
	bool		do_utf8;			//!< If true Don't apply escaping rules to valid UTF-8 sequences.

	bool		do_hex;				//!< Represent escaped chars as hex sequences i.e.
							///< @verbatim\x<hex><hex>@endverbatim
	bool		do_oct;				//!< Represent escapes chars as octal sequences i.e.
							///< @verbatim\<oct><oct><oct>@endvertbatim
} fr_sbuff_escape_rules_t;

/** Escape the contents of one sbuff into another
 *
 * @param[out] out	Where to write the escaped value.
 * @param[in] in	Value to escape.  Consumed on success.
 * @return
 *	- >= 0 the number of bytes written to out.
 *	- -1 out did not have enough space for the escaped value.  Neither sbuff is advanced.
 */
typedef fr_slen_t (*fr_sbuff_escape_func_t)(fr_sbuff_t *out, fr_sbuff_t *in);

/** A set of terminal sequences, and escape rules
 *
 */
typedef struct {
	fr_sbuff_unescape_rules_t const	*escapes;	//!< Escape characters

	fr_sbuff_term_t const		*terminals;	//!< Terminal characters used as a hint
							///< that a token is not complete.
} fr_sbuff_parse_rules_t;

/** Result of an sbuff copy, print or parse operation
 *
 * 0 is success.  Every failure is negative, so `< 0` tests work, but
 * callers should switch on the value so that a new member is caught
 * by -Wswitch-enum.
 *
 * Also used by parsers built on the sbuff functions to report why a
 * token could not be parsed.
 */
typedef enum : int8_t {
	FR_SBUFF_OK			= 0,		//!< Operation completed.

	/*
	 *	Destination side
	 */
	FR_SBUFF_ERR_NO_SPACE		= -1,		//!< Destination sbuff filled and could not be extended.
							///< For copy out functions the partial copy is left in
							///< place and the length written.

	/*
	 *	Source side
	 */
	FR_SBUFF_ERR_EXTEND		= -2,		//!< Source sbuff's extend callback reported an error
							///< (file read failure).  Distinct from end of input.
	FR_SBUFF_ERR_INPUT_EMPTY	= -3,		//!< No input bytes where a token was required.
	FR_SBUFF_ERR_INPUT_SHORT	= -4,		//!< Input ended before the requested byte count was copied.

	/*
	 *	Token shape
	 */
	FR_SBUFF_ERR_NOT_FOUND		= -5,		//!< Input does not start with a token of the requested type.
	FR_SBUFF_ERR_TRAILING		= -6,		//!< Token parsed, but the next byte would continue it
							///< (no_trailing was set).
	FR_SBUFF_ERR_FORMAT		= -7,		//!< Token has the right shape but invalid content.

	/*
	 *	Numeric range
	 */
	FR_SBUFF_ERR_OVERFLOW		= -8,		//!< Numeric token above the output type's maximum.
	FR_SBUFF_ERR_UNDERFLOW		= -9,		//!< Numeric token below the output type's minimum.

	/*
	 *	Caller error
	 */
	FR_SBUFF_ERR_UNINITIALISED	= -10,		//!< sbuff has no buffer and no extend callback, so
							///< nothing can be read from it or written to it.
							///< Only builds that compile the sbuff checks in
							///< (debug builds, and static analysis) return this.
} fr_sbuff_err_t;

extern fr_table_num_ordered_t const sbuff_err_table[];
extern size_t sbuff_err_table_len;

/** Return the string representation of a result
 */
static inline char const *fr_sbuff_err_to_str(fr_sbuff_err_t result)
{
	return fr_table_str_by_value(sbuff_err_table, result, "<INVALID>");
}

/** Replace the contents of the thread local error stack with the string representation of a result
 */
static inline void fr_sbuff_err_to_strerror(fr_sbuff_err_t result)
{
	fr_strerror_const(fr_sbuff_err_to_str(result));
}

/** Return whether the sbuff is extendable
 */
static inline bool fr_sbuff_is_extendable(fr_sbuff_t *sbuff)
{
	return sbuff->extend && (!sbuff->eof || (sbuff->eof(sbuff) == false));
}

#define fr_sbuff_was_extended(_status)		(_status & FR_SBUFF_FLAG_EXTENDED)

extern bool const sbuff_char_class_uint[SBUFF_CHAR_CLASS];
extern bool const sbuff_char_class_int[SBUFF_CHAR_CLASS];
extern bool const sbuff_char_class_float[SBUFF_CHAR_CLASS];
extern bool const sbuff_char_class_zero[SBUFF_CHAR_CLASS];
extern bool const sbuff_char_class_hex[SBUFF_CHAR_CLASS];
extern bool const sbuff_char_alpha_num[SBUFF_CHAR_CLASS];
extern bool const sbuff_char_word[SBUFF_CHAR_CLASS];
extern bool const sbuff_char_whitespace[SBUFF_CHAR_CLASS];
extern bool const sbuff_char_line_endings[SBUFF_CHAR_CLASS];
extern bool const sbuff_char_blank[SBUFF_CHAR_CLASS];
extern bool const sbuff_char_class_hostname[SBUFF_CHAR_CLASS];

/** Matches a-z,A-Z
 */
#define SBUFF_CHAR_CLASS_ALPHA \
	['a'] = true, ['b'] = true, ['c'] = true, ['d'] = true, ['e'] = true, \
	['f'] = true, ['g'] = true, ['h'] = true, ['i'] = true, ['j'] = true, \
	['k'] = true, ['l'] = true, ['m'] = true, ['n'] = true, ['o'] = true, \
	['p'] = true, ['q'] = true, ['r'] = true, ['s'] = true, ['t'] = true, \
	['u'] = true, ['v'] = true, ['w'] = true, ['x'] = true, ['y'] = true, \
	['z'] = true, \
	['A'] = true, ['B'] = true, ['C'] = true, ['D'] = true,	['E'] = true, \
	['F'] = true, ['G'] = true, ['H'] = true, ['I'] = true,	['J'] = true, \
	['K'] = true, ['L'] = true, ['M'] = true, ['N'] = true,	['O'] = true, \
	['P'] = true, ['Q'] = true, ['R'] = true, ['S'] = true,	['T'] = true, \
	['U'] = true, ['V'] = true, ['W'] = true, ['X'] = true,	['Y'] = true, \
	['Z'] = true

/** Matches 0-9
 */
#define SBUFF_CHAR_CLASS_NUM \
	['0'] = true, ['1'] = true, ['2'] = true, ['3'] = true, ['4'] = true, \
	['5'] = true, ['6'] = true, ['7'] = true, ['8'] = true, ['9'] = true

/** Matches 0-9,a-z,A-Z
 */
#define SBUFF_CHAR_CLASS_ALPHA_NUM \
	SBUFF_CHAR_CLASS_ALPHA, \
	SBUFF_CHAR_CLASS_NUM

/** Matches 0-9,a-f,A-F
 */
#define SBUFF_CHAR_CLASS_HEX \
	SBUFF_CHAR_CLASS_NUM, \
	['a'] = true, ['b'] = true, ['c'] = true, ['d'] = true, ['e'] = true, \
	['f'] = true, \
	['A'] = true, ['B'] = true, ['C'] = true, ['D'] = true,	['E'] = true, \
	['F'] = true

#define SBUFF_CHAR_CLASS_SYMBOLS \
	['!'] = true, ['"'] = true, ['#'] = true, ['$'] = true, ['%'] = true, \
	['&'] = true, ['/'] = true, ['('] = true, [')'] = true, ['*'] = true, \
	['+'] = true, ['`'] = true, ['-'] = true, ['.'] = true, ['/'] = true, \
	[':'] = true, [';'] = true, ['<'] = true, ['='] = true, ['>'] = true, \
	['?'] = true, ['@'] = true, ['['] = true, ['\''] = true, [']'] = true, \
	['^'] = true, ['_'] = true, ['`'] = true, ['{'] = true, ['|'] = true, \
	['}'] = true, ['~'] = true \

/*
 * If the additional tables need to be generated feel free to use this
 * code snippet.
 *
 * @verbatim
	#include <stdio.h>
	#include <stdlib.h>

	int main(int argc, char **argv)
	{
		int start, end, i;
		start = atoi(argv[1]);
		end = atoi(argv[2]);
		for (i = start; i <= end; i++) {
			printf("[0x%02x] = true, ", i);
			if (!(i % 8)) printf("\\\n");
		}
		return 0;
	}
 * @endverbatim
 */

/** Unprintables (ascii range)
 *
 * We don't include characters in the extended range (128-255) as they're
 * likely part of a multi-byte sequence and we don't want to break UTF8 strings.
 */
#define SBUFF_CHAR_UNPRINTABLES_LOW \
	[0x00] = true, \
	[0x01] = true, [0x02] = true, [0x03] = true, [0x04] = true, [0x05] = true, [0x06] = true, [0x07] = true, [0x08] = true, \
	[0x09] = true, [0x0a] = true, [0x0b] = true, [0x0c] = true, [0x0d] = true, [0x0e] = true, [0x0f] = true, [0x10] = true, \
	[0x11] = true, [0x12] = true, [0x13] = true, [0x14] = true, [0x15] = true, [0x16] = true, [0x17] = true, [0x18] = true, \
	[0x19] = true, [0x1a] = true, [0x1b] = true, [0x1c] = true, [0x1d] = true, [0x1e] = true, [0x1f] = true, \
	[0x7f] = true

/** Unprintables (extended range)
 *
 * If these characters are being escaped, the function should also be passed
 * the 'do_utf8' flag.
 */
#define SBUFF_CHAR_UNPRINTABLES_EXTENDED \
	[0x80] = true, \
	[0x81] = true, [0x82] = true, [0x83] = true, [0x84] = true, [0x85] = true, [0x86] = true, [0x87] = true, [0x88] = true, \
	[0x89] = true, [0x8a] = true, [0x8b] = true, [0x8c] = true, [0x8d] = true, [0x8e] = true, [0x8f] = true, [0x90] = true, \
	[0x91] = true, [0x92] = true, [0x93] = true, [0x94] = true, [0x95] = true, [0x96] = true, [0x97] = true, [0x98] = true, \
	[0x99] = true, [0x9a] = true, [0x9b] = true, [0x9c] = true, [0x9d] = true, [0x9e] = true, [0x9f] = true, [0xa0] = true, \
	[0xa1] = true, [0xa2] = true, [0xa3] = true, [0xa4] = true, [0xa5] = true, [0xa6] = true, [0xa7] = true, [0xa8] = true, \
	[0xa9] = true, [0xaa] = true, [0xab] = true, [0xac] = true, [0xad] = true, [0xae] = true, [0xaf] = true, [0xb0] = true, \
	[0xb1] = true, [0xb2] = true, [0xb3] = true, [0xb4] = true, [0xb5] = true, [0xb6] = true, [0xb7] = true, [0xb8] = true, \
	[0xb9] = true, [0xba] = true, [0xbb] = true, [0xbc] = true, [0xbd] = true, [0xbe] = true, [0xbf] = true, [0xc0] = true, \
	[0xc1] = true, [0xc2] = true, [0xc3] = true, [0xc4] = true, [0xc5] = true, [0xc6] = true, [0xc7] = true, [0xc8] = true, \
	[0xc9] = true, [0xca] = true, [0xcb] = true, [0xcc] = true, [0xcd] = true, [0xce] = true, [0xcf] = true, [0xd0] = true, \
	[0xd1] = true, [0xd2] = true, [0xd3] = true, [0xd4] = true, [0xd5] = true, [0xd6] = true, [0xd7] = true, [0xd8] = true, \
	[0xd9] = true, [0xda] = true, [0xdb] = true, [0xdc] = true, [0xdd] = true, [0xde] = true, [0xdf] = true, [0xe0] = true, \
	[0xe1] = true, [0xe2] = true, [0xe3] = true, [0xe4] = true, [0xe5] = true, [0xe6] = true, [0xe7] = true, [0xe8] = true, \
	[0xe9] = true, [0xea] = true, [0xeb] = true, [0xec] = true, [0xed] = true, [0xee] = true, [0xef] = true, [0xf0] = true, \
	[0xf1] = true, [0xf2] = true, [0xf3] = true, [0xf4] = true, [0xf5] = true, [0xf6] = true, [0xf7] = true, [0xf8] = true, \
	[0xf9] = true, [0xfa] = true, [0xfb] = true, [0xfc] = true, [0xfd] = true, [0xfe] = true, [0xff] = true

/** Generic wrapper macro to return if there's insufficient memory to satisfy the request on the sbuff
 *
 */
#define FR_SBUFF_RETURN(_func, _sbuff, ...) \
do { \
	ssize_t _slen; \
	_slen = _func(_sbuff, ## __VA_ARGS__ ); \
	if (_slen < 0) return _slen; \
} while (0)

/** @name Ephemeral copying macros
 * @{
 */

/** @cond */

/** Copy another fr_sbuff_t, modifying it.
 *
 * @private
 */
#define _FR_SBUFF(_sbuff_or_marker, _start, _current, _end, _extend, _eof, _adv_parent) \
((fr_sbuff_t){ \
	.buff		= fr_sbuff_buff(_sbuff_or_marker), \
	.start		= (_start), \
	.end		= (_end), \
	.p		= (_current), \
	.is_const 	= fr_sbuff_ptr(_sbuff_or_marker)->is_const, \
	.adv_parent 	= (_adv_parent), \
	.shifted	= 0, \
	.extend		= (_extend), \
	.eof		= (_eof), \
	.uctx		= fr_sbuff_ptr(_sbuff_or_marker)->uctx, \
	.parent 	= fr_sbuff_ptr(_sbuff_or_marker) \
})
/* @endcond */

/** Create a new sbuff pointing to the same underlying buffer
 *
 * - Parent will _NOT_ be advanced by operations on its child.
 * - Child will have its `start` pointer set to the `p` pointer of the parent.
 *
 * @param[in] _sbuff_or_marker	to make an ephemeral copy of.
 */
#define FR_SBUFF(_sbuff_or_marker) _FR_SBUFF(_sbuff_or_marker, \
					     fr_sbuff_current(_sbuff_or_marker), \
					     fr_sbuff_current(_sbuff_or_marker), \
					     fr_sbuff_end(_sbuff_or_marker), \
					     fr_sbuff_ptr(_sbuff_or_marker)->extend, \
					     fr_sbuff_ptr(_sbuff_or_marker)->eof, \
					     0x00)

/** Create a new sbuff pointing to the same underlying buffer
 *
 * - Parent will _NOT_ be advanced by operations on its child.
 * - Child will have its `start` pointer set to the `start` pointer of the parent.
 *
 * @param[in] _sbuff_or_marker	to make an ephemeral copy of.
 */
#define FR_SBUFF_ABS(_sbuff_or_marker) _FR_SBUFF(_sbuff_or_marker, \
						 fr_sbuff_start(_sbuff_or_marker), \
						 fr_sbuff_current(_sbuff_or_marker), \
						 fr_sbuff_end(_sbuff_or_marker), \
						 fr_sbuff_ptr(_sbuff_or_marker)->extend, \
						 fr_sbuff_ptr(_sbuff_or_marker)->eof, \
						 0x00)

/** Create a new sbuff pointing to the same underlying buffer
 *
 * The intent of this sbuff type is to allow parsing operations to be performed
 * on a subset of the buffer data.
 *
 * - Parent will _NOT_ be advanced by operations on its child.
 * - Child will have its `start` pointer set to the `start` pointer of the parent.
 * - Child will have its `end` pointer set to the `p` pointer of the parent.
 * - Child will not extend parent.
 *
 * @param[in] _sbuff_or_marker	to make an ephemeral copy of.
 */
#define FR_SBUFF_REPARSE(_sbuff_or_marker) _FR_SBUFF(_sbuff_or_marker, \
						     fr_sbuff_start(_sbuff_or_marker), \
						     fr_sbuff_start(_sbuff_or_marker), \
						     fr_sbuff_current(_sbuff_or_marker), \
						     NULL, \
						     NULL, \
						     0x00)

/** Create a new sbuff pointing to the same underlying buffer
 *
 * - Parent `p` pointer will be advanced with child's `p` pointer.
 * - Child will have its `start` pointer set to the `p` pointer of the parent.
 *
 * @param[in] _sbuff_or_marker	to make an ephemeral copy of.
 */
#define FR_SBUFF_BIND_CURRENT(_sbuff_or_marker) _FR_SBUFF(_sbuff_or_marker, \
							  fr_sbuff_current(_sbuff_or_marker), \
							  fr_sbuff_current(_sbuff_or_marker), \
							  fr_sbuff_end(_sbuff_or_marker), \
							  fr_sbuff_ptr(_sbuff_or_marker)->extend, \
							  fr_sbuff_ptr(_sbuff_or_marker)->eof, \
							  0x01)

/** Create a new sbuff pointing to the same underlying buffer
 *
 * - Parent `p` pointer will be advanced with child's `p` pointer.
 * - Child will have its `start` pointer set to the `start` pointer of the parent.
 *
 * @param[in] _sbuff_or_marker	to make an ephemeral copy of.
 */
#define FR_SBUFF_BIND_CURRENT_ABS(_sbuff_or_marker) _FR_SBUFF(_sbuff_or_marker, \
								 fr_sbuff_start(_sbuff_or_marker), \
								 fr_sbuff_current(_sbuff_or_marker), \
								 fr_sbuff_end(_sbuff_or_marker), \
								 fr_sbuff_ptr(_sbuff_or_marker)->extend, \
								 fr_sbuff_ptr(_sbuff_or_marker)->eof, \
								 0x01)

/** Creates an empty sbuff which can then be used as a destination for printing
 *
 * @note The return value of the function should be used to determine how much
 *	 data was written to the buffer.
 *
 * @param[in] _start		of the buffer.
 * @param[in] _len_or_end	Length of the buffer or the end pointer.
 */
#define FR_SBUFF_OUT(_start, _len_or_end) \
((fr_sbuff_t){ \
	.buff_i		= _start, \
	.start_i	= _Generic((_start), \
				char *		: _start, \
				uint8_t *	: _start \
			), \
	.end_i		= _Generic((_len_or_end), \
				size_t		: (char const *)(_start) + ((size_t)(_len_or_end) - 1), \
				long		: (char const *)(_start) + ((size_t)(_len_or_end) - 1), \
				int		: (char const *)(_start) + ((size_t)(_len_or_end) - 1), \
				unsigned int	: (char const *)(_start) + ((size_t)(_len_or_end) - 1), \
				char *		: (char const *)(_len_or_end), \
				char const *	: (char const *)(_len_or_end) \
			), \
	.p_i		= _start, \
	.is_const	= false, \
})

/** Creates an sbuff from existing data, so the caller can read from it.
 *
 * @note The return value of the function should be used to determine how much
 *	 data was written to the buffer.
 *
 * @param[in] _start		of the buffer.
 * @param[in] _len_or_end	Length of the buffer or the end pointer.
 */
#define FR_SBUFF_IN(_start, _len_or_end) \
((fr_sbuff_t){ \
	.buff_i		= _start, \
	.start_i	= _Generic((_start), \
				char *		: _start, \
				char const *	: _start, \
				uint8_t *	: _start, \
				uint8_t const *	: _start \
			), \
	.end_i		= _Generic((_len_or_end), \
				size_t		: (char const *)(_start) + (size_t)(_len_or_end), \
				long		: (char const *)(_start) + (size_t)(_len_or_end), \
				int		: (char const *)(_start) + (size_t)(_len_or_end), \
				unsigned int	: (char const *)(_start) + (size_t)(_len_or_end), \
				char *		: (char const *)(_len_or_end), \
				char const *	: (char const *)(_len_or_end) \
			), \
	.p_i		= _start, \
	.is_const	= true, \
})

#define FR_SBUFF_IN_STR(_start) FR_SBUFF_IN(_start, strlen(_start))

/** Structure to encapsulate a thread local sbuff information
 *
 */
typedef struct {
	fr_sbuff_t			sbuff;		//!< Thread local sbuff.
	fr_sbuff_uctx_talloc_t		tctx;		//!< Thread local tctx.
} fr_sbuff_thread_local_t;

static inline int _sbuff_thread_local_free(void *sbtl)
{
	return talloc_free(sbtl);
}

/** Create a function local and thread local extensible sbuff
 *
 * @param[out] _sbuff_out	Where to write a pointer to the thread local sbuff
 * @param[in] _init		Initial size for the sbuff buffer.
 * @param[in] _max		Maximum size of the sbuff buffer.
 */
#define FR_SBUFF_TALLOC_THREAD_LOCAL(_out, _init, _max) \
do { \
	static _Thread_local fr_sbuff_thread_local_t *_sbuff_t_local; \
	if (!_sbuff_t_local) { \
		fr_sbuff_thread_local_t *sbtl = talloc_zero(NULL, fr_sbuff_thread_local_t); \
		fr_sbuff_init_talloc(sbtl, &sbtl->sbuff, &sbtl->tctx, _init, _max); \
		fr_atexit_thread_local(_sbuff_t_local, _sbuff_thread_local_free, sbtl); \
		*(_out) = &_sbuff_t_local->sbuff; \
	} else { \
		fr_sbuff_reset_talloc(&_sbuff_t_local->sbuff); \
		*(_out) = &_sbuff_t_local->sbuff; \
	} \
} while (0)

void	fr_sbuff_update(fr_sbuff_t *sbuff, char *new_buff, size_t new_len);

size_t	fr_sbuff_shift(fr_sbuff_t *sbuff, size_t shift, bool move_end);

size_t	fr_sbuff_extend_file(fr_sbuff_extend_status_t *status, fr_sbuff_t *sbuff, size_t extension);

bool	fr_sbuff_eof_file(fr_sbuff_t *sbuff);

size_t	fr_sbuff_extend_talloc(fr_sbuff_extend_status_t *status, fr_sbuff_t *sbuff, size_t extension);

int	fr_sbuff_trim_talloc(fr_sbuff_t *sbuff, size_t len);

int	fr_sbuff_reset_talloc(fr_sbuff_t *sbuff);

static inline void fr_sbuff_terminate(fr_sbuff_t *sbuff)
{
	*sbuff->p = '\0';
}

static inline void _fr_sbuff_init(fr_sbuff_t *out, char const *start, char const *end, bool is_const)
{
	if (unlikely(end < start)) end = start; /* Could be an assert? */

	*out = (fr_sbuff_t){
		.buff_i = start,
		.start_i = start,
		.p_i = start,
		.end_i = end,
		.is_const = is_const
	};
}

/*
 *	GCC is stupid and will warn about output variables
 *	being unnitialised, even if they're not dereferenced.
 */
#if defined(__GNUC__) && __GNUC__ >= 11
DIAG_OFF(maybe-uninitialized)
#endif

/** Initialise an sbuff around a stack allocated buffer for printing
 *
 * Will \0 terminate the output buffer.
 *
 * @param[out] _out		Pointer to buffer.
 * @param[in] _start		Start of the buffer.  Cannot be const.
 * @param[in] _len_or_end	Either an end pointer or the length
 *				of the buffer.  'end' can be const.
 */
#define fr_sbuff_init_out(_out, _start, _len_or_end) \
do { \
  *(_start) = '\0'; \
  _fr_sbuff_init(_out, _start, \
  _Generic((_len_or_end), \
	size_t		: (char const *)(_start) + ((size_t)(_len_or_end) - 1), \
	long		: (char const *)(_start) + ((size_t)(_len_or_end) - 1), \
	int		: (char const *)(_start) + ((size_t)(_len_or_end) - 1), \
	char *		: (char const *)(_len_or_end), \
	char const *	: (char const *)(_len_or_end) \
 ), \
 false); \
} while (0)

#if defined(__GNUC__) && __GNUC__ >= 11
DIAG_ON(maybe-uninitialized)
#endif

/** Initialise an sbuff around a stack allocated buffer for parsing
 *
 * @param[out] _out		Pointer to buffer.
 * @param[in] _start		Start of the buffer.
 * @param[in] _len_or_end	Either an end pointer or the length
 *				of the buffer.
 */
#define fr_sbuff_init_in(_out, _start, _len_or_end) \
_fr_sbuff_init(_out, _start, \
_Generic((_len_or_end), \
	size_t		: (char const *)(_start) + (size_t)(_len_or_end), \
	long		: (char const *)(_start) + (size_t)(_len_or_end), \
	int		: (char const *)(_start) + (size_t)(_len_or_end), \
	char *		: (char const *)(_len_or_end), \
	char const *	: (char const *)(_len_or_end) \
), \
IS_CONST(char *, _start))

/** Initialise a special sbuff which automatically reads in more data as the buffer is exhausted
 *
 * @param[out] sbuff	to initialise.
 * @param[out] fctx	to initialise.  Must have a lifetime >= to the sbuff.
 * @param[in] buff	Temporary buffer to use for storing file contents.
 * @param[in] len	Length of the temporary buffer.
 * @param[in] file	to read from.
 * @param[in] max	The maximum length of data to read from the file.
 * @return
 *	- The passed sbuff on success.
 *	- NULL on failure.
 */
static inline fr_sbuff_t *fr_sbuff_init_file(fr_sbuff_t *sbuff, fr_sbuff_uctx_file_t *fctx,
					     char *buff, size_t len, FILE *file, size_t max)
{
	*fctx = (fr_sbuff_uctx_file_t){
		.file = file,
		.max = max,
		.buff_end = buff + len		//!< Store the real end
	};

	*sbuff = (fr_sbuff_t){
		.buff = buff,
		.start = buff,
		.p = buff,
		.end = buff,			//!< Starts with 0 bytes available
		.extend = fr_sbuff_extend_file,
		.eof = fr_sbuff_eof_file,
		.uctx = fctx
	};

	return sbuff;
}

/** Initialise a special sbuff which automatically extends as additional data is written
 *
 * @param[in] ctx	to allocate buffer in.
 * @param[out] sbuff	to initialise.
 * @param[out] tctx	to initialise.  Must have a lifetime >= to the sbuff.
 * @param[in] init	The length of the initial buffer, excluding \0 byte.
 * @param[in] max	The maximum length of the buffer.
 * @return
 *	- The passed sbuff on success.
 *	- NULL on failure.
 */
static inline fr_sbuff_t *fr_sbuff_init_talloc(TALLOC_CTX *ctx,
					       fr_sbuff_t *sbuff, fr_sbuff_uctx_talloc_t *tctx,
					       size_t init, size_t max)
{
	char *buff;

	*tctx = (fr_sbuff_uctx_talloc_t){
		.ctx = ctx,
		.init = init,
		.max = max
	};

	/*
	 *	Allocate the initial buffer
	 *
	 *	We always allocate a buffer so we don't
	 *	trigger ubsan errors by performing
	 *	arithmetic on NULL pointers.
	 */
	buff = talloc_zero_array(ctx, char, init + 1);
	if (!buff) {
		fr_strerror_printf("Failed allocating buffer of %zu bytes", init + 1);
		memset(sbuff, 0, sizeof(*sbuff));	/* clang scan */
		return NULL;
	}

	*sbuff = (fr_sbuff_t){
		.buff = buff,
		.start = buff,
		.p = buff,
		.end = buff + init,
		.extend = fr_sbuff_extend_talloc,
		.uctx = tctx
	};

	return sbuff;
}
/** @} */

/** @name Accessors
 *
 * Caching the values of these pointers or the pointer values from the sbuff
 * directly is strongly discouraged as they can become invalidated during
 * stream parsing or when printing to an auto-expanding buffer.
 *
 * These functions should only be used to pass sbuff pointers into 3rd party
 * APIs.
 *
 * @{
 */

/** Return a pointer to the sbuff
 *
 * @param[in] _sbuff_or_marker	to return a pointer to.
 * @return A pointer to the sbuff.
 */
#define fr_sbuff_ptr(_sbuff_or_marker) \
	_Generic((_sbuff_or_marker), \
		 fr_sbuff_t *			: ((fr_sbuff_t *)(_sbuff_or_marker)), \
		 fr_sbuff_marker_t *		: ((fr_sbuff_marker_t *)(_sbuff_or_marker))->parent \
	)

/** Return a pointer to the start of the underlying buffer in an sbuff or one of its markers
 *
 * @param[in] _sbuff_or_marker	to return the buffer for.
 * @return A pointer to the start of the buffer.
 */
#define fr_sbuff_buff(_sbuff_or_marker) \
	_Generic((_sbuff_or_marker), \
		 fr_sbuff_t *			: ((fr_sbuff_t const *)(_sbuff_or_marker))->buff, \
		 fr_sbuff_t const *		: ((fr_sbuff_t const *)(_sbuff_or_marker))->buff, \
		 fr_sbuff_marker_t *		: ((fr_sbuff_marker_t const *)(_sbuff_or_marker))->parent->buff, \
		 fr_sbuff_marker_t const *	: ((fr_sbuff_marker_t const *)(_sbuff_or_marker))->parent->buff \
	)

/** Return a pointer to the 'start' position of an sbuff or one of its markers
 *
 * The start position is not necessarily the start of the buffer, and is
 * advanced every time an sbuff is copied.
 *
 * @param[in] _sbuff_or_marker	to return the start position of.
 * @return A pointer to the start position of the buffer.
 */
#define fr_sbuff_start(_sbuff_or_marker) \
	(_Generic((_sbuff_or_marker), \
		  fr_sbuff_t *			: ((fr_sbuff_t const *)(_sbuff_or_marker))->start, \
		  fr_sbuff_t const *		: ((fr_sbuff_t const *)(_sbuff_or_marker))->start, \
		  fr_sbuff_marker_t *		: ((fr_sbuff_marker_t const *)(_sbuff_or_marker))->parent->start, \
		  fr_sbuff_marker_t const *	: ((fr_sbuff_marker_t const *)(_sbuff_or_marker))->parent->start \
	))

/** Return a pointer to the 'current' position of an sbuff or one of its markers
 *
 * @note Should not be derferenced as it may point past the end of the buffer.
 * Use #fr_sbuff_char to get the current char.
 *
 * @param[in] _sbuff_or_marker	to return the current position of.
 * @return A pointer to the current position of the buffer or marker.
 */
#define fr_sbuff_current(_sbuff_or_marker) \
	(_Generic((_sbuff_or_marker), \
		  fr_sbuff_t *			: ((fr_sbuff_t const *)(_sbuff_or_marker))->p, \
		  fr_sbuff_t const *		: ((fr_sbuff_t const *)(_sbuff_or_marker))->p, \
		  fr_sbuff_marker_t *		: ((fr_sbuff_marker_t const *)(_sbuff_or_marker))->p, \
		  fr_sbuff_marker_t const *	: ((fr_sbuff_marker_t const *)(_sbuff_or_marker))->p \
	))

/** Return a pointer to the 'end' position of an sbuff or one of its markers
 *
 * @param[in] _sbuff_or_marker	to return the end position of.
< * @return A pointer to the end position of the buffer or marker.
 */
#define fr_sbuff_end(_sbuff_or_marker) \
	(_Generic((_sbuff_or_marker), \
		  fr_sbuff_t *			: ((fr_sbuff_t const *)(_sbuff_or_marker))->end, \
		  fr_sbuff_t const *		: ((fr_sbuff_t const *)(_sbuff_or_marker))->end, \
		  fr_sbuff_marker_t *		: ((fr_sbuff_marker_t const *)(_sbuff_or_marker))->parent->end, \
		  fr_sbuff_marker_t const *	: ((fr_sbuff_marker_t const *)(_sbuff_or_marker))->parent->end \
	))

/** Return the value of the shifted field
 *
 * @param[in] _sbuff_or_marker	to return the position of.
 * @return the number of bytes the buffer has been shifted.
 */
#define fr_sbuff_shifted(_sbuff_or_marker) \
	(_Generic((_sbuff_or_marker), \
		  fr_sbuff_t *			: ((fr_sbuff_t const *)(_sbuff_or_marker))->shifted, \
		  fr_sbuff_t const *		: ((fr_sbuff_t const *)(_sbuff_or_marker))->shifted, \
		  fr_sbuff_marker_t *		: ((fr_sbuff_marker_t const *)(_sbuff_or_marker))->parent->shifted, \
		  fr_sbuff_marker_t const *	: ((fr_sbuff_marker_t const *)(_sbuff_or_marker))->parent->shifted \
	))

/** Return the current char pointed to by the sbuff or '\0' if no more chars remain
 *
 * @note Should be used in place of #fr_sbuff_current if switching over the current char.
 *
 * @param[in] _sbuff_or_marker	to return the current char from.
 * @param[in] _eob		char used to indicate End of Buffer, usually '\0'.
 * @return The current char pointed to be the sbuff.
 */
#define fr_sbuff_char(_sbuff_or_marker, _eob) \
	(fr_sbuff_current(_sbuff_or_marker) >= fr_sbuff_end(_sbuff_or_marker) ? _eob : *fr_sbuff_current(_sbuff_or_marker))

/** Return the current char as a uint8_t, pointed to by the sbuff or '\0' if no more chars remain
 *
 * @note  Should be used in place of #fr_sbuff_char when using the char as an index to an array
 *
 * @param[in] _sbuff_or_marker	to return the current char from.
 * @param[in] _eob		char used to indicate End of Buffer, usually '\0'.
 * @return The current char pointed to be the sbuff.
 */
#define fr_sbuff_uint8(_sbuff_or_marker, _eob) ((uint8_t) fr_sbuff_char(_sbuff_or_marker, _eob))

/** Start a switch block over the current sbuff char
 *
 * @note '\0' is used to indicate EOB.
 *
 * @param[in] _sbuff_or_marker	to return the current char from.
 * @param[in] _eob		char used to indicate End of Buffer, usually '\0'.
 */
#define fr_sbuff_switch(_sbuff_or_marker, _eob) \
	switch (fr_sbuff_char(_sbuff_or_marker, _eob))
/** @} */

/** @name Length calculations
 * @{
 */

/** Return the difference in position between the two sbuffs or markers
 *
 * @param[in] _a	The first sbuff or marker.
 * @param[in] _b	The second sbuff or marker.
 * @return
 *	- >0 the number of bytes _a is ahead of _b.
 *	- 0 _a and _b are the same position.
 *	- <0 the number of bytes _a is behind of _b.
 */
#define fr_sbuff_diff(_a, _b) \
	((ssize_t)(fr_sbuff_current(_a) - fr_sbuff_current(_b)))

/** Return the number of bytes remaining between the sbuff or marker and the end of the buffer
 *
 * @note Do not use this in functions that may be used for stream parsing
 *	 unless you're sure you know what you're doing.
 *	 The value return does not reflect the number of bytes that may
 *	 be potentially read from the stream, only the number of bytes
 *	 until the end of the current chunk.
 *
 * @param[in] _sbuff_or_marker	to return the number of bytes remaining for.
 * @return
 *	- >0 the number of bytes remaining before we reach the end of the buffer.
 *	- -0 we're at the end of the buffer.
 */
#define fr_sbuff_remaining(_sbuff_or_marker) \
	((size_t)(fr_sbuff_end(_sbuff_or_marker) < fr_sbuff_current(_sbuff_or_marker) ? \
		0 : (fr_sbuff_end(_sbuff_or_marker) - fr_sbuff_current(_sbuff_or_marker))))

/** Return the number of bytes remaining between the start of the sbuff or marker and the current position
 *
 * @param[in] _sbuff_or_marker	to return the number of bytes used for.
 * @return
 *	- >0 the number of bytes the current position has advanced past the start.
 *	- -0 the current position is at the start of the buffer.
 */
#define fr_sbuff_used(_sbuff_or_marker) \
	((size_t)(fr_sbuff_start(_sbuff_or_marker) > fr_sbuff_current(_sbuff_or_marker) ? \
		0 : (fr_sbuff_current(_sbuff_or_marker) - fr_sbuff_start(_sbuff_or_marker))))

/** Sets an error marker in the parent
 *
 * If an error already exists at this level it will be used instead of the provided error.
 *
 * @param[in] sbuff	who's parent we'll set the error marker in.
 * @param[in] err	marker to set.
 * @return <0 the negative offset of the error.
 */
static inline fr_slen_t _fr_sbuff_error(fr_sbuff_t *sbuff, char const *err)
{
	fr_sbuff_t	*parent = sbuff->parent;
	fr_slen_t	slen;

	if (sbuff->err) err = sbuff->err;
	if (parent) parent->err = err;

	slen = -((err - fr_sbuff_start(sbuff)) + 1);

#if defined(__clang_analyzer__) || defined (__COVERITY__)
	/*
	 *	Convince clang that the return value
	 *	is always negative. It never can be
	 *	else the sbuff code is very broken.
	 */
	if (slen >= 0) return -1;
#endif

	return slen;
}

/** Return the current position as an error marker
 *
 * @param[in] _sbuff_or_marker		Error marker will be set from the current position of this sbuff.
 *
 * +1 is added to the position to disambiguate with 0 meaning "parsed no data".
 *
 * An error at offset 0 will be returned as -1.
 */
#define fr_sbuff_error(_sbuff_or_marker) \
	_fr_sbuff_error(fr_sbuff_ptr(_sbuff_or_marker), fr_sbuff_current(_sbuff_or_marker))

/** Like fr_sbuff_used, but adjusts for the value returned for the amount shifted
 *
 * @param[in] _sbuff_or_marker	to return the number of bytes used for.
 * @return
 *	- >0 the number of bytes the current position has advanced past the start +
 *	     the amount the buffer has shifted.
 *	- -0 the current position is at the start of the buffer (and hasn't been shifted).
 */
#define fr_sbuff_used_total(_sbuff_or_marker) \
	((size_t)((fr_sbuff_current(_sbuff_or_marker) + fr_sbuff_shifted(_sbuff_or_marker)) - fr_sbuff_start(_sbuff_or_marker)))

/** The length of the underlying buffer
 *
 * @param[in] _sbuff_or_marker	to return the length of.
 * @return The length of the underlying buffer (minus 1 byte for \0).
 */
#define fr_sbuff_len(_sbuff_or_marker) \
	((size_t)(fr_sbuff_end(_sbuff_or_marker) - fr_sbuff_buff(_sbuff_or_marker)))

/** How many bytes the sbuff or marker is behind its parent
 *
 * @param[in] _sbuff_or_marker
 * @return
 *	- 0 the sbuff or marker is ahead of its parent.
 *	- >0 the number of bytes the marker is behind its parent.
 */
#define fr_sbuff_behind(_sbuff_or_marker) \
	(fr_sbuff_current(_sbuff_or_marker) > fr_sbuff_current((_sbuff_or_marker)->parent) ? \
		0 : fr_sbuff_current((_sbuff_or_marker)->parent) - fr_sbuff_current(_sbuff_or_marker))

/** How many bytes the sbuff or marker is ahead of its parent
 *
 * @return
 *	- 0 the sbuff or marker is behind its parent.
 *	- >0 the number of bytes the marker is ahead of its parent.
 */
#define fr_sbuff_ahead(_sbuff_or_marker) \
	(fr_sbuff_current((_sbuff_or_marker)->parent) > fr_sbuff_current(_sbuff_or_marker) ? \
		0 : fr_sbuff_current(_sbuff_or_marker) - fr_sbuff_current((_sbuff_or_marker)->parent))

/** Return the current position in the sbuff as a negative offset
 *
 */
#define FR_SBUFF_ERROR_RETURN(_sbuff_or_marker) return fr_sbuff_error(_sbuff_or_marker)

/** Check if _len bytes are available in the sbuff, and if not return -1
 *
 */
#define FR_SBUFF_CHECK_REMAINING_RETURN(_sbuff, _len) \
	if ((_len) > fr_sbuff_remaining(_sbuff)) return -1

static inline size_t _fr_sbuff_extend_lowat(fr_sbuff_extend_status_t *status, fr_sbuff_t *in, size_t remaining, size_t lowat)
{
	size_t extended;
	fr_sbuff_extend_status_t our_status = FR_SBUFF_FLAG_NONE;

	if (!fr_sbuff_is_extendable(in)) {
	no_extend:
		if (status) *status = our_status;
		return remaining;
	}

	/* Still have data remaining, no need to try and extend */
	if (remaining >= lowat) goto no_extend;

	if (!in->extend || ((extended = in->extend(&our_status, in, lowat - remaining)) == 0)) {
		goto no_extend;
	}

	our_status |= FR_SBUFF_FLAG_EXTENDED;

	if (status) *status = our_status;
	return remaining + extended;
}

/** Extend a buffer if we're below the low water mark
 *
 * @param[out] _status		Should be initialised to FR_SBUFF_EXTENDABLE
 *				for the first call to this function if used
 *				as a loop condition.
 *				Will be filled with the result of the previous
 *				call, and can be used to determine if the buffer
 *				was extended.
 * @param[in] _sbuff_or_marker	to extend.
 * @param[in] _lowat		If bytes remaining are below the amount, extend.
 * @return
 *	- 0 if there are no bytes left in the buffer and we couldn't extend.
 *	- >0 the number of bytes in the buffer after extending.
 */
#define fr_sbuff_extend_lowat(_status, _sbuff_or_marker, _lowat) \
	_fr_sbuff_extend_lowat(_status, \
			       fr_sbuff_ptr(_sbuff_or_marker), \
			       fr_sbuff_remaining(_sbuff_or_marker), _lowat)

/** Check if _len bytes are available in the sbuff and extend the buffer if possible
 *
 * If we do not have _len bytes in the sbuff after extending, then return.
 *
 * @param[in] _sbuff	to extend.
 * @param[in] _len	The minimum amount the sbuff should be extended by.
 * @return -1 if _len bytes are not available in the sbuff after attempting to extend it.
 */
#define FR_SBUFF_EXTEND_LOWAT_OR_RETURN(_sbuff, _len) \
do { \
	size_t _remaining = fr_sbuff_extend_lowat(NULL, _sbuff, _len); \
	if (_remaining < _len) return -1; \
} while (0)

/** Extend a buffer if no space remains
 *
 * @param[in] _sbuff_or_marker	to extend.
 * @return
 *	- 0 if there are no bytes left in the buffer and we couldn't extend.
 *	- >0 the number of bytes in the buffer after extending.
 */
#define fr_sbuff_extend(_sbuff_or_marker) fr_sbuff_extend_lowat(NULL, _sbuff_or_marker, 1)

/** @} */

/** @name Position modification (recursive)
 *
 * Change the current position of pointers in the sbuff and their children.
 * @{
 */

/** Update the position of p in a list of sbuffs
 *
 * @note Do not call directly.
 */
static inline void _fr_sbuff_set_recurse(fr_sbuff_t *sbuff, char const *p)
{
	sbuff->p_i = p;
	sbuff->err = NULL;	/* Modifying the position of the sbuff clears the error */

	if (sbuff->adv_parent && sbuff->parent) _fr_sbuff_set_recurse(sbuff->parent, p);
}

static inline ssize_t _fr_sbuff_marker_set(fr_sbuff_marker_t *m, char const *p)
{
	fr_sbuff_t 	*sbuff = m->parent;
	char		*current = m->p;

	if (unlikely(p > sbuff->end)) return -1;
	if (unlikely(p < sbuff->start)) return 0;

	sbuff->err = NULL;	/* Modifying the position of any markers clears the error, unsure if this is correct? */
	m->p_i = p;

	return p - current;
}

static inline ssize_t _fr_sbuff_set(fr_sbuff_t *sbuff, char const *p)
{
	char const *c;

	if (unlikely(p > sbuff->end)) return -1;
	if (unlikely(p < sbuff->start)) return 0;

	c = sbuff->p;
	_fr_sbuff_set_recurse(sbuff, p);

	return p - c;
}

/** Set the position in a sbuff using another sbuff, a char pointer, or a length
 *
 * @param[in] _dst	sbuff or marker to set the position for.
 * @param[in] _src	Variable to glean new position from.  Behaviour here
 *			depends on the type of the variable.
 *			- sbuff, the current position of the sbuff.
 *			- marker, the current position of the marker.
 *			- pointer, the position of the pointer.
 *			- size_t, _dst->start + _src.
 * @return
 *	- 0	not advanced.
 *	- >0	the number of bytes the sbuff was advanced by.
 *	- <0	the number of bytes the sbuff was moved backwards by, or -1 if
 *		the new position is past the end of the buffer.
 */
#define fr_sbuff_set(_dst, _src) \
_Generic((_dst), \
	 fr_sbuff_t *			: _fr_sbuff_set, \
	 fr_sbuff_marker_t *		: _fr_sbuff_marker_set \
)(_dst, \
_Generic((_src), \
	fr_sbuff_t *			: fr_sbuff_current((fr_sbuff_t const *)(_src)), \
	fr_sbuff_t const *		: fr_sbuff_current((fr_sbuff_t const *)(_src)), \
	fr_sbuff_marker_t *		: fr_sbuff_current((fr_sbuff_marker_t const *)(_src)), \
	fr_sbuff_marker_t const *	: fr_sbuff_current((fr_sbuff_marker_t const *)(_src)), \
	char const *			: (char const *)(_src), \
	char *				: (char const *)(_src), \
	size_t				: (fr_sbuff_start(_dst) + (uintptr_t)(_src)) \
))

/** Set an sbuff to a given position, and return how much it was advanced
 *
 * @param[in] _dst	to modify.
 * @param[in] _src	position to set it too.
 * @return The number of bytes _dst was advanced.
 */
#define FR_SBUFF_SET_RETURN(_dst, _src) return fr_sbuff_set(_dst, _src)

/** Advance position in sbuff by N bytes
 *
 * @param[in] _sbuff_or_marker	to advance.
 * @param[in] _len		How much to advance sbuff by.
 * @return
 *	- 0	not advanced.
 *	- >0	the number of bytes the sbuff was advanced by.
 *	- <0	the number of bytes the sbuff was moved backwards by, or -1 if
 *		the new position is past the end of the buffer.
 */
#define fr_sbuff_advance(_sbuff_or_marker, _len)  fr_sbuff_set(_sbuff_or_marker, (fr_sbuff_current(_sbuff_or_marker) + (_len)))
#define FR_SBUFF_ADVANCE_RETURN(_sbuff, _len) FR_SBUFF_RETURN(fr_sbuff_advance, _sbuff, _len)

/** Reset the current position of the sbuff to the start of the string
 *
 */
static inline void fr_sbuff_set_to_start(fr_sbuff_t *sbuff)
{
	_fr_sbuff_set_recurse(sbuff, sbuff->start);
}

/** Reset the current position of the sbuff to the end of the string
 *
 */
static inline void fr_sbuff_set_to_end(fr_sbuff_t *sbuff)
{
	_fr_sbuff_set_recurse(sbuff, sbuff->end);
}
/** @} */

/** @name Add a marker to an sbuff
 *
 * Markers are used to indicate an area of the code is working at a particular
 * point in a string buffer.
 *
 * If the sbuff is performing stream parsing, then markers are used to update
 * any pointers to the buffer, as the data in the buffer is shifted to make
 * room for new data from the stream.
 *
 * If the sbuff is being used to create strings, then the markers are updated
 * if the buffer is re-allocated.
 * @{
 */

/** Adds a new pointer to the beginning of the list of pointers to update
 *
 * @param[out] m	to initialise.
 * @param[in] sbuff	to associate marker with.
 * @return The position the marker was set to.
 */
static inline char *fr_sbuff_marker(fr_sbuff_marker_t *m, fr_sbuff_t *sbuff)
{
	*m = (fr_sbuff_marker_t){
		.next = sbuff->m,	/* Link into the head */
		.p = sbuff->p,		/* Set the current position in the sbuff */
		.parent = sbuff		/* Record which sbuff this marker was associated with */
	};
	sbuff->m = m;

	return sbuff->p;
}

/** Used to update the position of an 'end' position marker
 *
 * Updates a marker so that it represents a 'constrained' end.
 * If max > fr_sbuff_remaining() + fr_sbuff_used_total(), then the marker will
 * be set to the end of the sbuff.
 *
 * Otherwise the marker will be set to the position indicated by
 * start + (max - fr_sbuff_used_total()).
 *
 * This is used to add a constraint on the amount data that can be copied from
 * an extendable buffer.
 *
 * @param[in] m		Marker created with #fr_sbuff_marker.
 * @param[in] max 	amount of data we allow to be read from
 *			the sbuff.  May be SIZE_MAX in which
 *			case there is no constraint imposed
 *			and the marker is set to the end of the buffer.
 */
static inline char *fr_sbuff_marker_update_end(fr_sbuff_marker_t *m, size_t max)
{
	fr_sbuff_t	*sbuff = m->parent;
	size_t		used = fr_sbuff_used_total(sbuff);
	size_t		left;

	/*
	 *	Clamp at max instead of overflowing.
	 */
	if (used >= max) {
		m->p = fr_sbuff_current(sbuff);
		return m->p;
	}

	left = max - used;

	m->p = (left > fr_sbuff_remaining(sbuff) ?
	       fr_sbuff_end(sbuff) :
	       fr_sbuff_current(sbuff) + left);

	return m->p;
}

/** Trims the linked list back to the specified pointer
 *
 * Pointers should be released in the inverse order to allocation.
 *
 * Alternatively the oldest pointer can be released, resulting in any newer pointer
 * also being removed from the list.  Releasing a pointer which was already removed,
 * because an older pointer was released, does nothing.
 *
 * @param[in] m		to release.
 */
static inline void fr_sbuff_marker_release(fr_sbuff_marker_t *m)
{
	fr_sbuff_marker_t *m_i;

	/*
	 *	A debug build zeroes a released marker, including `m->parent`.  Releasing the same marker
	 *	a second time therefore does nothing.
	 *
	 *	Wrap the list walk in a test of `m->parent` rather than returning early.  GCC 14 at -O2
	 *	warns that an early return may leave the parent pointing at a marker on the caller's stack.
	 */
	if (likely(m->parent != NULL)) {
		/*
		 *	The list runs from the newest marker to the oldest.  Only cut the list if `m` is still in
		 *	the list.  When the release of an older marker has already removed `m`, cutting the list at
		 *	`m` would link the markers older than `m` back into the list.  Those markers may already
		 *	be released.
		 */
		for (m_i = m->parent->m; m_i; m_i = m_i->next) {
			if (m_i == m) {
				m->parent->m = m->next;
				break;
			}
		}
	}

#ifndef NDEBUG
	memset(m, 0, sizeof(*m));	/* Use after release */
#endif
}

/** Trims the linked list back to the specified pointer and return how many bytes marker was behind p
 *
 * Pointers should be released in the inverse order to allocation.
 *
 * Alternatively the oldest pointer can be released, resulting in any newer pointer
 * also being removed from the list.
 *
 * @param[in] m		to release.
 * @return
 *	- 0 marker is ahead of p.
 *	- >0 the number of bytes the marker is behind p.
 */
static inline size_t fr_sbuff_marker_release_behind(fr_sbuff_marker_t *m)
{
	size_t len = fr_sbuff_behind(m);
	fr_sbuff_marker_release(m);
	return len;
}

/** Trims the linked list back to the specified pointer and return how many bytes marker was ahead of p
 *
 * Pointers should be released in the inverse order to allocation.
 *
 * Alternatively the oldest pointer can be released, resulting in any newer pointer
 * also being removed from the list.
 *
 * @param[in] m		to release.
 * @return
 *	- 0 marker is ahead of p.
 *	- >0 the number of bytes the marker is behind p.
 */
static inline size_t fr_sbuff_marker_release_ahead(fr_sbuff_marker_t *m)
{
	size_t len = fr_sbuff_ahead(m);
	fr_sbuff_marker_release(m);
	return len;
}

/** Trims the linked list back to the specified pointer and return how many bytes marker was behind p
 *
 * Pointers should be released in the inverse order to allocation.
 *
 * Alternatively the oldest pointer can be released, resulting in any newer pointer
 * also being removed from the list.
 *
 * @param[in] m		to release.
 * @return
 *	- 0 marker is ahead of p.
 *	- >0 the number of bytes the marker is behind p.
 */
static inline size_t fr_sbuff_marker_release_reset_behind(fr_sbuff_marker_t *m)
{
	size_t len = fr_sbuff_behind(m);
	fr_sbuff_set(m->parent, m);
	fr_sbuff_marker_release(m);
	return len;
}

/** Trims the linked list back to the specified pointer and return how many bytes marker was ahead of p
 *
 * Pointers should be released in the inverse order to allocation.
 *
 * Alternatively the oldest pointer can be released, resulting in any newer pointer
 * also being removed from the list.
 *
 * @param[in] m		to release.
 * @return
 *	- 0 marker is ahead of p.
 *	- >0 the number of bytes the marker is behind p.
 */
static inline size_t fr_sbuff_marker_release_reset_ahead(fr_sbuff_marker_t *m)
{
	size_t len = fr_sbuff_ahead(m);
	fr_sbuff_set(m->parent, m);
	fr_sbuff_marker_release(m);
	return len;
}
/** @} */

/** @name Copy data between an sbuff/marker
 *
 * These functions are typically used for moving data between sbuffs
 *
 * @{
 */
size_t _fr_sbuff_move_sbuff_to_sbuff(fr_sbuff_t *out, fr_sbuff_t *in, size_t len);

size_t _fr_sbuff_move_marker_to_sbuff(fr_sbuff_t *out, fr_sbuff_marker_t *in, size_t len);

size_t _fr_sbuff_move_marker_to_marker(fr_sbuff_marker_t *out, fr_sbuff_marker_t *in, size_t len);

size_t _fr_sbuff_move_sbuff_to_marker(fr_sbuff_marker_t *out, fr_sbuff_t *in, size_t len);

/** Copy in as many bytes as possible from one sbuff or marker to another
 *
 * @param[in] _out	to copy into.
 * @param[in] _in	to copy from.
 * @param[in] _len	The maximum length to copy.
 * @return Number of bytes copied.
 */
#define fr_sbuff_move(_out, _in, _len) \
      _Generic((_out), \
	       fr_sbuff_t *		: \
	       		_Generic((_in), \
	       			fr_sbuff_t *		: _fr_sbuff_move_sbuff_to_sbuff((fr_sbuff_t *)_out, (fr_sbuff_t *)_in, _len), \
	       			fr_sbuff_marker_t *	: _fr_sbuff_move_marker_to_sbuff((fr_sbuff_t *)_out, (fr_sbuff_marker_t *)_in, _len) \
	       		), \
	       fr_sbuff_marker_t *	: \
	       		_Generic((_in), \
	       			fr_sbuff_t *		: _fr_sbuff_move_sbuff_to_marker((fr_sbuff_marker_t *)_out, (fr_sbuff_t *)_in, _len), \
	       			fr_sbuff_marker_t *	: _fr_sbuff_move_marker_to_marker((fr_sbuff_marker_t *)_out, (fr_sbuff_marker_t *)_in, _len) \
	       		) \
      )
/** @} */

/** @name Copy/print complete input data to an sbuff
 *
 * These functions are typically used for printing.
 *
 * @{
 */
#define	fr_sbuff_in_char(_sbuff, ...) fr_sbuff_in_bstrncpy(_sbuff, ((char []){ __VA_ARGS__ }), sizeof((char []){ __VA_ARGS__ }))
#define	FR_SBUFF_IN_CHAR_RETURN(_sbuff, ...) FR_SBUFF_RETURN(fr_sbuff_in_bstrncpy, _sbuff, ((char []){ __VA_ARGS__ }), sizeof((char []){ __VA_ARGS__ }))

ssize_t	fr_sbuff_in_strcpy(fr_sbuff_t *sbuff, char const *str);
#define	FR_SBUFF_IN_STRCPY_RETURN(...) FR_SBUFF_RETURN(fr_sbuff_in_strcpy, ##__VA_ARGS__)

ssize_t	fr_sbuff_in_bstrncpy(fr_sbuff_t *sbuff, char const *str, size_t len);
#define	FR_SBUFF_IN_BSTRNCPY_RETURN(...) FR_SBUFF_RETURN(fr_sbuff_in_bstrncpy, ##__VA_ARGS__)

#define fr_sbuff_in_strcpy_literal(_sbuff, _str) fr_sbuff_in_bstrncpy(_sbuff, _str, sizeof(_str) - 1)
#define	FR_SBUFF_IN_STRCPY_LITERAL_RETURN(_sbuff, _str) FR_SBUFF_RETURN(fr_sbuff_in_bstrncpy, _sbuff, _str, sizeof(_str) - 1)

ssize_t	fr_sbuff_in_bstrcpy_buffer(fr_sbuff_t *sbuff, char const *str);
#define	FR_SBUFF_IN_BSTRCPY_BUFFER_RETURN(...) FR_SBUFF_RETURN(fr_sbuff_in_bstrcpy_buffer, ##__VA_ARGS__)

ssize_t	fr_sbuff_in_vsprintf(fr_sbuff_t *sbuff, char const *fmt, va_list ap);
#define	FR_SBUFF_IN_VSPRINTF_RETURN(...) FR_SBUFF_RETURN(fr_sbuff_in_vsprintf, ##__VA_ARGS__)

ssize_t	fr_sbuff_in_sprintf(fr_sbuff_t *sbuff, char const *fmt, ...);
#define	FR_SBUFF_IN_SPRINTF_RETURN(...) FR_SBUFF_RETURN(fr_sbuff_in_sprintf, ##__VA_ARGS__)

ssize_t	fr_sbuff_in_escape(fr_sbuff_t *sbuff, char const *in, size_t inlen, fr_sbuff_escape_rules_t const *e_rules);
#define	FR_SBUFF_IN_ESCAPE_RETURN(...) FR_SBUFF_RETURN(fr_sbuff_in_escape, ##__VA_ARGS__)

bool	fr_sbuff_in_needs_escaping(char const *in, size_t inlen, fr_sbuff_escape_rules_t const *e_rules) CC_HINT(nonnull(1));

ssize_t	fr_sbuff_in_escape_buffer(fr_sbuff_t *sbuff, char const *in, fr_sbuff_escape_rules_t const *e_rules);
#define	FR_SBUFF_IN_ESCAPE_BUFFER_RETURN(...)	FR_SBUFF_RETURN(fr_sbuff_in_escape_buffer, ##__VA_ARGS__)

fr_slen_t fr_sbuff_in_array(fr_sbuff_t *sbuff, char const * const *array, char const *sep);
#define FR_SBUFF_IN_ARRAY(...) FR_SBUFF_RETURN(fr_sbuff_in_array, ##__VA_ARGS__)

/** Lookup a string in a table using an integer value, and copy it to the sbuff
 *
 * @param[out] _slen	Where to write the return value.
 * @param[in] _sbuff	to search in.
 * @param[in] _table	to search for number in.
 * @param[in] _number	to search for.
 * @param[in] _def	Default string value.
 */
#define		fr_sbuff_in_table_str(_slen, _sbuff, _table, _number, _def) \
				      _slen = fr_sbuff_in_strcpy(_sbuff, fr_table_str_by_value(_table, _number, _def))
#define		FR_SBUFF_IN_TABLE_STR_RETURN(_sbuff, _table, _number, _def) \
do { \
	ssize_t		_slen; \
	fr_sbuff_in_table_str(_slen, _sbuff, _table, _number, _def); \
	if (_slen < 0) return _slen; \
} while (0)
/** @} */

/** @name Copy data out of an sbuff
 *
 * These functions are typically used for parsing.
 *
 * @{
 */

/** Toggle any chars to 'true' in out, that were present in, out or in
 *
 */
static inline void fr_sbuff_allowed_merge(bool out[static SBUFF_CHAR_CLASS], bool const in[static SBUFF_CHAR_CLASS])
{
	for (size_t i = 0; i <= UINT8_MAX; i++) out[i] = out[i] || in[i];
}

fr_sbuff_term_t	*fr_sbuff_terminals_amerge(TALLOC_CTX *ctx,
					   fr_sbuff_term_t const *a, fr_sbuff_term_t const *b);

fr_sbuff_err_t	fr_sbuff_out_bstrncpy(size_t *len, fr_sbuff_t *out, fr_sbuff_t *in, size_t max)
		CC_HINT(warn_unused_result);

fr_sbuff_err_t	fr_sbuff_out_bstrncpy_exact(fr_sbuff_t *out, fr_sbuff_t *in, size_t len) CC_HINT(warn_unused_result);

fr_sbuff_err_t	fr_sbuff_out_bstrncpy_allowed(size_t *len, fr_sbuff_t *out, fr_sbuff_t *in, size_t max,
					      bool const allowed[static SBUFF_CHAR_CLASS])
		CC_HINT(warn_unused_result);

fr_sbuff_err_t	fr_sbuff_out_bstrncpy_until(size_t *len, fr_sbuff_t *out, fr_sbuff_t *in, size_t max,
					    fr_sbuff_term_t const *tt,
					    fr_sbuff_unescape_rules_t const *u_rules)
		CC_HINT(warn_unused_result);

fr_sbuff_err_t	fr_sbuff_out_unescape_until(size_t *len, fr_sbuff_t *out, fr_sbuff_t *in, size_t max,
					    fr_sbuff_term_t const *tt,
					    fr_sbuff_unescape_rules_t const *u_rules)
		CC_HINT(warn_unused_result);

/** Find the longest prefix in an sbuff
 *
 * @param[out] _match_len	The length of the matched string.
 *				May be NULL.
 * @param[out] _out		The value resolved in the table.
 * @param[in] _table		to find longest match in.
 * @param[in] _sbuff		containing the needle.
 * @param[in] _def		Default value if no match is found.
 */
#define fr_sbuff_out_by_longest_prefix(_match_len, _out, _table, _sbuff, _def) \
do { \
	size_t		_match_len_tmp; \
	fr_sbuff_extend_lowat(NULL, _sbuff, fr_table_max_needle_len(_table)); \
	*(_out) = fr_table_value_by_longest_prefix(&_match_len_tmp, _table, \
						   fr_sbuff_current(_sbuff), fr_sbuff_remaining(_sbuff), \
						   _def); \
	(void) fr_sbuff_advance(_sbuff, _match_len_tmp); /* can't fail */ \
	*(_match_len) = _match_len_tmp; \
} while (0)

/** Build a talloc wrapper function for a fr_sbuff_out_* function
 *
 * @param[in] _func	to call.
 * @param[in] _in	input sbuff arg.
 * @param[in] _len	expected output len.
 * @param[in] ...	additional arguments to pass to _func.
 */
#define SBUFF_OUT_TALLOC_ERR_FUNC_DEF(_func, _in, _len, ...) \
{ \
	fr_sbuff_t		sbuff; \
	fr_sbuff_uctx_talloc_t	tctx; \
	fr_sbuff_err_t	err; \
	fr_slen_t		slen = -1; \
	if (unlikely(fr_sbuff_init_talloc(ctx, &sbuff, &tctx, \
					  ((_len) != SIZE_MAX) ? (_len) : 1024, \
					  ((_len) != SIZE_MAX) ? (_len) : SIZE_MAX) == NULL)) { \
	error: \
		TALLOC_FREE(sbuff.buff); \
		*out = NULL; \
		return slen; \
	} \
	slen = _func(&err, &sbuff, _in, _len, ##__VA_ARGS__); \
	if (slen < 0) goto error; \
	if (unlikely(fr_sbuff_trim_talloc(&sbuff, SIZE_MAX) < 0)) { \
		slen = -1; \
		goto error; \
	} \
	*out = sbuff.buff; \
	return slen; \
}

/** Build a talloc wrapper function for a fr_sbuff_out_* function
 *
 * @param[in] _func	to call.
 * @param[in] _in	input sbuff arg.
 * @param[in] _len	expected output len.
 * @param[in] ...	additional arguments to pass to _func.
 */
#define SBUFF_OUT_TALLOC_FUNC_DEF(_func, _in, _len, ...) \
{ \
	fr_sbuff_t		sbuff; \
	fr_sbuff_uctx_talloc_t	tctx; \
	fr_slen_t		slen = -1; \
	if (unlikely(fr_sbuff_init_talloc(ctx, &sbuff, &tctx, \
					  ((_len) != SIZE_MAX) ? (_len) : 1024, \
					  ((_len) != SIZE_MAX) ? (_len) : SIZE_MAX) == NULL)) { \
	error: \
		TALLOC_FREE(sbuff.buff); \
		*out = NULL; \
		return slen; \
	} \
	slen = _func(&sbuff, _in, _len, ##__VA_ARGS__); \
	if (slen < 0) goto error; \
	if (unlikely(fr_sbuff_trim_talloc(&sbuff, SIZE_MAX) < 0)) { \
		slen = -1; \
		goto error; \
	} \
	*out = sbuff.buff; \
	return slen; \
}

/** Build a talloc wrapper function for a fr_sbuff_out_* function
 *
 * @param[in] _func	to call.
 * @param[in] ...	additional arguments to pass to _func.
 */
#define SBUFF_OUT_TALLOC_FUNC_NO_LEN_DEF(_func, ...) \
{ \
	fr_sbuff_t		sbuff; \
	fr_sbuff_uctx_talloc_t	tctx; \
	fr_slen_t		slen = -1; \
	if (unlikely(fr_sbuff_init_talloc(ctx, &sbuff, &tctx, 0, SIZE_MAX) == NULL)) { \
	error: \
		TALLOC_FREE(sbuff.buff); \
		*out = NULL; \
		return slen; \
	} \
	slen = _func(&sbuff, ##__VA_ARGS__); \
	if (slen < 0) goto error; \
	if (unlikely(fr_sbuff_trim_talloc(&sbuff, SIZE_MAX) < 0)) { \
		slen = -1; \
		goto error; \
	} \
	*out = sbuff.buff; \
	return slen; \
}

/** Build a talloc wrapper function for a fr_sbuff_out_* function that reports an fr_sbuff_err_t through an argument
 *
 * The wrapper sets the error to #FR_SBUFF_ERR_NO_SPACE when the output buffer
 * cannot be allocated or trimmed, so the caller always receives an error code
 * with a negative return.
 *
 * @param[in] _func	to call.
 * @param[in] _err	fr_sbuff_err_t pointer argument of the wrapper, may be NULL.
 * @param[in] ...	additional arguments to pass to _func after _err.
 */
#define SBUFF_OUT_TALLOC_FUNC_NO_LEN_ERR_DEF(_func, _err, ...) \
{ \
	fr_sbuff_t		sbuff; \
	fr_sbuff_uctx_talloc_t	tctx; \
	fr_slen_t		slen = -1; \
	if (unlikely(fr_sbuff_init_talloc(ctx, &sbuff, &tctx, 0, SIZE_MAX) == NULL)) { \
		if (_err) *(_err) = FR_SBUFF_ERR_NO_SPACE; \
	error: \
		TALLOC_FREE(sbuff.buff); \
		*out = NULL; \
		return slen; \
	} \
	slen = _func(&sbuff, _err, ##__VA_ARGS__); \
	if (slen < 0) goto error; \
	if (unlikely(fr_sbuff_trim_talloc(&sbuff, SIZE_MAX) < 0)) { \
		if (_err) *(_err) = FR_SBUFF_ERR_NO_SPACE; \
		slen = -1; \
		goto error; \
	} \
	*out = sbuff.buff; \
	return slen; \
}

/** Build a talloc wrapper function for a fr_sbuff_out_* function returning fr_sbuff_err_t
 *
 * On any error the buffer is freed and *out is set to NULL.
 *
 * @param[in] _func	to call.
 * @param[in] _in	input sbuff arg.
 * @param[in] _len	expected output len.
 * @param[in] ...	additional arguments to pass to _func.
 */
#define SBUFF_OUT_TALLOC_FUNC_ERR_DEF(_func, _in, _len, ...) \
{ \
	fr_sbuff_t		sbuff; \
	fr_sbuff_uctx_talloc_t	tctx; \
	fr_sbuff_err_t		err; \
	if (unlikely(fr_sbuff_init_talloc(ctx, &sbuff, &tctx, \
					  ((_len) != SIZE_MAX) ? (_len) : 1024, \
					  ((_len) != SIZE_MAX) ? (_len) : SIZE_MAX) == NULL)) { \
		err = FR_SBUFF_ERR_NO_SPACE; \
	error: \
		TALLOC_FREE(sbuff.buff); \
		*out = NULL; \
		return err; \
	} \
	err = _func(&sbuff, _in, _len, ##__VA_ARGS__); \
	if (err != FR_SBUFF_OK) goto error; \
	if (unlikely(fr_sbuff_trim_talloc(&sbuff, SIZE_MAX) < 0)) { \
		err = FR_SBUFF_ERR_NO_SPACE; \
		goto error; \
	} \
	*out = sbuff.buff; \
	return FR_SBUFF_OK; \
}

/** Build a talloc wrapper function for a fr_sbuff_out_* function returning fr_sbuff_err_t and a length
 *
 * The wrapped function takes a `size_t *len` out argument first, which is
 * passed through.  On any error the buffer is freed, *out is set to NULL
 * and *len to 0.
 *
 * @param[in] _func	to call.
 * @param[in] _in	input sbuff arg.
 * @param[in] _max	maximum number of bytes to copy.
 * @param[in] ...	additional arguments to pass to _func.
 */
#define SBUFF_OUT_TALLOC_FUNC_ERR_LEN_DEF(_func, _in, _max, ...) \
{ \
	fr_sbuff_t		sbuff; \
	fr_sbuff_uctx_talloc_t	tctx; \
	fr_sbuff_err_t		err; \
	if (unlikely(fr_sbuff_init_talloc(ctx, &sbuff, &tctx, \
					  ((_max) != SIZE_MAX) ? (_max) : 1024, \
					  ((_max) != SIZE_MAX) ? (_max) : SIZE_MAX) == NULL)) { \
		err = FR_SBUFF_ERR_NO_SPACE; \
	error: \
		TALLOC_FREE(sbuff.buff); \
		*out = NULL; \
		if (len) *len = 0; \
		return err; \
	} \
	err = _func(len, &sbuff, _in, _max, ##__VA_ARGS__); \
	if (err < 0) goto error; \
	if (unlikely(fr_sbuff_trim_talloc(&sbuff, SIZE_MAX) < 0)) { \
		err = FR_SBUFF_ERR_NO_SPACE; \
		goto error; \
	} \
	*out = sbuff.buff; \
	return FR_SBUFF_OK; \
}

static inline fr_sbuff_err_t fr_sbuff_out_abstrncpy(TALLOC_CTX *ctx, char **out, size_t *len, fr_sbuff_t *in, size_t max)
SBUFF_OUT_TALLOC_FUNC_ERR_LEN_DEF(fr_sbuff_out_bstrncpy, in, max)

static inline fr_sbuff_err_t fr_sbuff_out_abstrncpy_exact(TALLOC_CTX *ctx, char **out, fr_sbuff_t *in, size_t len)
SBUFF_OUT_TALLOC_FUNC_ERR_DEF(fr_sbuff_out_bstrncpy_exact, in, len)

static inline fr_sbuff_err_t fr_sbuff_out_abstrncpy_allowed(TALLOC_CTX *ctx, char **out, size_t *len, fr_sbuff_t *in, size_t max,
							    bool const allowed[static SBUFF_CHAR_CLASS])
SBUFF_OUT_TALLOC_FUNC_ERR_LEN_DEF(fr_sbuff_out_bstrncpy_allowed, in, max, allowed)

static inline fr_sbuff_err_t fr_sbuff_out_abstrncpy_until(TALLOC_CTX *ctx, char **out, size_t *len, fr_sbuff_t *in, size_t max,
							  fr_sbuff_term_t const *tt,
							  fr_sbuff_unescape_rules_t const *u_rules)
SBUFF_OUT_TALLOC_FUNC_ERR_LEN_DEF(fr_sbuff_out_bstrncpy_until, in, max, tt, u_rules)

static inline fr_sbuff_err_t fr_sbuff_out_aunescape_until(TALLOC_CTX *ctx, char **out, size_t *len, fr_sbuff_t *in, size_t max,
							  fr_sbuff_term_t const *tt,
							  fr_sbuff_unescape_rules_t const *u_rules)
SBUFF_OUT_TALLOC_FUNC_ERR_LEN_DEF(fr_sbuff_out_unescape_until, in, max, tt, u_rules)
/** @} */

/** @name Look for a token in a particular format, parse it, and write it to the output pointer
 *
 * These functions should not be called directly.  #fr_sbuff_out should be used instead
 * so that if the output variable type changes, the parse rules are automatically changed.
 *
 * On success the input sbuff is advanced past the token.  On failure it is not
 * advanced, and the result says why:
 *
 * - FR_SBUFF_ERR_INPUT_EMPTY no input.
 * - FR_SBUFF_ERR_NOT_FOUND input does not start with a token of the requested type.
 * - FR_SBUFF_ERR_TRAILING the token would continue past the widest representation
 *   of the type (only with no_trailing).  out is set to the type's maximum.
 * - FR_SBUFF_ERR_OVERFLOW / FR_SBUFF_ERR_UNDERFLOW the token is out of range for
 *   the type.  out is set to the type's maximum or minimum.
 * - FR_SBUFF_ERR_EXTEND the input could not be extended.
 * @{
 */
fr_sbuff_err_t fr_sbuff_out_bool(bool *out, fr_sbuff_t *in) CC_HINT(warn_unused_result);

fr_sbuff_err_t fr_sbuff_out_int8(int8_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_int16(int16_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_int32(int32_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_int64(int64_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_ssize(ssize_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_uint8(uint8_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_uint16(uint16_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_uint32(uint32_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_uint64(uint64_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_size(size_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);

fr_sbuff_err_t fr_sbuff_out_uint8_dec(uint8_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_uint16_dec(uint16_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_uint32_dec(uint32_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_uint64_dec(uint64_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_size_dec(size_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);

fr_sbuff_err_t fr_sbuff_out_uint8_oct(uint8_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_uint16_oct(uint16_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_uint32_oct(uint32_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_uint64_oct(uint64_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_size_oct(size_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);

fr_sbuff_err_t fr_sbuff_out_uint8_hex(uint8_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_uint16_hex(uint16_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_uint32_hex(uint32_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_uint64_hex(uint64_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_size_hex(size_t *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);

fr_sbuff_err_t fr_sbuff_out_float32(float *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);
fr_sbuff_err_t fr_sbuff_out_float64(double *out, fr_sbuff_t *sbuff, bool no_trailing) CC_HINT(warn_unused_result);

#ifndef SIZE_SAME_AS_UINT64
#  define _fr_sbuff_out_size(_out, _in)	size_t *	: fr_sbuff_out_size((size_t *)_out, _in, true),
#else
#  define _fr_sbuff_out_size(_out, _in)
#endif

#ifndef SSIZE_SAME_AS_INT64
#  define _fr_sbuff_out_ssize(_out, _in)	ssize_t *	: fr_sbuff_out_ssize((ssize_t *)_out, _in, true),
#else
#  define _fr_sbuff_out_ssize(_out, _in)
#endif

/** Parse a value based on the output type
 *
 * @param[out] _out	Pointer to a bool, integer or float.
 * @param[in] _in	Sbuff to parse the value from.  Advanced past the value on success.
 * @return
 *	- FR_SBUFF_OK on success.
 *	- < 0 on failure, see the parse functions above.
 */
#define fr_sbuff_out(_out, _in) \
	_Generic((_out), \
		 bool *		: fr_sbuff_out_bool((bool *)_out, _in), \
		 int8_t *	: fr_sbuff_out_int8((int8_t *)_out, _in, true), \
		 int16_t *	: fr_sbuff_out_int16((int16_t *)_out, _in, true), \
		 int32_t *	: fr_sbuff_out_int32((int32_t *)_out, _in, true), \
		 int64_t *	: fr_sbuff_out_int64((int64_t *)_out, _in, true), \
		 _fr_sbuff_out_ssize(_out, _in) \
		 uint8_t *	: fr_sbuff_out_uint8((uint8_t *)_out, _in, true), \
		 uint16_t *	: fr_sbuff_out_uint16((uint16_t *)_out, _in, true), \
		 uint32_t *	: fr_sbuff_out_uint32((uint32_t *)_out, _in, true), \
		 uint64_t *	: fr_sbuff_out_uint64((uint64_t *)_out, _in, true), \
		 _fr_sbuff_out_size(_out, _in) \
		 float *	: fr_sbuff_out_float32((float *)_out, _in, true), \
		 double *	: fr_sbuff_out_float64((double *)_out, _in, true) \
	)
/** @} */


/** @name Conditional advancement
 *
 * These functions are typically used for parsing when trying to locate
 * a sequence of characters in the sbuff.
 *
 * @{
 */
size_t	fr_sbuff_adv_past_str(fr_sbuff_t *sbuff, char const *needle, size_t need_len);

#define fr_sbuff_adv_past_str_literal(_sbuff, _needle) fr_sbuff_adv_past_str(_sbuff, _needle, sizeof(_needle) - 1)

size_t	fr_sbuff_adv_past_strcase(fr_sbuff_t *sbuff, char const *needle, size_t need_len);

#define fr_sbuff_adv_past_strcase_literal(_sbuff, _needle) fr_sbuff_adv_past_strcase(_sbuff, _needle, sizeof(_needle) - 1)

size_t	fr_sbuff_adv_past_allowed(fr_sbuff_t *sbuff, size_t len,
				  bool const allowed[static SBUFF_CHAR_CLASS], fr_sbuff_term_t const *tt);

#define fr_sbuff_adv_past_zeros(_sbuff, _len, _tt) fr_sbuff_adv_past_allowed(_sbuff, _len, sbuff_char_class_zero, _tt)

#define fr_sbuff_adv_past_whitespace(_sbuff, _len, _tt) fr_sbuff_adv_past_allowed(_sbuff, _len, sbuff_char_whitespace, _tt)

#define fr_sbuff_adv_past_blank(_sbuff, _len, _tt) fr_sbuff_adv_past_allowed(_sbuff, _len, sbuff_char_blank, _tt)

size_t	fr_sbuff_adv_until(fr_sbuff_t *sbuff, size_t len, fr_sbuff_term_t const *tt, char escape_chr);

char	*fr_sbuff_adv_to_chr_utf8(fr_sbuff_t *in, size_t len, char const *chr);

char	*fr_sbuff_adv_to_chr(fr_sbuff_t *in, size_t len, char c);

char	*fr_sbuff_adv_to_str(fr_sbuff_t *sbuff, size_t len, char const *needle, size_t needle_len);

#define fr_sbuff_adv_to_str_literal(_sbuff, _len, _needle) fr_sbuff_adv_to_str(_sbuff, _len, _needle, sizeof(_needle) - 1)

char	*fr_sbuff_adv_to_strcase(fr_sbuff_t *sbuff, size_t len, char const *needle, size_t needle_len);

#define fr_sbuff_adv_to_strcase_literal(_sbuff, _len, _needle) fr_sbuff_adv_to_strcase(_sbuff, _len, _needle, sizeof(_needle) - 1)

bool	fr_sbuff_next_if_char(fr_sbuff_t *sbuff, char c);

bool	fr_sbuff_next_unless_char(fr_sbuff_t *sbuff, char c);

/** Advance the sbuff by one char
 *
 */
static inline char fr_sbuff_next(fr_sbuff_t *sbuff)
{
	if (!fr_sbuff_extend(sbuff)) return '\0';
	return fr_sbuff_advance(sbuff, 1);
}
/** @} */

/** @name Remove chars from a buffer and re-terminate
 *
 * @{
 */
size_t fr_sbuff_trim(fr_sbuff_t *sbuff, bool const to_trim[static SBUFF_CHAR_CLASS]);
/** @} */

/** @name Conditions
 *
 * These functions are typically used in recursive decent parsing for
 * look ahead.
 * @{
 */
bool fr_sbuff_is_terminal(fr_sbuff_t *in, fr_sbuff_term_t const *tt);

static inline bool fr_sbuff_is_in_charset(fr_sbuff_t *sbuff, bool const chars[static SBUFF_CHAR_CLASS])
{
	if (!fr_sbuff_extend(sbuff)) return false;
	return chars[(uint8_t)*sbuff->p];
}

static inline bool fr_sbuff_is_str(fr_sbuff_t *sbuff, char const *str, size_t len)
{
	if (len == SIZE_MAX) len = strlen(str);
	if (fr_sbuff_extend_lowat(NULL, sbuff, len) < len) return false;
	return memcmp(sbuff->p, str, len) == 0;
}
#define fr_sbuff_is_str_literal(_sbuff, _str) fr_sbuff_is_str(_sbuff, _str, sizeof(_str) - 1)

#define fr_sbuff_eof(_x) (!fr_sbuff_extend(_x))

static inline bool _fr_sbuff_is_char(fr_sbuff_t *sbuff, char *p, char c)
{
	if (!fr_sbuff_extend(sbuff)) return false;
	return *p == c;
}
static inline bool _fr_marker_is_char(fr_sbuff_marker_t *marker, char *p, char c)
{
	if (!fr_sbuff_extend(marker)) return false;
	return *p == c;
}
#define fr_sbuff_is_char(_sbuff_or_marker, _c) \
	_Generic((_sbuff_or_marker), \
		 fr_sbuff_t *		: _fr_sbuff_is_char((fr_sbuff_t *)(_sbuff_or_marker), fr_sbuff_current(_sbuff_or_marker), _c), \
		 fr_sbuff_marker_t *	: _fr_marker_is_char((fr_sbuff_marker_t *)(_sbuff_or_marker), fr_sbuff_current(_sbuff_or_marker), _c) \
	)

#define SBUFF_IS_FUNC(_name, _test) \
	static inline bool _fr_sbuff_is_ ## _name(fr_sbuff_t *sbuff, char *p) \
	{ \
		if (!fr_sbuff_extend(sbuff)) return false; \
		return _test; \
	}\
	static inline bool _fr_marker_is_ ## _name(fr_sbuff_marker_t *marker, char *p) \
	{ \
		if (!fr_sbuff_extend(marker)) return false; \
		return _test; \
	}

#define SBUFF_IS_GENERIC(_sbuff_or_marker, _name) \
	_Generic((_sbuff_or_marker), \
		 fr_sbuff_t *		: _fr_sbuff_is_ ## _name((fr_sbuff_t *)(_sbuff_or_marker), fr_sbuff_current(_sbuff_or_marker)), \
		 fr_sbuff_marker_t *	: _fr_marker_is_ ## _name((fr_sbuff_marker_t *)(_sbuff_or_marker), fr_sbuff_current(_sbuff_or_marker)) \
	)

SBUFF_IS_FUNC(digit, isdigit((uint8_t) *p))
#define fr_sbuff_is_digit(_sbuff_or_marker) \
	SBUFF_IS_GENERIC(_sbuff_or_marker, digit)

SBUFF_IS_FUNC(upper, isupper((uint8_t) *p))
#define fr_sbuff_is_upper(_sbuff_or_marker) \
	SBUFF_IS_GENERIC(_sbuff_or_marker, upper)

SBUFF_IS_FUNC(lower, islower((uint8_t) *p))
#define fr_sbuff_is_lower(_sbuff_or_marker) \
	SBUFF_IS_GENERIC(_sbuff_or_marker, lower)

SBUFF_IS_FUNC(alpha, isalpha((uint8_t) *p))
#define fr_sbuff_is_alpha(_sbuff_or_marker) \
	SBUFF_IS_GENERIC(_sbuff_or_marker, alpha)

SBUFF_IS_FUNC(alnum, isalnum((uint8_t) *p))
#define fr_sbuff_is_alnum(_sbuff_or_marker) \
	SBUFF_IS_GENERIC(_sbuff_or_marker, alnum)

SBUFF_IS_FUNC(space, isspace((uint8_t) *p))
#define fr_sbuff_is_space(_sbuff_or_marker) \
	SBUFF_IS_GENERIC(_sbuff_or_marker, space)

SBUFF_IS_FUNC(hex, isxdigit((uint8_t) *p))
#define fr_sbuff_is_hex(_sbuff_or_marker) \
	SBUFF_IS_GENERIC(_sbuff_or_marker, hex)

/** @} */

void	fr_sbuff_unescape_debug(FILE *fp, fr_sbuff_unescape_rules_t const *escapes);

void	fr_sbuff_terminal_debug(FILE *fp, fr_sbuff_term_t const *tt);

void 	fr_sbuff_parse_rules_debug(FILE *fp, fr_sbuff_parse_rules_t const *p_rules);

/*
 *	...printf("foo %.*s", fr_sbuff_as_percent_s(&sbuff));
 */
#define fr_sbuff_as_percent_s(_sbuff) (int) fr_sbuff_remaining(_sbuff), fr_sbuff_current(_sbuff)

fr_slen_t  fr_sbuff_array_concat(fr_sbuff_t *out, char const * const *array, char const *sep) CC_HINT(nonnull(1,2));


#ifdef __cplusplus
}
#endif
