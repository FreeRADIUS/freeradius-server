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

 /** A generic data buffer structure for encoding and decoding
 *
 * Because doing manual length checks is error prone and a waste of everyone's time.
 *
 * @file src/lib/util/dbuff.c
 *
 * @copyright 2020 Arran Cudbard-Bell <a.cudbardb@freeradius.org>
 */

RCSID("$Id$")

#include <freeradius-devel/util/dbuff.h>
#include <freeradius-devel/util/syserror.h>

#if defined(STATIC_ANALYZER) || !defined(NDEBUG)
#  define CHECK_DBUFF_INIT(_sbuff)	do { if (!(_sbuff)->extend && (unlikely(!(_sbuff)->buff) || unlikely(!(_sbuff)->start) || unlikely(!(_sbuff)->end) || unlikely(!(_sbuff)->p))) return 0; } while (0)
#else
#  define CHECK_DBUFF_INIT(_sbuff)
#endif

DIAG_OFF(overlength-strings)	/* Seems broken */
/** Internal macro for defining dbuff move functions
 * @private
 */
#define FR_DBUFF_MOVE_DEF(_out_type, _in_type) \
size_t _fr_dbuff_move_##_in_type##_to_##_out_type(fr_##_out_type##_t *out, fr_##_in_type##_t *in, size_t len) \
{ \
	size_t ext_len, to_copy, remaining = len; \
	while (remaining > 0) { \
		to_copy = remaining; \
		ext_len = fr_dbuff_extend_lowat(NULL, in, to_copy); \
		if (ext_len < to_copy) to_copy = ext_len; \
		ext_len = fr_dbuff_extend_lowat(NULL, out, to_copy); \
		if (ext_len < to_copy) to_copy = ext_len; \
		if (to_copy == 0) break; \
		to_copy = _fr_dbuff_safecpy(fr_dbuff_current(out), fr_dbuff_end(out), \
					    fr_dbuff_current(in), fr_dbuff_current(in) + to_copy); \
		fr_dbuff_advance(out, (size_t)fr_dbuff_advance(in, to_copy)); \
		remaining -= to_copy; \
	} \
	return len - remaining; \
}

FR_DBUFF_MOVE_DEF(dbuff, dbuff)
FR_DBUFF_MOVE_DEF(dbuff, dbuff_marker)
FR_DBUFF_MOVE_DEF(dbuff_marker, dbuff)
FR_DBUFF_MOVE_DEF(dbuff_marker, dbuff_marker)
DIAG_ON(overlength-strings)

/** Iterate over the parents of a dbuff
 *
 * The iterator cannot be modified.
 *
 * @param[in] _dbuff		to iterate over.
 * @param[in] _iter		Name of iteration variable.
 *				Will be declared in the scope of the loop.
 */
#define fr_dbuff_foreach_parent(_dbuff, _iter) \
	for (fr_dbuff_t *_iter = (_dbuff); _iter != NULL; _iter = (_iter)->parent)


static inline CC_HINT(always_inline) size_t min(size_t x, size_t y)
{
	return x < y ? x : y;
}

/** Update all markers and pointers in the set of dbuffs to point to new_buff
 *
 * This function should be used if the underlying buffer is realloced.
 *
 * @param[in] dbuff	to update.
 * @param[in] new_buff	to assign to to sbuff.
 * @param[in] new_len	Length of the new buffer.
 */
void fr_dbuff_update(fr_dbuff_t *dbuff, uint8_t *new_buff, size_t new_len)
{
	uint8_t			*old_buff;	/* Current buff */

	old_buff = dbuff->buff;

	/*
	 *	Update pointers to point to positions
	 *	in new buffer based on their relative
	 *	offsets in the old buffer... but not
	 *	past the end of the new buffer.
	 */
	fr_dbuff_foreach_parent(dbuff, dbuff_i) {
		fr_dbuff_marker_t	*m_i;

		dbuff_i->buff = new_buff;
		dbuff_i->start = new_buff + min(new_len, dbuff_i->start - old_buff);
		dbuff_i->end = dbuff_i->buff + new_len;
		dbuff_i->p = new_buff + min(new_len, dbuff_i->p - old_buff);

		for (m_i = dbuff_i->m; m_i; m_i = m_i->next) m_i->p = new_buff + min(new_len, m_i->p - old_buff);
	}
}

/** Shift the contents of the dbuff, returning the number of bytes we managed to shift
 *
 * @param[in] dbuff	to shift.
 * @param[in] shift	the number of bytes to shift
 * 			(not necessarily the amount actually shifted, because
 * 			one can't move pointers outside the buffer)
 *
 * @return
 *	- 0 the shift failed due to constraining pointers.
 *	- >0 the number of bytes we managed to shift pointers
 *	  in the dbuff.
 */
size_t fr_dbuff_shift(fr_dbuff_t *dbuff, size_t shift)
{
	uint8_t		*buff, *end;		/* Current start */
	size_t		max_shift = shift;

	CHECK_DBUFF_INIT(dbuff);

	buff = dbuff->buff;

	/*
	 *	Because the shift moves the pointers of every ancestor, the memmove() has to cover the
	 *	data of every ancestor.  An ancestor can hold data past the end of this dbuff, e.g. when
	 *	this dbuff is limited with FR_DBUFF_MAX().
	 */
	end = dbuff->end;
	fr_dbuff_foreach_parent(dbuff->parent, dbuff_i) {
		if (dbuff_i->end > end) end = dbuff_i->end;
	}

	/*
	 *	First pass: find the maximum shift, which is the minimum
	 *	of the distances from buff to any of the current pointers
	 *	or current pointers of markers of dbuff and its ancestors.
	 *	(We're also constrained by the requested shift count.)
	 */
	fr_dbuff_foreach_parent(dbuff, dbuff_i) {
		fr_dbuff_marker_t *m_i;

		max_shift = min(max_shift, dbuff_i->p - buff);
		if (!max_shift) return 0;

		for (m_i = dbuff_i->m; m_i; m_i = m_i->next) {
			max_shift = min(max_shift, m_i->p - buff);
			if (!max_shift) return 0;
		}
	}

	/*
	 *	Second pass: adjust pointers.
	 *	The first pass means we need only subtract shift from current pointers.
	 *	Start pointers can't constrain shift, or we'd never free any space, so
	 *	they require the added check.
	 *	For d->end, d->buff <= d->p - shift, and d->p shouldn't exceed d->end,
	 *	so d->p - shift <= d->end - shift, hence d->buff <= d->end - shift.
	 */
	fr_dbuff_foreach_parent(dbuff, dbuff_i) {
		fr_dbuff_marker_t	*m_i;
		uint8_t			*start = dbuff_i->start;

		dbuff_i->start -= min(max_shift, dbuff_i->start - buff);
		dbuff_i->p -= max_shift;
		dbuff_i->end -= max_shift;
		dbuff_i->shifted += (max_shift - (start - dbuff_i->start));
		for (m_i = dbuff_i->m; m_i; m_i = m_i->next) m_i->p -= max_shift;
	}

	/*
	 *	Move data to track moved pointers.
	 */
	if ((buff + max_shift) < end) memmove(buff, buff + max_shift, end - (buff + max_shift));

	return max_shift;
}

/** Refresh the buffer with more data from the file
 *
 */
size_t _fr_dbuff_extend_fd(fr_dbuff_t *dbuff, size_t extension)
{
	ssize_t			bytes_read;
	size_t			available, total_read;
	fr_dbuff_uctx_fd_t	*fctx;

	CHECK_DBUFF_INIT(dbuff);

	fctx = dbuff->uctx;

	if (extension == SIZE_MAX) extension = 0;

	total_read = dbuff->shifted + (dbuff->end - dbuff->buff);
	if (total_read >= fctx->max) {
		fctx->eof = true;
		fr_strerror_printf("Can't satisfy extension request for %zu bytes", extension);
		return 0;	/* There's no way we could satisfy the extension request */
	}

	if (fr_dbuff_used(dbuff)) {
		/*
		 *	Try and shift as much as we can out
		 *	of the buffer to make space.
		 *
		 *	Note: p and markers are constraints here.
		 */
		fr_dbuff_shift(dbuff, fr_dbuff_used(dbuff));
	}

	available = min(fctx->buff_end - dbuff->end, fctx->max - total_read);
	if (available < extension) {
		fr_strerror_printf("Can't satisfy extension request for %zu bytes", extension);
		return 0;	/* There's no way we could satisfy the extension request */
	}

	bytes_read = read(fctx->fd, dbuff->end, available);

	/** Check for errors
	 */
	if (bytes_read < 0) {
		fr_strerror_printf("Error extending buffer: %s", fr_syserror(errno));
		return 0;
	}

	if (bytes_read == 0) {
		fctx->eof = true;
		return 0;
	}
	if ((total_read + bytes_read) >= fctx->max) fctx->eof = true;

	/*
	 *	The bytes which read() added are in the buffer which the dbuff shares with its ancestors.
	 *	Because the end of an ancestor marks the end of the data in that buffer, each ancestor
	 *	must see the new data.  Otherwise an ancestor's position can move past the ancestor's
	 *	end, and a later shift moves that end before the start of the buffer.
	 *
	 *	As in _fr_dbuff_extend_talloc(), the walk stops after a dbuff which is bound with
	 *	FR_DBUFF_ADV_PARENT_END.  The end of that dbuff's parent follows the position of the
	 *	producer, not the data which was read.
	 */
	dbuff->end += bytes_read;	/* Advance end, which increases fr_dbuff_remaining() */
	{
		fr_dbuff_t *dbuff_i;

		for (dbuff_i = dbuff;
		     dbuff_i->parent && !(dbuff_i->adv_parent & FR_DBUFF_ADV_PARENT_END);
		     dbuff_i = dbuff_i->parent) {
			if (dbuff_i->parent->end < dbuff->end) dbuff_i->parent->end = dbuff->end;
		}
	}

	return bytes_read;
}

/** Return whether a file dbuff is at EOF
 *
 * A file dbuff is at EOF once read() has returned no data, or once the
 * maximum number of bytes has been read from the file.
 *
 * @param[in] dbuff	to check.
 * @return
 *	- true if no more data can be read into the buffer.
 *	- false if more data may be read.
 */
bool fr_dbuff_eof_fd(fr_dbuff_t *dbuff)
{
	fr_dbuff_uctx_fd_t	*fctx = dbuff->uctx;

	return fctx->eof;
}

/** Reallocate the current buffer
 *
 * @private
 *
 * @param[in] dbuff		to be extended.
 * @param[in] extension		How many additional bytes should be allocated
 *				in the buffer.
 * @return
 *	- 0 the extension operation failed.
 *	- >0 the number of bytes the buffer was extended by.
 */
size_t _fr_dbuff_extend_talloc(fr_dbuff_t *dbuff, size_t extension)
{
	fr_dbuff_uctx_talloc_t	*tctx = dbuff->uctx;
	size_t			clen, nlen, elen = extension, reclaimed = 0;
	uint8_t			*new_buff;

	CHECK_DBUFF_INIT(dbuff);

	clen = dbuff->buff ? talloc_array_length(dbuff->buff) : 0;

	/*
	 *	fr_dbuff_shift() moves `end` back, but does not reallocate the buffer.  That shift leaves the space
	 *	between `end` and the end of the buffer as available.  Use that space before growing the buffer.
	 *	Without this step, a buffer which is already at `max` never sees the space which was shifted out.
	 *
	 *	When extending the dbuff, we need to update `end` in this dbuff and in each ancestor which shares the
	 *	same `end`.  The loop stops after a dbuff that is bounded with FR_DBUFF_ADV_PARENT_END.  The parent of
	 *	that dbuff uses `end` to mark where the in-buffer data stops, and the data has not changed.
	 */
	if (dbuff->buff && ((dbuff->buff + clen) > dbuff->end)) {
		uint8_t		*old_end = dbuff->end;
		fr_dbuff_t	*dbuff_i;

		reclaimed = (dbuff->buff + clen) - old_end;

		for (dbuff_i = dbuff; dbuff_i && (dbuff_i->end == old_end); dbuff_i = dbuff_i->parent) {
			dbuff_i->end = dbuff_i->buff + clen;
			if (dbuff_i->adv_parent & FR_DBUFF_ADV_PARENT_END) break;
		}

		if (reclaimed >= extension) return reclaimed;

		elen = extension - reclaimed;
	}

	/*
	 *	If the current buffer size + the extension
	 *	is less than init, extend the buffer to init.
	 *
	 *	This can happen if the buffer has been
	 *	trimmed, and then additional data is added.
	 */
	if ((clen + elen) < tctx->init) {
		elen = tctx->init - clen;
	/*
	 *	Double the buffer size if it's more than the
	 *	requested amount.
	 */
	} else if (elen < clen){
		elen = clen;
	}

	/*
	 *	Check we don't exceed the maximum buffer
	 *	length.
	 */
	if (tctx->max && ((clen + elen) > tctx->max)) {
		elen = tctx->max - clen;
		if (elen == 0) {
			if (reclaimed) return reclaimed;

			fr_strerror_printf("Failed extending buffer by %zu bytes to "
					   "%zu bytes, max is %zu bytes",
					   extension, clen + extension, tctx->max);
			return 0;
		}
	}
	nlen = clen + elen;

	new_buff = talloc_realloc(tctx->ctx, dbuff->buff, uint8_t, nlen);
	if (unlikely(!new_buff)) {
		if (reclaimed) return reclaimed;

		fr_strerror_printf("Failed extending buffer by %zu bytes to %zu bytes", elen, nlen);
		return 0;
	}

	(void)fr_dbuff_update(dbuff, new_buff, nlen);	/* Shouldn't fail as we're extending */

	/*
	 *	When dbuffs are linked in a producer / consumer pair, we can't just change the size of this dbuff.
	 *
	 *	After fr_dbuff_update() sets `end` in every ancestor to the end of the new buffer, we have to
	 *	check for FR_DBUFF_ADV_PARENT_END, and if so, reset the parents `end` to the childs `p`.
	 */
	fr_dbuff_foreach_parent(dbuff, dbuff_i) {
		if (!dbuff_i->parent || !(dbuff_i->adv_parent & FR_DBUFF_ADV_PARENT_END)) continue;

		_fr_dbuff_set_recurse(dbuff_i->parent, dbuff_i->adv_parent, dbuff_i->p);
	}

	return reclaimed + elen;
}

/** Trim a talloced dbuff to the minimum length required to represent the contained string
 *
 * @param[in] dbuff	to trim.
 * @param[in] len	Length to trim to.  Passing SIZE_MAX will
 *			result in the buffer being trimmed to the
 *			length of the content.
 * @return
 *	- 0 on success.
 *	- -1 on failure - markers present pointing past the end of string data.
 */
int fr_dbuff_trim_talloc(fr_dbuff_t *dbuff, size_t len)
{
	size_t			clen = 0, nlen = 0;
	uint8_t			*new_buff;
	fr_dbuff_uctx_talloc_t	*tctx = dbuff->uctx;

	CHECK_DBUFF_INIT(dbuff);

	if (dbuff->buff) clen = talloc_array_length(dbuff->buff);

	if (len != SIZE_MAX) {
		nlen += len;
	} else if (dbuff->buff){
		nlen += (dbuff->p - dbuff->start);
	}

	if (nlen == clen) return 0;

	/*
	 *	A talloc dbuff always has a buffer, see fr_dbuff_init_talloc().  Because talloc_realloc()
	 *	with zero elements frees the buffer and returns NULL (see talloc.h), a trim to zero
	 *	replaces the buffer with a new zero-length array.
	 */
	if (nlen == 0) {
		uint8_t *old_buff = dbuff->buff;

		new_buff = talloc_zero_array(tctx->ctx, uint8_t, 0);
		if (!new_buff) {
			fr_strerror_printf("Failed trimming buffer from %zu to 0", clen);
			return -1;
		}

		fr_dbuff_update(dbuff, new_buff, 0);
		talloc_free(old_buff);
		return 0;
	}

	new_buff = talloc_realloc(tctx->ctx, dbuff->buff, uint8_t, nlen);
	if (!new_buff) {
		fr_strerror_printf("Failed trimming buffer from %zu to %zu", clen, nlen);
		return -1;
	}
	fr_dbuff_update(dbuff, new_buff, nlen);

	return 0;
}

/** Reset a talloced buffer to its initial length, clearing any data stored
 *
 * @param[in] dbuff to reset.
 * @return
 *	- 0 on success.
 *	- -1 on failure - markers present pointing past the end of string data.
 */
int fr_dbuff_reset_talloc(fr_dbuff_t *dbuff)
{
	fr_dbuff_uctx_talloc_t	*tctx = dbuff->uctx;

	CHECK_DBUFF_INIT(dbuff);

	fr_dbuff_set_to_start(dbuff);	/* Clear data */

	/*
	 *	If someone trimmed the buffer, then increase its size to the minimum required.
	 */
	if (fr_dbuff_len(dbuff) < tctx->init) {
		uint8_t *new_buff;

		new_buff = talloc_realloc(tctx->ctx, dbuff->buff, uint8_t, tctx->init);
		if (!new_buff) {
			fr_strerror_printf("Failed reallocing from %zu to %zu",
					   talloc_array_length(dbuff->buff), tctx->init);
			return -1;
		}
		fr_dbuff_update(dbuff, new_buff, tctx->init);
	}

	return 0;
}
