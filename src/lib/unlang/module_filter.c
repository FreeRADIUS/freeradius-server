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

/**
 * $Id$
 *
 * @file unlang/module_filter.c
 * @brief Functions populate a module list filter from compiled unlang actions.
 *
 * @copyright 2026 The FreeRADIUS server project
 */
RCSID("$Id$")

#include "edit_priv.h"
#include "module_filter.h"
#include "module_priv.h"
#include "xlat_priv.h"

static int unlang_xlat_module_filter_populate(xlat_exp_head_t const *head, module_list_filter_t *filter)
{
	xlat_exp_t const	*exp = NULL;

	while ((exp = xlat_exp_next(head, exp))) {
		switch (exp->type) {
		case XLAT_FUNC:
			if (module_list_filter_add(filter, exp->call.func->mctx->mi) < 0) return -1;
			break;

		case XLAT_GROUP:
			if (unlang_xlat_module_filter_populate(exp->group, filter) < 0) return -1;
			break;

		default:
			break;
		}
	}
	return 0;
}

int unlang_module_filter_populate(unlang_t *u, module_list_filter_t *filter)
{
	switch (u->type) {
	case UNLANG_TYPE_GROUP:
	case UNLANG_TYPE_IF:
	case UNLANG_TYPE_ELSE:
	case UNLANG_TYPE_ELSIF:
	case UNLANG_TYPE_SWITCH:
	case UNLANG_TYPE_CASE:
	case UNLANG_TYPE_FOREACH:
	case UNLANG_TYPE_REDUNDANT:
	case UNLANG_TYPE_LOAD_BALANCE:
	case UNLANG_TYPE_REDUNDANT_LOAD_BALANCE:
	case UNLANG_TYPE_PARALLEL:
	case UNLANG_TYPE_TRY:
	case UNLANG_TYPE_CATCH:
	case UNLANG_TYPE_SUBREQUEST:
	case UNLANG_TYPE_CALL:
	case UNLANG_TYPE_TIMEOUT:
	{
		/*
		 *	For each of the group types, walk the children
		 */
		unlang_group_t *g = unlang_generic_to_group(u);
		unlang_list_foreach(&g->children, child) {
			if (unlang_module_filter_populate(child, filter) < 0) return -1;
		}
	}
		break;

	case UNLANG_TYPE_MODULE:
	{
		unlang_module_t *m = unlang_generic_to_module(u);
		if (module_list_filter_add(filter, m->mmc.mi) < 0) return -1;
	}
		break;

	case UNLANG_TYPE_TMPL:
	{
		unlang_tmpl_t *t = unlang_generic_to_tmpl(u);
		if (tmpl_is_xlat(t->tmpl) &&
		    (unlang_xlat_module_filter_populate(t->tmpl->data.xlat.ex, filter) < 0)) return -1;
	}
		break;

	case UNLANG_TYPE_EDIT:
	{
		unlang_edit_t *e = unlang_generic_to_edit(u);
		map_t *map = NULL;

		while ((map = map_list_next(&e->maps, map))) {
			if (tmpl_is_xlat(map->rhs) &&
			    (unlang_xlat_module_filter_populate(map->rhs->data.xlat.ex, filter) < 0)) return -1;
		}
	}
		break;

	default:
		break;
	}

	return 0;
}
