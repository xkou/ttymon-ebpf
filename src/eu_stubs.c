/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/*
 * Compatibility stubs for Debian/Ubuntu static libelf.a (elfutils 0.19x),
 * which references internal eu_* symbols not provided in the public archive.
 *
 * Implements a minimal search-tree using POSIX <search.h> so elf_begin /
 * elf_end work when fully static-linking libbpf + libelf.
 */
#include <search.h>
#include <stdlib.h>

/* elfutils search_tree is effectively { void *root; ... }; treat as void**. */
void eu_search_tree_init(void *tree)
{
	if (tree)
		*(void **)tree = NULL;
}

void eu_search_tree_fini(void *tree)
{
	if (!tree || !*(void **)tree)
		return;
	/* Nodes are owned by libelf; it frees them around tdelete paths.
	 * Only clear the root here to match fini semantics if still set.
	 */
	*(void **)tree = NULL;
}

void *eu_tsearch(const void *key, void **rootp,
		 int (*compar)(const void *, const void *))
{
	return tsearch(key, rootp, compar);
}

void *eu_tdelete(const void *key, void **rootp,
		 int (*compar)(const void *, const void *))
{
	return tdelete(key, rootp, compar);
}
