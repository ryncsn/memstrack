/*
 * proc.c
 *
 * Copyright (C) 2020 Red Hat, Inc., Kairui Song <kasong@redhat.com>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <errno.h>
#include <stddef.h>
#include "memstrack.h"
#include "proc.h"

static struct slab_info *slab_info_table;
static int slab_info_size = 0, slab_info_number = 0;

static int sort_slab(const void *a, const void *b) {
	const struct slab_info *ia = a, *ib = b;
	unsigned long pa = ia->num_slabs * ia->pagesperslab;
	unsigned long pb = ib->num_slabs * ib->pagesperslab;

	return (pb > pa) - (pb < pa);
}

int print_slab_usage()
{
	FILE *file;
	char line[PROC_MAX_LINE];
	int entry_number = 0;
	struct slab_info *entry;

	file = fopen(SLABINFO, "r");
	if (!file) {
		return -EINVAL;
	}

	for (int line_number = 0; fgets(line, PROC_MAX_LINE, file); ++line_number) {
		if (line_number == 0) {
			if (strncmp(line, SLABINFO_DEBUG_HEAD, sizeof(SLABINFO_DEBUG_HEAD)) &&
			    strncmp(line, SLABINFO_HEAD, sizeof(SLABINFO_HEAD))) {
				/* Unrecognized ? */
				fclose(file);
				return -EINVAL;
			}
			continue;
		}

		/* Skip the header */
		if (line_number == 1) {
			continue;
		}

		if (entry_number >= slab_info_size) {
			int new_size = slab_info_size ? slab_info_size * 2 : 32;
			struct slab_info *tmp = realloc(slab_info_table, new_size * sizeof(*tmp));
			if (!tmp) {
				fclose(file);
				return -ENOMEM;
			}
			slab_info_table = tmp;
			slab_info_size = new_size;
		}

		entry = &slab_info_table[entry_number];
		if (sscanf(line, "%63s %lu %lu %u %u %u : tunables %u %u %u : slabdata %lu %lu %lu",
				entry->name, &entry->active_objs, &entry->num_objs,
				&entry->objsize, &entry->objperslab, &entry->pagesperslab,
				&entry->limit, &entry->batchcount, &entry->sharedfactor,
				&entry->active_slabs, &entry->num_slabs, &entry->sharedavail) == 12) {
			entry_number++;
		}
	}

	slab_info_number = entry_number;
	if (slab_info_number > 1)
		qsort((void*)slab_info_table, slab_info_number, sizeof(struct slab_info), sort_slab);

	log_info("Top Slab Usage:\n");
	for (int i = 0; i < slab_info_number; ++i) {
		entry = &slab_info_table[i];
		double size_in_mb = ((double)entry->num_slabs * entry->pagesperslab * page_size) / 1024 / 1024;
		log_info("%17s: %.1lf MB\n", entry->name, size_in_mb);
	}

	fclose(file);
	return 0;
}

static int parse_keyword(int until, FILE *file, char *buf, const char* keyword, const char* endmark, const char *__restrict fmt, ...){
	va_list args;
	char *read;

	read = strstr(buf, keyword);
	if (read)
		goto match;

	do {
		if (endmark && strstr(buf, endmark))
			break;

		read = fgets(buf, PROC_MAX_LINE, file);
		if (read)
			read = strstr(buf, keyword);
		else
			break;
	} while (until && !read);

	if (!read) {
		return -EAGAIN;
	}

match:
	va_start (args, fmt);
	vsscanf(read, fmt, args);
	va_end (args);

	/* Read a new line as this line is already parsed to avoid parsing it again */
	if (!fgets(buf, PROC_MAX_LINE, file))
		buf[0] = '\0';

	return 0;
}

int parse_zone_info(struct zone_info **zone)
{
	FILE *file;
	char line[PROC_MAX_LINE] = "", zone_name[ZONENAMELEN];
	int node;

	*zone = NULL;
	file = fopen(ZONEINFO, "r");
	if (!file) {
		return -EINVAL;
	}

	for (;;) {
		if (parse_keyword(1, file, line, "Node", NULL, "Node %d, zone %31s", &node, zone_name))
			break;

		*zone = calloc(1, sizeof(struct zone_info));
		if (!*zone) {
			log_error("Failed to alloc memory.\n");
			fclose(file);
			m_exit(1);
		}
		(*zone)->node = node;
		strncpy((*zone)->name, zone_name, ZONENAMELEN - 1);

		log_debug("Trying to parse node %d zone %s\n", node, zone_name);

		if (
			parse_keyword(1, file, line, "pages free", "Node", "pages free %lu", &(*zone)->free) ||
			parse_keyword(1, file, line, "min", "Node", "min %lu", &(*zone)->min) ||
			parse_keyword(1, file, line, "low", "Node", "low %lu", &(*zone)->low) ||
			parse_keyword(1, file, line, "high", "Node", "high %lu", &(*zone)->high) ||
			parse_keyword(1, file, line, "spanned", "Node", "spanned %lu", &(*zone)->spanned) ||
			parse_keyword(1, file, line, "present", "Node", "present %lu", &(*zone)->present) ||
			parse_keyword(1, file, line, "managed", "Node", "managed %lu", &(*zone)->managed) ||
			parse_keyword(1, file, line, "start_pfn", "Node", "start_pfn: %lu", &(*zone)->start_pfn)
		) {
			free(*zone);
			*zone = NULL;
			continue;
		}

		log_debug("Page span is start: %lu, spanned %lu\n", (*zone)->start_pfn, (*zone)->spanned);

		zone = &(*zone)->next_zone;
	}

	fclose(file);
	return 0;
}
