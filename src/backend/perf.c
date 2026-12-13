/*
 * perf.c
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

#define _GNU_SOURCE         /* See feature_test_macros(7) */
#include <stdlib.h>
#include <errno.h>
#include <string.h>
#include <poll.h>

#include "../memstrack.h"
#include "perf.h"
#include "perf-internal.h"

int perf_buf_size_per_cpu = 4 << 20;

int perf_event_ring_num;
struct PerfEventRing *perf_event_rings;
struct pollfd *perf_fds;

struct cpu_list {
	int *cpus;
	int num;
	int cap;
};

static void collect_cpu(int cpu_no, void *blob) {
	struct cpu_list *list = blob;
	if (list->num >= list->cap) {
		int cap = list->cap ? list->cap * 2 : 16;
		int *tmp = realloc(list->cpus, cap * sizeof(*tmp));
		if (!tmp)
			return;
		list->cpus = tmp;
		list->cap = cap;
	}
	list->cpus[list->num++] = cpu_no;
}

int perf_handling_init() {
	struct cpu_list cpus = { 0 };
	int ret, perf_event_enabled_num;
	const struct perf_event_table_entry *entry;

	for_each_online_cpu(collect_cpu, &cpus);
	if (cpus.num <= 0) {
		free(cpus.cpus);
		return -1;
	}

	ret = perf_events_init(perf_buf_size_per_cpu);
	if (ret < 0) {
		free(cpus.cpus);
		return ret;
	}

	perf_event_enabled_num = ret;
	perf_event_ring_num = perf_event_enabled_num * cpus.num;
	perf_event_rings = calloc(perf_event_ring_num, sizeof(struct PerfEventRing));
	if (!perf_event_rings) {
		free(cpus.cpus);
		perf_event_ring_num = 0;
		perf_events_clean();
		return -ENOMEM;
	}

	for (int i = 0, j = 0; i < perf_event_entry_number; i++) {
		struct PerfEventRing *rings = perf_event_rings + (j * cpus.num);
		entry = perf_event_table + i;

		if (!entry->is_enabled() || !entry->event->valid)
			continue;

		for (int c = 0; c < cpus.num; c++) {
			rings[c].cpu = cpus.cpus[c];
			rings[c].fd = -1;
			rings[c].event = entry->event;
			rings[c].sample_handler = entry->handler;
		}
		j++;
	}
	free(cpus.cpus);

	for (int i = 0; i < perf_event_ring_num; i++) {
		ret = perf_ring_setup(perf_event_rings + i);
		if (ret) {
			perf_event_ring_num = i;
			perf_handling_clean();
			return ret;
		}
	}

	return 0;
}

int perf_apply_fds(struct pollfd *fds) {
	perf_fds = fds;
	for (int i = 0; i < perf_event_ring_num; i++) {
		perf_fds[i].fd = perf_event_rings[i].fd;
		perf_fds[i].events = POLLIN;
	}
	return 0;
}

int perf_handling_clean() {
	for (int i = 0; i < perf_event_ring_num; i++)
		perf_ring_clean(perf_event_rings + i);
	free(perf_event_rings);
	perf_event_rings = NULL;
	perf_event_ring_num = 0;
	perf_events_clean();
	return 0;
}

int perf_handling_start() {
	int err = 0;
	for (int i = 0; i < perf_event_ring_num; i++) {
		err = perf_ring_start_sampling(perf_event_rings + i);
		if (err) {
			log_error("Failed starting perf event sampling: %s!\n", strerror(err));
		}
	}
	return err;
}

int perf_handling_process() {
	int err = 0, i;
	for (i = 0; i < perf_event_ring_num; i++) {
		err = perf_ring_process(perf_event_rings + i);
		if (err) {
			return err;
		}
	}
	return err;
}
