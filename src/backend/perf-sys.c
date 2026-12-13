/*
 * perf-sys.c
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
#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <dirent.h>
#include <errno.h>
#include <malloc.h>
#include <sys/syscall.h>   /* For SYS_xxx definitions */
#include <sys/sysinfo.h>

#include "perf-internal.h"
#include "../memstrack.h"

#define PERF_EVENTS_PATH "/sys/kernel/debug/tracing/events"
#define PERF_EVENTS_PATH_ALT "/sys/kernel/tracing/events"

int for_each_online_cpu(void (*fn)(int cpu_no, void *blob), void *blob)
{
	DIR *dir;
	FILE *file;
	int cpu_no = -1;
	struct dirent *entry;

	dir = opendir("/sys/devices/system/cpu");
	if (!dir) {
		log_error("Failed to open CPU device path: %s\n", strerror(errno));
		return -1;
	}

	do {
		char pad;

		entry = readdir(dir);
		if (!entry) {
			break;
		}

		if (sscanf(entry->d_name, "cpu%d%c", &cpu_no, &pad) == 1 && !strchr(entry->d_name, ' ')) {
			char new_path[PATH_MAX];
			snprintf(new_path, PATH_MAX, "/sys/devices/system/cpu/%s/online", entry->d_name);
			file = fopen(new_path, "r");
			if (file) {
				char *line = NULL;
				size_t size = 0;
				if (getline(&line, &size, file) <= 0) {
					log_error("Failed to check online status of CPU %d: %s\n", cpu_no, strerror(errno));
					free(line);
					fclose(file);
					continue;
				}
				if (line && line[0] != '0') {
					fn(cpu_no, blob);
				}
				free(line);
				fclose(file);
			} else {
				fn(cpu_no, blob);
			}
		}
	} while (entry);

	closedir(dir);

	return 0;
}

int sys_perf_event_open(struct perf_event_attr *attr,
		int pid, int cpu, int group_fd,
		unsigned long flags)
{
	log_debug("Opening perf event on CPU: %d event: %lld\n", cpu, attr->config);
	return syscall(__NR_perf_event_open, attr, pid, cpu,
			group_fd, flags);
}

static void count_cpu(int cpu_no, void *counter) {
	(*((int*)counter))++;
}

/*
 * Try get online CPU, if fail, get all cpu count
 */
int perf_get_cpu_num(void) {
	int cpu_nr = 0;

	for_each_online_cpu(count_cpu, &cpu_nr);

	return cpu_nr;
}

int perf_do_load_event_info(struct PerfEvent *event)
{
	char fmt_buffer[1024], *val;
	FILE *fmt_file;
	int ret = 1;

	log_debug("\nValidating %s:%s\n", event->event_class, event->name);

	sprintf(fmt_buffer, "%s/%s/%s/format", PERF_EVENTS_PATH, event->event_class, event->name);
	fmt_file = fopen(fmt_buffer, "r");
	if (!fmt_file) {
		sprintf(fmt_buffer, "%s/%s/%s/format", PERF_EVENTS_PATH_ALT, event->event_class, event->name);
		fmt_file = fopen(fmt_buffer, "r");
	}

	if (!fmt_file) {
		log_error("Failed to open %s\n", event->name);
		log_error("Make sure debugfs is mounted and have the right permission\n");
		return 1;
	}

	/* Parse in order name, ID, format */
	if (!fgets(fmt_buffer, 1024, fmt_file)) {
		log_error("Failed to read perf format\n");
		goto out;
	}
	val = strstr(fmt_buffer, "name: ");
	if (val) {
		val += 6;
		if (strncmp(val, event->name, strlen(event->name))) {
			log_error("Expecting event name %s but got %s\n", event->name, val);
			goto out;
		}
	} else {
		log_error("Failed to verify event name of %s\n", event->name);
		goto out;
	}

	if (!fgets(fmt_buffer, 1024, fmt_file)) {
		log_error("Failed to read perf format\n");
		goto out;
	}
	val = strstr(fmt_buffer, "ID:");
	if (val) {
		if (!sscanf(fmt_buffer + 3, "%d", &event->id)) {
			log_error("Failed to parse event id of %s\n", event->name);
			goto out;
		}
	} else {
		log_error("Failed to get event id of %s\n", event->name);
		goto out;
	}
	log_debug("ID of %s:%s is %d\n", event->event_class, event->name, event->id);

	if (!fgets(fmt_buffer, 1024, fmt_file)) {
		log_error("Failed to read perf format\n");
		goto out;
	}
	if (strncmp(fmt_buffer, "format:", 7)) {
		log_error("Failed to parse event format of %s\n", event->name);
		goto out;
	}

	while (fgets(fmt_buffer, 1024, fmt_file)) {
		val = strstr(fmt_buffer, "field:");
		if (!val) {
			continue;
		} else {
			val += 6;
		}

		/* x <= 32 : x is space or tab or any non-alpha non-number ascii */
		char *type = strtok(val, ";");
		char *offset = strtok(NULL, ";");
		char *size = strtok(NULL, ";");
		char *is_signed = strtok(NULL, ";");
		if (!type || !offset || !size || !is_signed)
			continue;

		char *name = type + strlen(type);
		while (name > type && (unsigned char)name[-1] > 32)
			name--;
		if (name == type)
			continue;
		name[-1] = '\0';

		while (*offset && (*offset < '0' || *offset > '9')) offset++;
		while (*size && (*size < '0' || *size > '9')) size++;
		while (*is_signed && (*is_signed < '0' || *is_signed > '9')) is_signed++;
		if (!*offset || !*size || !*is_signed)
			continue;

		struct PerfEventField *field = NULL;

		for (int i = 0; i < event->fileds_num; ++i) {
			if(!strcmp(name, event->fields[i].name)) {
				field = event->fields + i;
				break;
			}
		}

		if (!field) {
			log_debug("Ignored field %s\n", name);
		} else {
			if (strcmp(type, field->type)) {
				log_error("Expected type %s:%s type %s but got %s\n", event->name, field->name, field->type, type);
			}

			int _size = field->size, _signed = 0;
			sscanf(offset, "%hd", &field->offset);
			sscanf(size, "%d", &_size);
			sscanf(is_signed, "%d", &_signed);
			field->is_signed = !!_signed;

			if (_size != field->size) {
				log_error("Expected type %s:%s size %hd but got %d\n", event->name, field->name, field->size, _size);
				field->size = _size;
			}

			field->checked = 1;

			log_debug("format: %s: offset: %hd, size: %hd, is_signed: %d\n",
					field->name, field->offset, field->size, field->is_signed);
		}
	}

	event->valid = 1;
	ret = 0;

out:
	fclose(fmt_file);
	return ret;
}
