/*
 * tracing.h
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

#include "utils.h"
#include "stdbool.h"
#ifndef _MEMORY_TRACER_TRACING_LIB

#define to_tracenode(task_or_module_p) (&task_or_module_p->tracenode)
#define is_task(tracenode_p) (tracenode_p->parent == NULL)
#define is_stacktop(tracenode_p) (tracenode_p->children == NULL)
// TODO: Remove redundant record, and when alloc happened extending a stacktop, remove old record and inherit.

typedef void* trace_addr_t;

extern struct HashMap module_map;

extern unsigned long page_alloc_counter, page_free_counter;

struct Record {
	unsigned long addr;

	long pages_alloc;
	long pages_alloc_peak;
};

struct StackNode {
	/* Tree node linking all neibors */
	struct TreeNode node;
	struct StackNode *parent;
	struct StackNode *children;

	union {
		trace_addr_t addr;
		char* symbol;

		void* key;
	};

	struct Record *record;
};

struct Task {
	struct StackNode tracenode;
	struct HashNode node;

	// TODO: Distinguish exited task
	long pid;
	char *task_name;
	char *module_loading;
};

struct Module {
	struct StackNode tracenode;
	struct HashNode node;

	char *name;
	unsigned int pages;
};


struct PageRecord {
	struct StackNode *tracenode;
};

struct AllocEvent {
	unsigned long kvaddr;
	long bytes_req;
	long bytes_alloc;
};

struct PageEvent {
	unsigned long pfn;
	long pages_alloc;
};

int mem_tracing_init();
void update_record(struct PageEvent *pevent);
void update_tracenode_record(struct StackNode *tracenode, struct PageEvent *pevent);
void update_tracenode_record_shallow(struct StackNode *tracenode, struct PageEvent *pevent);
void load_kallsyms();
void store_symbol_instead(void);
void need_page_free_always_backtrack(void);

char* get_tracenode_symbol(struct StackNode *node);
int get_tracenode_num(struct StackNode *root);

void populate_tracenode_shallow(struct StackNode* tracenode);
void populate_tracenode(struct StackNode* tracenode);
void depopulate_tracenode(struct StackNode* tracenode);

void need_tracenode_extendable(void);
void extend_tracenode(struct StackNode* tracenode);
void unextend_tracenode(struct StackNode* tracenode);
bool is_tracenode_extended(struct StackNode *node);

struct StackNode* get_child_tracenode(struct StackNode *root, void *key);
struct StackNode* get_or_new_child_tracenode(struct StackNode *root, void *key);

struct Task* try_get_task(long pid);
struct Task* task_exit(long pid);
struct Task* get_or_new_task(long pid);
struct Task* get_or_new_task_with_name(long pid, char* task_name);
struct Task **collect_tasks_sorted(int shallow, int *count);
void refresh_task_name(struct Task* task);

struct Module **collect_modules_sorted(int shallow);
struct StackNode **collect_tracenodes_sorted(struct StackNode *root, int *counter, int shallow);
struct Module *get_or_new_module(char *name);

void print_tracenode(struct StackNode* tracenode, int indent, int top_nr, int throttle);
void print_tracenode_json(struct StackNode* tracenode, void *json_marker);

void print_task(struct Task* task, int top_nr, int throttle);
void print_task_json(struct Task* task);

int for_each_tracenode_ret(struct StackNode* root, int (*op)(struct StackNode *node, void *blob), void *blob);
void for_each_tracenode(struct StackNode* root, void (*op)(struct StackNode *node, void *blob), void *blob);

#define _MEMORY_TRACER_TRACING_LIB 1

#endif /* ifndef _MEMORY_TRACER_TRACING_LIB */
