#include <limits.h>
#include <stdint.h>
#include "unittesdt.h"

static int noop(struct StackNode *n, void *b) { (void)n; (void)b; return 1; }

int test(void) {
	int task_num;
	struct Task *task, **tasks;
	struct StackNode *root, *n1, *n2, *n3;
	struct PageEvent event;

	assert(mem_tracing_init() == 0);
	assert(for_each_tracenode_ret(NULL, noop, NULL) == 0);

	task = get_or_new_task_with_name(1000, "task1");
	root = to_tracenode(task);

	/* 64-bit addresses separated by >= 4 GiB */
	n1 = get_or_new_child_tracenode(root, (void *)(uintptr_t)0x0000000000100000ULL);
	n2 = get_or_new_child_tracenode(root, (void *)(uintptr_t)0x0000000100100000ULL);
	n3 = get_or_new_child_tracenode(root, (void *)(uintptr_t)0xffffffffc0000000ULL);
	assert(n1 != n2 && n2 != n3 && get_child_tracenode(root, (void *)(uintptr_t)0x100100000ULL) == n2);
	assert(get_tracenode_symbol(n3) != NULL);

	/* Exact last PFN succeeds; overflowing bogus PFN is rejected */
	event = (struct PageEvent){ 1048576UL + 3663872UL - 1UL, 1 };
	update_tracenode_record(n1, &event);
	event = (struct PageEvent){ ULONG_MAX - 10UL, 100 };
	update_tracenode_record(n2, &event);

	tasks = collect_tasks_sorted(0, &task_num);
	assert(task_num == 1 && to_tracenode(tasks[0])->record->pages_alloc == 1);
	free(tasks);
	return 0;
}

UNITTEST("Wide Addresses and PFN Bounds", test);
