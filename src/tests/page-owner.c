#define _GNU_SOURCE
#include <unistd.h>
#include "unittesdt.h"
#include "../backend/page_owner.h"

int test(void) {
	char path[] = "/tmp/.memstrack-test-page-owner-XXXXXX";
	int fd = mkstemp(path);
	FILE *f;
	int task_num;
	struct Task **tasks;
	struct StackNode *n;

	assert(fd >= 0);
	f = fdopen(fd, "w");
	assert(f != NULL);
	fprintf(f,
		"Page allocated via order 2, mask 0x0(), pid 1, ts 1 ns\n"
		"PFN 1048576 type Movable\n"
		"Slab cache page\n"
		" __alloc_pages+0x10/0x20\n"
		" do_anon_page+0x30/0x40\n\n"
		"Page allocated via order 0, mask 0x0(), pid 1, ts 2 ns\n"
		"PFN 1048580 type Movable\n"
		" __alloc_pages+0x10/0x20\n"
		" do_anon_page+0x30/0x40\n\n");
	fclose(f);

	assert(mem_tracing_init() == 0);
	page_owner_set_filepath((char *)path);
	assert(page_owner_handling_init() == 0);

	tasks = collect_tasks_sorted(0, &task_num);
	assert(task_num == 1 && to_tracenode(tasks[0])->record->pages_alloc == 5);
	n = get_child_tracenode(to_tracenode(tasks[0]), "do_anon_page+0x30/0x40");
	assert(n && n->record->pages_alloc == 5);
	n = get_child_tracenode(n, "__alloc_pages+0x10/0x20");
	assert(n && n->record->pages_alloc == 5);

	free(tasks);
	unlink(path);
	return 0;
}

UNITTEST("Page Owner Parsing", test);
