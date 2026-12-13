#define _GNU_SOURCE
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include "unittesdt.h"

int test(void) {
	char path[] = "/tmp/.memstrack-test-kallsyms-XXXXXX";
	int fd = mkstemp(path);
	FILE *f;
	struct Task *task;
	struct StackNode *n, *leaf;
	struct PageEvent event = { 200, 300 };
	struct Module **mods;

	assert(fd >= 0);
	f = fdopen(fd, "w");
	assert(f != NULL);
	fprintf(f, "ffffffff81000000 T kentry\nffffffffc0010000 t mfn\t[test_mod]\n");
	fclose(f);

	assert(setenv("MEMSTRACK_TEST_KALLSYMS", path, 1) == 0);
	assert(mem_tracing_init() == 0);
	load_kallsyms();

	task = get_or_new_task_with_name(2000, "modtask");
	n = get_or_new_child_tracenode(to_tracenode(task), (void *)(uintptr_t)0xffffffff81000010ULL);
	n = get_or_new_child_tracenode(n, (void *)(uintptr_t)0xffffffffc0010020ULL);
	update_tracenode_record(n, &event);

	mods = collect_modules_sorted(0);
	assert(module_map.size == 1 && mods[0]->tracenode.record->pages_alloc == 300);
	leaf = get_child_tracenode(&mods[0]->tracenode, (void *)(uintptr_t)0xffffffff81000010ULL);
	leaf = get_child_tracenode(leaf, (void *)(uintptr_t)0xffffffffc0010020ULL);
	assert(leaf && leaf->record->pages_alloc == 300);
	free(mods);

	/* Second collect (e.g. module_summary,module_top) must not double-count */
	mods = collect_modules_sorted(0);
	assert(mods[0]->tracenode.record->pages_alloc == 300 && leaf->record->pages_alloc == 300);
	free(mods);

	unlink(path);
	return 0;
}

UNITTEST("Module Collect Repeat", test);
