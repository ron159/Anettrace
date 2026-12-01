// SPDX-License-Identifier: MulanPSL-2.0

#include <errno.h>

#include "trace.h"

/* Kernel verifier log level 4 requests statistics only. Each loaded program
 * needs its own buffer because libbpf loads the entire object in one call. */
enum { VERIFIER_LOG_STATS = 4 };

struct verifier_stats {
	struct bpf_program *prog;
	char log[4096];
};

static int enable_verifier_stats(struct bpf_object *obj,
				 struct verifier_stats **stats_out)
{
	struct verifier_stats *stats;
	struct bpf_program *prog;
	int count = 0, i = 0, err;

	bpf_object__for_each_program(prog, obj) {
		if (bpf_program__autoload(prog))
			count++;
	}
	if (!count)
		return 0;
	stats = calloc(count, sizeof(*stats));
	if (!stats)
		return -ENOMEM;
	bpf_object__for_each_program(prog, obj) {
		if (!bpf_program__autoload(prog))
			continue;
		stats[i].prog = prog;
		err = bpf_program__set_log_buf(prog, stats[i].log, sizeof(stats[i].log));
		if (!err)
			err = bpf_program__set_log_level(prog, VERIFIER_LOG_STATS);
		if (err) {
			free(stats);
			return err;
		}
		i++;
	}
	*stats_out = stats;
	return count;
}

static void print_verifier_stats(const struct verifier_stats *stats, int count)
{
	for (int i = 0; i < count; i++) {
		struct bpf_program *prog = stats[i].prog;
		int fd = bpf_program__fd(prog);
		struct bpf_prog_info info = {};
		__u32 size = sizeof(info);

		if (fd < 0 && !stats[i].log[0])
			continue;
		fprintf(stderr, "verifier stats: program=%s insns_cnt=%zu",
			bpf_program__name(prog), bpf_program__insn_cnt(prog));
		if (fd >= 0 && !bpf_obj_get_info_by_fd(fd, &info, &size))
			fprintf(stderr, " jited_prog_len=%u", info.jited_prog_len);
		fprintf(stderr, "\n%s", stats[i].log[0] ? stats[i].log :
			"kernel verifier statistics unavailable\n");
	}
}

int trace_load_skeleton(struct bpf_object_skeleton *skel, bool verifier_stats)
{
	struct verifier_stats *stats = NULL;
	const char *load_begin = "object_load_begin", *load_end = "object_load_end";
	int count = 0, err;

	if (log_level < 2 && !verifier_stats)
		return bpf_object__load_skeleton(skel);

#if LIBBPF_MAJOR_VERSION > 1 || (LIBBPF_MAJOR_VERSION == 1 && LIBBPF_MINOR_VERSION >= 6)
	trace_startup_mark("object_prepare_begin");
	err = bpf_object__prepare(*skel->obj);
	if (err)
		return err;
	trace_startup_mark("object_prepare_end");
	load_begin = "program_load_begin";
	load_end = "program_load_end";
#endif
	if (verifier_stats) {
		count = enable_verifier_stats(*skel->obj, &stats);
		if (count < 0) {
			pr_err("failed to enable verifier statistics (error %d)\n", count);
			return count;
		}
	}
	trace_startup_mark(load_begin);
	err = bpf_object__load_skeleton(skel);
	if (!err)
		trace_startup_mark(load_end);
	print_verifier_stats(stats, count);
	free(stats);
	return err;
}
