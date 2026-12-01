"""Exercise both libbpf startup paths and isolate verifier logging to its option."""
import unittest

from tests import test_flow_identity as helpers


STUBS = r'''
#include <assert.h>
typedef unsigned __u32;
static int log_level, prepare_error;
struct bpf_program { const char *name; bool autoload; char *log; unsigned level; };
struct bpf_object { struct bpf_program programs[3]; };
struct bpf_object_skeleton { struct bpf_object **obj; };
struct bpf_prog_info { unsigned jited_prog_len; };
#define bpf_object__for_each_program(p, obj) \
    for ((p)=(obj)->programs; (p)<(obj)->programs+3; (p)++)
#define bpf_program__name(p) ((p)->name)
#define bpf_program__autoload(p) ((p)->autoload)
#define bpf_program__fd(p) (1)
#define bpf_program__insn_cnt(p) ((size_t)27)
#define pr_err(...) fprintf(stderr, __VA_ARGS__)
static int bpf_obj_get_info_by_fd(int fd, struct bpf_prog_info *info, __u32 *size) {
    printf("get_info "); info->jited_prog_len = 100; return 0;
}
static int bpf_program__set_log_buf(struct bpf_program *p, char *buf, size_t size) {
    assert(size >= 128); p->log = buf; return 0;
}
static int bpf_program__set_log_level(struct bpf_program *p, unsigned level) {
    p->level = level; return 0;
}
static void trace_startup_mark(const char *stage) { if (log_level >= 2) puts(stage); }
#if LIBBPF_MINOR_VERSION >= 6
static int bpf_object__prepare(struct bpf_object *obj) {
    puts("prepare"); return prepare_error;
}
#endif
static int bpf_object__load_skeleton(struct bpf_object_skeleton *skel) {
    struct bpf_program *p = (*skel->obj)->programs;
    assert(!p[1].level && !p[1].log); /* disabled */
    if (p[0].log) {
        assert(p[0].level == 4 && p[2].level == 4);
        assert(p[2].log && p[2].log != p[0].log);
        strcpy(p[0].log, "verification time 10 usec\n");
        strcpy(p[2].log, "verification time 20 usec\n");
    } else {
        assert(!p[0].level && !p[2].level && !p[2].log);
    }
    puts("load"); return 0;
}
'''


class StartupLoadTests(unittest.TestCase):
    run_source = helpers.FlowIdentityTests.run_source

    def run_load(self, minor_version, debug, stats, prepare_error=0):
        source = (helpers.ROOT / 'src/trace_load.c').read_text()
        stubs = f'#define LIBBPF_MAJOR_VERSION 1\n#define LIBBPF_MINOR_VERSION {minor_version}\n'
        return self.run_source(source.replace('#include "trace.h"', stubs + STUBS), '''
struct bpf_object obj = {.programs={{.name="entry", .autoload=true}, {},
                                    {.name="ret", .autoload=true}}};
struct bpf_object *object = &obj;
struct bpf_object_skeleton skel = {.obj=&object};
''' + f'log_level={int(debug) * 2}; prepare_error={prepare_error};\n'
          f'printf("result=%d", trace_load_skeleton(&skel, {int(stats)}));')

    def test_normal_load_uses_one_skeleton_load_only(self):
        self.assertEqual(self.run_load(6, False, False), ['load', 'result=0'])

    def test_older_libbpf_reports_combined_time(self):
        self.assertEqual(self.run_load(3, True, False),
                         ['object_load_begin', 'load', 'object_load_end', 'result=0'])

    def test_split_time_and_optional_per_program_logs(self):
        stages = ['object_prepare_begin', 'prepare', 'object_prepare_end',
                  'program_load_begin', 'load', 'program_load_end']
        self.assertEqual(self.run_load(6, True, False), stages + ['result=0'])
        self.assertEqual(self.run_load(6, True, True), stages + ['get_info', 'get_info', 'result=0'])

    def test_prepare_failure_does_not_attempt_a_second_load(self):
        self.assertEqual(self.run_load(6, True, True, prepare_error=-5),
                         ['object_prepare_begin', 'prepare', 'result=-5'])
