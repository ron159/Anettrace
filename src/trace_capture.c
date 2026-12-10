// SPDX-License-Identifier: MulanPSL-2.0

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <sys_utils.h>

#include "output.h"
#include "perfetto_config.h"
#include "perfetto_trim.h"
#include "trace_capture.h"

#define PERFETTO_READY_TIMEOUT_MS 30000
#define PERFETTO_HELP_TIMEOUT_MS 3000
#define PERFETTO_STOP_TIMEOUT_MS 30000
#define PERFETTO_STOP_IDLE_MS 3000

#ifndef PERFETTO_CONFIG_DIR
#define PERFETTO_CONFIG_DIR "/data/misc/perfetto-configs"
#endif
#ifndef PERFETTO_TRACE_DIR
#define PERFETTO_TRACE_DIR "/data/misc/perfetto-traces"
#endif
#ifndef OPLUS_SCHED_ASSIST_DEBUG_PATH
#define OPLUS_SCHED_ASSIST_DEBUG_PATH "/proc/oplus_scheduler/sched_assist/debug_enabled"
#endif

struct capture_state {
	pid_t perfetto_pid;
	char output[PATH_MAX];
	char system_trace[PATH_MAX];
	char network_trace[PATH_MAX];
	char config[PATH_MAX];
	__u32 window_s;
	u64 stop_boottime_ns;
	u64 stop_monotonic_ns;
	bool ring_buffer;
	bool stop_requested;
	bool started;
	bool startup_complete;
	bool system_only;
	bool child_reaped;
	int child_status;
	bool config_created;
	bool system_created;
	bool oplus_debug_modified;
	char oplus_debug_orig[64];
};

static struct capture_state capture;

static const char sched_perfetto_config[] =
	"buffers: { size_kb: 32768 fill_policy: RING_BUFFER }\n"
	"data_sources: { config { name: \"linux.ftrace\" target_buffer: 0 "
	"ftrace_config {\n"
	"ftrace_events: \"sched/sched_switch\"\n"
	"ftrace_events: \"sched/sched_waking\"\n"
	"ftrace_events: \"sched/sched_wakeup\"\n"
	"ftrace_events: \"sched/sched_process_exec\"\n"
	"ftrace_events: \"sched/sched_process_exit\"\n"
	"ftrace_events: \"power/suspend_resume\"\n"
	"%s"
	"} } }\n"
	"data_sources: { config { name: \"linux.process_stats\" target_buffer: 0 "
	"process_stats_config { scan_all_processes_on_start: true "
	"proc_stats_poll_ms: 1000 } } }\n"
	"%s"
	"%s";

static const char ui_perfetto_config[] =
	"buffers: { size_kb: 65536 fill_policy: RING_BUFFER }\n"
	"buffers: { size_kb: 2048 fill_policy: RING_BUFFER }\n"
	"buffers: { size_kb: 4096 fill_policy: RING_BUFFER }\n"
	"data_sources: { config { name: \"linux.process_stats\" "
	"target_buffer: 1 process_stats_config { "
	"scan_all_processes_on_start: true proc_stats_poll_ms: 5000 } } }\n"
	"data_sources: { config { name: \"linux.ftrace\" target_buffer: 0 "
	"ftrace_config {\n"
	"atrace_categories: \"aidl\"\n"
	"atrace_categories: \"am\"\n"
	"atrace_categories: \"binder_driver\"\n"
	"atrace_categories: \"binder_lock\"\n"
	"atrace_categories: \"gfx\"\n"
	"atrace_categories: \"input\"\n"
	"atrace_categories: \"network\"\n"
	"atrace_categories: \"sched\"\n"
	"atrace_categories: \"sync\"\n"
	"atrace_categories: \"view\"\n"
	"atrace_categories: \"wm\"\n"
	"atrace_apps: \"*\"\n"
	"ftrace_events: \"sched/sched_switch\"\n"
	"ftrace_events: \"sched/sched_wakeup\"\n"
	"ftrace_events: \"sched/sched_wakeup_new\"\n"
	"ftrace_events: \"sched/sched_waking\"\n"
	"ftrace_events: \"sched/sched_process_exec\"\n"
	"ftrace_events: \"sched/sched_process_exit\"\n"
	"ftrace_events: \"sched/sched_process_free\"\n"
	"ftrace_events: \"task/task_newtask\"\n"
	"ftrace_events: \"task/task_rename\"\n"
	"ftrace_events: \"power/suspend_resume\"\n"
	"%s"
	"buffer_size_kb: 16384\n"
	"drain_period_ms: 500\n"
	"} } }\n"
	"data_sources: { config { name: "
	"\"android.surfaceflinger.frametimeline\" target_buffer: 2 } }\n"
	"%s"
	"%s"
	"incremental_state_config { clear_period_ms: 5000 }\n";

/*
 * Based on ui_perfetto_config, adding ftrace_print and ftrace/print to capture
 * OPPO/ColorOS sched_assist UX state (process 9999). Main buffer is raised from
 * 64 MiB to 96 MiB and ftrace kernel buffer to 24 MiB to absorb extra ftrace/print
 * volume while staying well below the 200 MiB full profile.
 */
static const char oplus_perfetto_config[] =
	"buffers: { size_kb: 98304 fill_policy: RING_BUFFER }\n"
	"buffers: { size_kb: 2048 fill_policy: RING_BUFFER }\n"
	"buffers: { size_kb: 4096 fill_policy: RING_BUFFER }\n"
	"data_sources: { config { name: \"linux.process_stats\" "
	"target_buffer: 1 process_stats_config { "
	"scan_all_processes_on_start: true proc_stats_poll_ms: 5000 } } }\n"
	"data_sources: { config { name: \"linux.ftrace\" target_buffer: 0 "
	"ftrace_config {\n"
	"atrace_categories: \"aidl\"\n"
	"atrace_categories: \"am\"\n"
	"atrace_categories: \"binder_driver\"\n"
	"atrace_categories: \"binder_lock\"\n"
	"atrace_categories: \"gfx\"\n"
	"atrace_categories: \"input\"\n"
	"atrace_categories: \"network\"\n"
	"atrace_categories: \"sched\"\n"
	"atrace_categories: \"sync\"\n"
	"atrace_categories: \"view\"\n"
	"atrace_categories: \"wm\"\n"
	"atrace_categories: \"ftrace_print\"\n"
	"atrace_apps: \"*\"\n"
	"ftrace_events: \"sched/sched_switch\"\n"
	"ftrace_events: \"sched/sched_wakeup\"\n"
	"ftrace_events: \"sched/sched_wakeup_new\"\n"
	"ftrace_events: \"sched/sched_waking\"\n"
	"ftrace_events: \"sched/sched_process_exec\"\n"
	"ftrace_events: \"sched/sched_process_exit\"\n"
	"ftrace_events: \"sched/sched_process_free\"\n"
	"ftrace_events: \"task/task_newtask\"\n"
	"ftrace_events: \"task/task_rename\"\n"
	"ftrace_events: \"power/suspend_resume\"\n"
	"ftrace_events: \"ftrace/print\"\n"
	"%s"
	"buffer_size_kb: 24576\n"
	"drain_period_ms: 500\n"
	"} } }\n"
	"data_sources: { config { name: "
	"\"android.surfaceflinger.frametimeline\" target_buffer: 2 } }\n"
	"%s"
	"%s"
	"incremental_state_config { clear_period_ms: 5000 }\n";

/* Keep this aligned with PerfAllInOne's full perfetto_cfg.pbtx profile. */
static const char full_perfetto_config[] =
	"buffers: { size_kb: 200600 fill_policy: RING_BUFFER }\n"
	"buffers: { size_kb: 2048 fill_policy: RING_BUFFER }\n"
	"buffers: { size_kb: 10240 fill_policy: RING_BUFFER }\n"
	"data_sources: { config { name: \"android.gpu.memory\" } }\n"
	"data_sources: { config { name: \"linux.process_stats\" "
	"target_buffer: 1 process_stats_config { "
	"scan_all_processes_on_start: true proc_stats_poll_ms: 60000 } } }\n"
	"data_sources: { config { name: \"linux.ftrace\" target_buffer: 0 "
	"ftrace_config {\n"
	"symbolize_ksyms: true\n"
	"atrace_categories: \"aidl\"\n"
	"atrace_categories: \"am\"\n"
	"atrace_categories: \"audio\"\n"
	"atrace_categories: \"binder_driver\"\n"
	"atrace_categories: \"binder_lock\"\n"
	"atrace_categories: \"camera\"\n"
	"atrace_categories: \"dalvik\"\n"
	"atrace_categories: \"disk\"\n"
	"atrace_categories: \"freq\"\n"
	"atrace_categories: \"gfx\"\n"
	"atrace_categories: \"hal\"\n"
	"atrace_categories: \"idle\"\n"
	"atrace_categories: \"input\"\n"
	"atrace_categories: \"memreclaim\"\n"
	"atrace_categories: \"network\"\n"
	"atrace_categories: \"nnapi\"\n"
	"atrace_categories: \"pdx\"\n"
	"atrace_categories: \"pm\"\n"
	"atrace_categories: \"power\"\n"
	"atrace_categories: \"res\"\n"
	"atrace_categories: \"rro\"\n"
	"atrace_categories: \"rs\"\n"
	"atrace_categories: \"sched\"\n"
	"atrace_categories: \"sm\"\n"
	"atrace_categories: \"ss\"\n"
	"atrace_categories: \"sync\"\n"
	"atrace_categories: \"thermal\"\n"
	"atrace_categories: \"vibrator\"\n"
	"atrace_categories: \"video\"\n"
	"atrace_categories: \"view\"\n"
	"atrace_categories: \"webview\"\n"
	"atrace_categories: \"wm\"\n"
	"atrace_categories: \"ftrace_print\"\n"
	"atrace_apps: \"*\"\n"
	"ftrace_events: \"sched/sched_switch\"\n"
	"ftrace_events: \"power/suspend_resume\"\n"
	"ftrace_events: \"sched/sched_wakeup\"\n"
	"ftrace_events: \"sched/sched_wakeup_new\"\n"
	"ftrace_events: \"sched/sched_waking\"\n"
	"ftrace_events: \"power/cpu_frequency\"\n"
	"ftrace_events: \"power/cpu_frequency_limits\"\n"
	"ftrace_events: \"power/cpu_idle\"\n"
	"ftrace_events: \"power/gpu_frequency\"\n"
	"ftrace_events: \"sched/sched_process_exit\"\n"
	"ftrace_events: \"sched/sched_process_free\"\n"
	"ftrace_events: \"task/task_newtask\"\n"
	"ftrace_events: \"task/task_rename\"\n"
	"ftrace_events: \"ftrace/print\"\n"
	"%s"
	"buffer_size_kb: 24576\n"
	"drain_period_ms: 1000\n"
	"} } }\n"
	"data_sources: { config { name: \"linux.sys_stats\" target_buffer: 1 "
	"sys_stats_config {\n"
	"meminfo_period_ms: 1000\n"
	"meminfo_counters: MEMINFO_MEM_TOTAL\n"
	"meminfo_counters: MEMINFO_MEM_FREE\n"
	"meminfo_counters: MEMINFO_MEM_AVAILABLE\n"
	"meminfo_counters: MEMINFO_BUFFERS\n"
	"meminfo_counters: MEMINFO_CACHED\n"
	"meminfo_counters: MEMINFO_SWAP_CACHED\n"
	"meminfo_counters: MEMINFO_ACTIVE\n"
	"meminfo_counters: MEMINFO_INACTIVE\n"
	"meminfo_counters: MEMINFO_ACTIVE_ANON\n"
	"meminfo_counters: MEMINFO_INACTIVE_ANON\n"
	"meminfo_counters: MEMINFO_ACTIVE_FILE\n"
	"meminfo_counters: MEMINFO_INACTIVE_FILE\n"
	"meminfo_counters: MEMINFO_UNEVICTABLE\n"
	"meminfo_counters: MEMINFO_SWAP_TOTAL\n"
	"meminfo_counters: MEMINFO_SWAP_FREE\n"
	"meminfo_counters: MEMINFO_DIRTY\n"
	"meminfo_counters: MEMINFO_WRITEBACK\n"
	"meminfo_counters: MEMINFO_ANON_PAGES\n"
	"meminfo_counters: MEMINFO_MAPPED\n"
	"meminfo_counters: MEMINFO_SHMEM\n"
	"stat_period_ms: 1000\n"
	"stat_counters: STAT_CPU_TIMES\n"
	"stat_counters: STAT_FORK_COUNT\n"
	"} } }\n"
	"data_sources: { config { name: "
	"\"android.surfaceflinger.frametimeline\" target_buffer: 2 } }\n"
	"data_sources: { config { name: \"linux.system_info\" } }\n"
	"data_sources: { config { name: \"android.statsd\" target_buffer: 1 "
	"statsd_tracing_config {\n"
	"raw_push_atom_id: 29\n"
	"raw_push_atom_id: 100002\n"
	"raw_push_atom_id: 100009\n"
	"raw_push_atom_id: 42\n"
	"raw_push_atom_id: 169\n"
	"raw_push_atom_id: 475\n"
	"raw_push_atom_id: 476\n"
	"raw_push_atom_id: 477\n"
	"raw_push_atom_id: 100034\n"
	"raw_push_atom_id: 100075\n"
	"raw_push_atom_id: 100092\n"
	"raw_push_atom_id: 100043\n"
	"raw_push_atom_id: 100076\n"
	"raw_push_atom_id: 100195\n"
	"} } }\n"
	"%s"
	"%s"
	"incremental_state_config { clear_period_ms: 5000 }\n";

static int make_default_name(char *path, size_t size, const char *directory)
{
	struct tm local = {};
	char timestamp[32];
	time_t now = time(NULL);

	if (!localtime_r(&now, &local) ||
	    !strftime(timestamp, sizeof(timestamp), "%Y%m%d-%H%M%S", &local))
		return -EIO;
	if (snprintf(path, size, "%s/anettrace-%s.pftrace",
		     directory ? directory : ".", timestamp) >= (int)size)
		return -ENAMETOOLONG;
	return 0;
}

static int resolve_output(const char *requested)
{
	struct stat status;

	if (!requested)
		return make_default_name(capture.output, sizeof(capture.output), NULL);
	if (!stat(requested, &status) && S_ISDIR(status.st_mode))
		return make_default_name(capture.output, sizeof(capture.output),
				 requested);
	if (strlen(requested) >= sizeof(capture.output))
		return -ENAMETOOLONG;
	strcpy(capture.output, requested);
	return 0;
}

static int temporary_path(char *dest, size_t size, const char *suffix)
{
	if (snprintf(dest, size, "%s.%s.tmp", capture.output, suffix) >=
	    (int)size)
		return -ENAMETOOLONG;
	if (!access(dest, F_OK)) {
		dest[0] = '\0';
		return -EEXIST;
	}
	return 0;
}

static int system_temporary_paths(void)
{
#ifdef ANETTRACE_ANDROID_TARGET
	struct timespec now;
	unsigned long long nonce;

	if (clock_gettime(CLOCK_MONOTONIC, &now))
		return -errno;
	nonce = (unsigned long long)now.tv_nsec;
	if (snprintf(capture.system_trace, sizeof(capture.system_trace),
		     PERFETTO_TRACE_DIR "/anettrace-%d-%llu.pftrace",
		     getpid(), nonce) >= (int)sizeof(capture.system_trace) ||
	    snprintf(capture.config, sizeof(capture.config),
		     PERFETTO_CONFIG_DIR "/anettrace-%d-%llu.pbtxt",
		     getpid(), nonce) >= (int)sizeof(capture.config))
		return -ENAMETOOLONG;
	if (!access(capture.system_trace, F_OK) || !access(capture.config, F_OK))
		return -EEXIST;
	return 0;
#else
	int err;

	err = temporary_path(capture.system_trace, sizeof(capture.system_trace),
			     "system");
	if (err)
		return err;
	return temporary_path(capture.config, sizeof(capture.config), "config");
#endif
}

static int write_all(int fd, const void *data, size_t size)
{
	const unsigned char *cursor = data;

	while (size) {
		ssize_t written = write(fd, cursor, size);

		if (written > 0) {
			cursor += written;
			size -= written;
			continue;
		}
		if (written < 0 && errno == EINTR)
			continue;
		return errno ? -errno : -EIO;
	}
	return 0;
}

static const char *oplus_sched_assist_debug_path(void)
{
#ifdef ANETTRACE_TEST_OPLUS_DEBUG_ENV
	const char *override = getenv("ANETTRACE_OPLUS_DEBUG_PATH");

	if (override && override[0])
		return override;
#endif
	return OPLUS_SCHED_ASSIST_DEBUG_PATH;
}

static void oplus_sched_assist_enable(void)
{
	const char *path = oplus_sched_assist_debug_path();
	char buf[sizeof(capture.oplus_debug_orig)];
	ssize_t count;
	size_t len;
	int fd, err = 0;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		if (errno == ENOENT)
			pr_info("oplus sched_assist debug node not found (%s); continuing without sched_assist UX state\n",
				path);
		else
			pr_warn("cannot open %s (%s); continuing without sched_assist UX state\n",
				path, strerror(errno));
		return;
	}
	do {
		count = read(fd, buf, sizeof(buf) - 1);
	} while (count < 0 && errno == EINTR);
	if (count < 0)
		err = -errno;
	close(fd);
	if (err) {
		pr_warn("cannot read %s (%s); continuing without sched_assist UX state\n",
			path, strerror(-err));
		return;
	}
	len = (size_t)count;
	while (len && (buf[len - 1] == '\n' || buf[len - 1] == '\r' ||
		       buf[len - 1] == ' ' || buf[len - 1] == '\t'))
		len--;
	buf[len] = '\0';
	if (!len) {
		pr_warn("unexpected empty value in %s; continuing without sched_assist UX state\n",
			path);
		return;
	}
	if (!strcmp(buf, "1"))
		return;

	fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
	if (fd < 0) {
		pr_warn("cannot write %s (%s); continuing without sched_assist UX state\n",
			path, strerror(errno));
		return;
	}
	err = write_all(fd, "1\n", 2);
	if (close(fd) && !err)
		err = -errno;
	if (err) {
		pr_warn("failed to enable %s (%s); continuing without sched_assist UX state\n",
			path, strerror(-err));
		return;
	}
	memcpy(capture.oplus_debug_orig, buf, len + 1);
	capture.oplus_debug_modified = true;
	pr_info("enabled %s (original value: %s)\n", path, capture.oplus_debug_orig);
}

static void oplus_sched_assist_restore(void)
{
	const char *path;
	char value[sizeof(capture.oplus_debug_orig) + 2];
	int fd, len, err = 0;

	if (!capture.oplus_debug_modified)
		return;
	capture.oplus_debug_modified = false;
	path = oplus_sched_assist_debug_path();
	len = snprintf(value, sizeof(value), "%s\n", capture.oplus_debug_orig);
	capture.oplus_debug_orig[0] = '\0';
	if (len <= 0 || len >= (int)sizeof(value)) {
		pr_warn("failed to format original value for %s\n", path);
		return;
	}
	fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
	if (fd < 0) {
		pr_warn("failed to restore %s: %s\n", path, strerror(errno));
		return;
	}
	err = write_all(fd, value, (size_t)len);
	if (close(fd) && !err)
		err = -errno;
	if (err)
		pr_warn("failed to restore %s: %s\n", path, strerror(-err));
}

static int write_config(__u32 duration_s, const char *profile,
			const char *custom_config, bool ring_buffer)
{
	const char *template;
	char config_text[16384];
	char duration_line[64] = {};
	const char *flush_line = ring_buffer ? "" :
		"flush_period_ms: 30000\n";
	const char *compact_sched = ring_buffer ?
		"compact_sched { enabled: false }\n" :
		"compact_sched { enabled: true }\n";
	int length, fd, err;

	fd = open(capture.config,
		  O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (fd < 0)
		return -errno;
	capture.config_created = true;
	if (custom_config) {
		err = perfetto_config_write_custom(fd, custom_config, duration_s,
						   ring_buffer);
		goto close_config;
	}

	template = !strcmp(profile, "full") ? full_perfetto_config :
		   !strcmp(profile, "oplus") ? oplus_perfetto_config :
		   !strcmp(profile, "ui") ? ui_perfetto_config :
		   sched_perfetto_config;
	if (!ring_buffer)
		snprintf(duration_line, sizeof(duration_line),
			 "duration_ms: %llu\n",
			 ((unsigned long long)duration_s + 1) * 1000);
	length = snprintf(config_text, sizeof(config_text), template,
			  compact_sched, duration_line, flush_line);
	if (length < 0 || length >= (int)sizeof(config_text))
		err = -EOVERFLOW;
	else
		err = write_all(fd, config_text, length);
close_config:
	if (close(fd) && !err)
		err = -errno;
	return err;
}

static int wait_child(pid_t pid, unsigned int timeout_ms, int *status)
{
	unsigned int waited = 0;

	while (waited <= timeout_ms) {
		pid_t result = waitpid(pid, status, WNOHANG);

		if (result == pid)
			return 0;
		if (result < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (waited == timeout_ms)
			break;
		usleep(50000);
		waited += 50;
	}
	return -ETIMEDOUT;
}

static int wait_perfetto_stop(int *status, bool *stalled)
{
	struct timespec clock;
	struct stat file;
	u64 start_ms, now_ms, elapsed_ms, idle_ms, last_growth_ms;
	u64 next_report_ms = PERFETTO_STOP_TIMEOUT_MS;
	off_t last_size = -1, size;

	*stalled = false;
	if (clock_gettime(CLOCK_MONOTONIC, &clock))
		return -errno;
	start_ms = (u64)clock.tv_sec * 1000 + clock.tv_nsec / 1000000;
	last_growth_ms = start_ms;
	for (;;) {
		pid_t result = waitpid(capture.perfetto_pid, status, WNOHANG);
		if (result == capture.perfetto_pid)
			return 0;
		if (result < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (clock_gettime(CLOCK_MONOTONIC, &clock))
			return -errno;
		now_ms = (u64)clock.tv_sec * 1000 + clock.tv_nsec / 1000000;
		if (stat(capture.system_trace, &file)) {
			int err = errno;
			/* A cancelled startup can precede Perfetto creating its file. */
			if (!capture.startup_complete && err == ENOENT && last_size < 0) {
				if (now_ms - start_ms >= PERFETTO_STOP_TIMEOUT_MS) {
					*stalled = true;
					pr_err("Perfetto never created its trace after startup cancellation: '%s'\n",
					       capture.system_trace);
					return -ETIMEDOUT;
				}
				usleep(100000);
				continue;
			}
			pr_err("cannot inspect Perfetto stop progress: system_trace='%s' bytes=unknown: %s\n",
			       capture.system_trace, strerror(err));
			return -err;
		}
		size = file.st_size;
		if (size > last_size)
			last_growth_ms = now_ms;
		last_size = size;
		elapsed_ms = now_ms - start_ms;
		idle_ms = now_ms - last_growth_ms;
		if (elapsed_ms >= PERFETTO_STOP_TIMEOUT_MS &&
		    idle_ms >= PERFETTO_STOP_IDLE_MS) {
			*stalled = true;
			pr_err("Perfetto stop has no write progress: grace_ms=%u idle_limit_ms=%u waited_ms=%llu idle_ms=%llu system_trace='%s' bytes=%lld\n",
			       PERFETTO_STOP_TIMEOUT_MS, PERFETTO_STOP_IDLE_MS,
			       (unsigned long long)elapsed_ms, (unsigned long long)idle_ms,
			       capture.system_trace, (long long)size);
			return -ETIMEDOUT;
		}
		if (elapsed_ms >= next_report_ms) {
			pr_warn("waiting for Perfetto flush: grace_ms=%u idle_limit_ms=%u waited_ms=%llu idle_ms=%llu system_trace='%s' bytes=%lld\n",
				PERFETTO_STOP_TIMEOUT_MS, PERFETTO_STOP_IDLE_MS,
				(unsigned long long)elapsed_ms, (unsigned long long)idle_ms,
				capture.system_trace, (long long)size);
			next_report_ms = elapsed_ms + 5000;
		}
		usleep(100000);
	}
}

static int stop_perfetto(int *status)
{
	int err, reap_err;
	bool stalled = false;

	trace_capture_stop();
	err = wait_perfetto_stop(status, &stalled);
	if (!err) {
		capture.child_reaped = true;
		capture.child_status = *status;
		return 0;
	}
	/* A failed stat/wait is not evidence of a stalled writer. */
	if (stalled) {
		pr_warn("sending SIGKILL to stalled Perfetto pid %d; original traces will be retained\n",
			capture.perfetto_pid);
		if (kill(capture.perfetto_pid, SIGKILL) && errno != ESRCH)
			pr_warn("failed to kill Perfetto: %s\n", strerror(errno));
		reap_err = wait_child(capture.perfetto_pid, 2000, status);
		if (!reap_err) {
			capture.child_reaped = true;
			capture.child_status = *status;
			/* The process may have exited normally just before SIGKILL. */
			return WIFEXITED(*status) ? 0 : err;
		}
	}
	pr_warn("Perfetto exit not confirmed for pid %d after SIGTERM: %s; leaving original traces in place\n",
		capture.perfetto_pid, strerror(-err));
	return err;
}

static int perfetto_supports_notify(bool *supported)
{
	struct timespec start, now;
	struct pollfd input;
	char help[16384];
	size_t used = 0;
	int help_pipe[2], status, err = 0;
	pid_t pid;

	if (pipe(help_pipe))
		return -errno;
	pid = fork();
	if (!pid) {
		close(help_pipe[0]);
		if (dup2(help_pipe[1], STDOUT_FILENO) < 0 ||
		    dup2(help_pipe[1], STDERR_FILENO) < 0)
			_exit(126);
		close(help_pipe[1]);
		execl("/system/bin/perfetto", "perfetto", "--help", NULL);
		execlp("perfetto", "perfetto", "--help", NULL);
		_exit(127);
	}
	close(help_pipe[1]);
	if (pid < 0) {
		err = -errno;
		close(help_pipe[0]);
		return err;
	}
	input = (struct pollfd){ .fd = help_pipe[0], .events = POLLIN };
	if (clock_gettime(CLOCK_MONOTONIC, &start)) {
		err = -errno;
		goto out;
	}
	for (;;) {
		long remaining;
		ssize_t count;
		int ready;

		if (clock_gettime(CLOCK_MONOTONIC, &now)) {
			err = -errno;
			break;
		}
		remaining = PERFETTO_HELP_TIMEOUT_MS -
			(now.tv_sec - start.tv_sec) * 1000 -
			(now.tv_nsec - start.tv_nsec) / 1000000;
		if (remaining <= 0) {
			err = -ETIMEDOUT;
			break;
		}
		ready = poll(&input, 1, remaining);
		if (ready <= 0) {
			err = ready ? -errno : -ETIMEDOUT;
			break;
		}
		if (!(input.revents & (POLLIN | POLLHUP))) {
			err = -EIO;
			break;
		}
		count = read(input.fd, help + used, sizeof(help) - 1 - used);
		if (count < 0) {
			err = -errno;
			break;
		}
		if (!count)
			break;
		used += count;
		if (used == sizeof(help) - 1) {
			err = -EOVERFLOW;
			break;
		}
	}
out:
	close(help_pipe[0]);
	if (!err)
		err = wait_child(pid, 250, &status);
	if (err) {
		kill(pid, SIGKILL);
		while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
			;
		return err;
	}
	/* Perfetto's normal --help path exits with 1 on Android. */
	if (!WIFEXITED(status) || WEXITSTATUS(status) > 1)
		return -ECHILD;
	help[used] = '\0';
	if (!strstr(help, "--txt") ||
	    (!strstr(help, "--config") && !strstr(help, "-c")) ||
	    (!strstr(help, "--out") && !strstr(help, "-o")))
		return -EPROTO;
	*supported = strstr(help, "--notify-fd") != NULL;
	return 0;
}

/* A failing network setup can cancel the child before it reaches exec.
 * Block cancellation across fork so it cannot run the parent's signal handler. */
static pid_t fork_perfetto(void)
{
	sigset_t blocked, saved;
	pid_t pid;
	int err, status;

	sigemptyset(&blocked);
	sigaddset(&blocked, SIGINT);
	sigaddset(&blocked, SIGTERM);
	if (sigprocmask(SIG_BLOCK, &blocked, &saved))
		return -1;
	pid = fork();
	err = errno;
	if (!pid) {
		if (signal(SIGTERM, SIG_DFL) == SIG_ERR ||
		    signal(SIGINT, SIG_DFL) == SIG_ERR)
			_exit(126);
		sigdelset(&saved, SIGTERM);
		sigdelset(&saved, SIGINT);
	}
	if (sigprocmask(SIG_SETMASK, &saved, NULL)) {
		err = errno;
		if (!pid)
			_exit(126);
		if (pid > 0) {
			kill(pid, SIGKILL);
			while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
				;
		}
		pid = -1;
	}
	if (pid < 0)
		errno = err;
	return pid;
}

static int wait_perfetto_ready(int fd, int timeout_ms)
{
	struct pollfd ready = { .fd = fd, .events = POLLIN };
	unsigned char status;
	ssize_t count;
	int result;

	/* --notify-fd writes one binary status byte after data-source startup.
	 * A signal cancels startup; do not restart a fresh timeout after EINTR.
	 */
	result = poll(&ready, 1, timeout_ms);
	if (result < 0)
		return -errno;
	if (!result)
		return -ETIMEDOUT;
	if (!(ready.revents & (POLLIN | POLLHUP)))
		return -EIO;
	count = read(fd, &status, 1);
	if (count < 0)
		return -errno;
	if (!count)
		return -ECHILD;
	return status == 0 ? 0 : -EIO;
}

static int file_nonempty(const char *path)
{
	struct stat status;

	if (stat(path, &status))
		return -errno;
	return status.st_size > 0 ? 0 : -ENODATA;
}

static int copy_file(int output_fd, const char *path)
{
	unsigned char buffer[64 * 1024];
	int input_fd, err = 0;

	input_fd = open(path, O_RDONLY | O_CLOEXEC);
	if (input_fd < 0)
		return -errno;
	for (;;) {
		ssize_t count = read(input_fd, buffer, sizeof(buffer));

		if (count > 0) {
			err = write_all(output_fd, buffer, count);
			if (err)
				break;
			continue;
		}
		if (!count)
			break;
		if (errno == EINTR)
			continue;
		err = -errno;
		break;
	}
	close(input_fd);
	return err;
}

static int merge_traces(u64 boottime_cutoff_ns, u64 monotonic_cutoff_ns)
{
	char temporary[PATH_MAX];
	int input_fd, fd, err;

	err = temporary_path(temporary, sizeof(temporary), "combined");
	if (err)
		return err;
	fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (fd < 0)
		return -errno;
	if (capture.ring_buffer) {
		/* Shell can read the Perfetto trace but cannot create a trim file
		 * beside it. Stream the trimmed packets into our output staging file.
		 */
		input_fd = open(capture.system_trace, O_RDONLY | O_CLOEXEC);
		if (input_fd < 0) {
			err = -errno;
		} else {
			err = perfetto_trim_stream(input_fd, fd, boottime_cutoff_ns,
						   monotonic_cutoff_ns);
			close(input_fd);
		}
	} else {
		err = copy_file(fd, capture.system_trace);
	}
	if (!err)
		err = file_nonempty(temporary);
	if (!err && !capture.system_only)
		err = copy_file(fd, capture.network_trace);
	if (!err && fsync(fd))
		err = -errno;
	if (close(fd) && !err)
		err = -errno;
	if (!err && !access(capture.output, F_OK))
		err = -EEXIST;
	if (!err && rename(temporary, capture.output))
		err = -errno;
	if (err)
		unlink(temporary);
	return err;
}

static void cleanup_trace_file(const char *kind, const char *path, bool failed)
{
	struct stat file;

	if (!path[0])
		return;
	if (!failed) {
		unlink(path);
		return;
	}
	if (!stat(path, &file))
		pr_warn("retained %s: path='%s' bytes=%lld\n", kind, path,
			(long long)file.st_size);
	else
		pr_warn("%s evidence: path='%s' bytes=unknown (%s)\n",
			kind, path, strerror(errno));
}

static void cleanup_temporary(bool failed)
{
	if (failed && capture.system_created)
		pr_warn("capture failed; stop grace_ms=%u idle_limit_ms=%u; original traces are retained when present and may be incomplete\n",
			PERFETTO_STOP_TIMEOUT_MS, PERFETTO_STOP_IDLE_MS);
	if (capture.system_created)
		cleanup_trace_file("system trace", capture.system_trace, failed);
	if (capture.network_trace[0])
		cleanup_trace_file("Anettrace trace", capture.network_trace, failed);
	if (capture.config_created)
		unlink(capture.config);
}

int trace_capture_start(const char *output, __u32 duration_s,
			const char *profile, const char *perfetto_config,
			bool ring_buffer, int (*prepare_network)(void),
			const volatile sig_atomic_t *stop)
{
	bool system_only = !prepare_network;
	const unsigned int allowance_s = (system_only ? 1 : 2) *
					(PERFETTO_READY_TIMEOUT_MS / 1000);
	struct timespec launched, now;
	int ready_timeout_ms = PERFETTO_READY_TIMEOUT_MS;
	const char *profile_name = perfetto_config ? "custom" : profile;
	char notify_fd[16];
	char *perfetto_args[10];
	bool notify_ready;
	int arg_count;
	int status, err;
	int config_fd = -1, system_fd = -1;
	int ready_pipe[2] = { -1, -1 };

	memset(&capture, 0, sizeof(capture));
	capture.system_only = system_only;
	if (!duration_s || (!profile && !perfetto_config))
		return -EINVAL;
	if (duration_s > UINT_MAX - allowance_s)
		return -EOVERFLOW;
	if (!perfetto_config && strcmp(profile, "oplus") &&
	    strcmp(profile, "ui") && strcmp(profile, "full") &&
	    strcmp(profile, "sched"))
		return -EINVAL;
	err = resolve_output(output);
	if (err)
		goto fail;
	if (!access(capture.output, F_OK)) {
		err = -EEXIST;
		goto fail;
	}
	if (!system_only) {
		err = temporary_path(capture.network_trace, sizeof(capture.network_trace),
				     "anettrace");
		if (err)
			goto fail;
	}
	err = system_temporary_paths();
	if (err)
		goto fail;
	err = perfetto_supports_notify(&notify_ready);
	if (err) {
		pr_err("failed to query Perfetto capabilities: %s\n", strerror(-err));
		goto fail;
	}
	capture.ring_buffer = ring_buffer;
	capture.window_s = duration_s;
	err = write_config(duration_s + allowance_s,
			   profile, perfetto_config, ring_buffer);
	if (err) {
		pr_err("failed to write Perfetto config %s: %s\n",
		       capture.config, strerror(-err));
		goto fail;
	}
#ifndef ANETTRACE_ANDROID_TARGET
	if (system_only) {
		/* Android instead uses labelled paths: SELinux can deny writes even
		 * through an inherited descriptor opened by the shell.
		 */
		config_fd = open(capture.config, O_RDONLY | O_CLOEXEC);
		if (config_fd < 0) {
			err = -errno;
			goto fail;
		}
		system_fd = open(capture.system_trace,
				 O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
		if (system_fd < 0) {
			err = -errno;
			goto fail;
		}
		capture.system_created = true;
	}
#endif
	if (!perfetto_config && !strcmp(profile, "oplus"))
		oplus_sched_assist_enable();
launch:
	if (*stop) {
		err = -EINTR;
		goto fail;
	}
	arg_count = 0;
	perfetto_args[arg_count++] = "perfetto";
	if (notify_ready) {
		if (pipe(ready_pipe) ||
		    fcntl(ready_pipe[0], F_SETFD, FD_CLOEXEC) < 0 ||
		    fcntl(ready_pipe[1], F_SETFD, FD_CLOEXEC) < 0) {
			err = -errno;
			goto fail;
		}
		snprintf(notify_fd, sizeof(notify_fd), "%d", ready_pipe[1]);
		perfetto_args[arg_count++] = "--notify-fd";
		perfetto_args[arg_count++] = notify_fd;
	}
	perfetto_args[arg_count++] = "--txt";
	perfetto_args[arg_count++] = "-c";
	perfetto_args[arg_count++] = config_fd >= 0 ? "-" : capture.config;
	perfetto_args[arg_count++] = "-o";
	perfetto_args[arg_count++] = system_fd >= 0 ? "-" : capture.system_trace;
	perfetto_args[arg_count] = NULL;

	if (prepare_network && clock_gettime(CLOCK_BOOTTIME, &launched)) {
		err = -errno;
		goto fail;
	}
	capture.perfetto_pid = fork_perfetto();
	if (capture.perfetto_pid < 0) {
		err = -errno;
		goto fail;
	}
	if (!capture.perfetto_pid) {
		if (notify_ready) {
			close(ready_pipe[0]);
			if (fcntl(ready_pipe[1], F_SETFD, 0) < 0)
				_exit(126);
		}
		if (config_fd >= 0) {
			if (dup2(config_fd, STDIN_FILENO) < 0 ||
			    dup2(system_fd, STDOUT_FILENO) < 0 ||
			    fcntl(STDIN_FILENO, F_SETFD, 0) < 0 ||
			    fcntl(STDOUT_FILENO, F_SETFD, 0) < 0)
				_exit(126);
		}
		execv("/system/bin/perfetto", perfetto_args);
		execvp("perfetto", perfetto_args);
		_exit(127);
	}
	if (config_fd >= 0) {
		close(config_fd);
		config_fd = -1;
	}
	if (system_fd >= 0) {
		close(system_fd);
		system_fd = -1;
	}
	/* Perfetto creates its own trace on Android; shell cannot create files
	 * in PERFETTO_TRACE_DIR on an unrooted device.
	 */
	capture.system_created = true;
	capture.started = true;
	if (notify_ready) {
		close(ready_pipe[1]);
		ready_pipe[1] = -1;
	}
	if (prepare_network) {
		long long elapsed_ms;

		err = prepare_network();
		if (err)
			goto fail;
		prepare_network = NULL; /* The BPF setup runs exactly once. */
		if (clock_gettime(CLOCK_BOOTTIME, &now)) {
			err = -errno;
			goto fail;
		}
		elapsed_ms = (long long)(now.tv_sec - launched.tv_sec) * 1000 +
			     (now.tv_nsec - launched.tv_nsec) / 1000000;
		/* Keep the original bounded duration plus its full readiness
		 * allowance available even when the verifier ran unusually long.
		 * Replace only the pre-capture system trace, before network output
		 * has been opened. Ring captures have no Perfetto time limit.
		 */
		if (!ring_buffer && elapsed_ms >= PERFETTO_READY_TIMEOUT_MS) {
			if (notify_ready) {
				err = wait_perfetto_ready(ready_pipe[0], 0);
				if (err)
					goto fail;
				close(ready_pipe[0]);
				ready_pipe[0] = -1;
			}
			err = stop_perfetto(&status);
			if (err)
				goto fail;
			capture.started = false;
			if (!WIFEXITED(status) || WEXITSTATUS(status)) {
				err = -ECHILD;
				goto fail;
			}
			if (unlink(capture.system_trace)) {
				err = -errno;
				goto fail;
			}
			capture.system_created = false;
			capture.child_reaped = false;
			capture.stop_requested = false;
			pr_info("restarting system Perfetto after slow BPF startup to preserve the full capture window\n");
			goto launch;
		}
		ready_timeout_ms = elapsed_ms < PERFETTO_READY_TIMEOUT_MS ?
				   PERFETTO_READY_TIMEOUT_MS - (int)elapsed_ms : 0;
	}
	if (*stop) {
		err = -EINTR;
		goto fail;
	}
	if (notify_ready) {
		err = wait_perfetto_ready(ready_pipe[0], ready_timeout_ms);
		close(ready_pipe[0]);
		ready_pipe[0] = -1;
		if (err) {
			pr_err("Perfetto did not acknowledge data-source readiness\n");
			goto fail;
		}
	} else {
		/* Keep Perfetto in the foreground so stop/reap and exit checks work
		 * on older versions too. A live process is not a readiness ACK.
		 */
		err = wait_child(capture.perfetto_pid, 200, &status);
		if (!err) {
			capture.started = false;
			err = -ECHILD;
		}
		if (err != -ETIMEDOUT)
			goto fail;
		pr_warn("Perfetto has no --notify-fd; capturing without data-source readiness confirmation (duration starts after launch)\n");
	}
	err = waitpid(capture.perfetto_pid, &status, WNOHANG);
	if (err == capture.perfetto_pid) {
		capture.started = false;
		err = -ECHILD;
		goto fail;
	}
	if (err < 0) {
		err = -errno;
		goto fail;
	}
	capture.startup_complete = true;
	if (ring_buffer)
		pr_info("system Perfetto %s ring capture started (pid %d, trailing %u seconds; press Ctrl+C to save)\n",
			profile_name, capture.perfetto_pid, duration_s);
	else
		pr_info("system Perfetto %s capture started (pid %d)\n",
			profile_name, capture.perfetto_pid);
	return 0;

fail:
	if (ready_pipe[0] >= 0)
		close(ready_pipe[0]);
	if (ready_pipe[1] >= 0)
		close(ready_pipe[1]);
	if (config_fd >= 0)
		close(config_fd);
	if (system_fd >= 0)
		close(system_fd);
	trace_capture_abort();
	pr_err("failed to start trace capture: %s\n", strerror(-err));
	return err;
}

int trace_capture_wait_system(volatile sig_atomic_t *stop)
{
	struct timespec start, now;
	int err;

	if (!capture.started || !capture.system_only)
		return -EINVAL;
	if (clock_gettime(CLOCK_MONOTONIC, &start)) {
		err = -errno;
		goto fail;
	}
	while (!*stop) {
		pid_t result = waitpid(capture.perfetto_pid, &capture.child_status,
				       WNOHANG);

		if (result == capture.perfetto_pid) {
			capture.child_reaped = true;
			break;
		}
		if (result < 0 && errno != EINTR) {
			err = -errno;
			goto fail;
		}
		if (clock_gettime(CLOCK_MONOTONIC, &now)) {
			err = -errno;
			goto fail;
		}
		if (!capture.ring_buffer &&
		    (double)(now.tv_sec - start.tv_sec) +
		    (now.tv_nsec - start.tv_nsec) / 1e9 >= capture.window_s)
			break;
		usleep(50000);
	}
	if (!capture.child_reaped)
		trace_capture_stop();
	return trace_capture_finish();
fail:
	pr_err("system Perfetto wait failed: %s\n", strerror(-err));
	trace_capture_abort();
	return err;
}

const char *trace_capture_network_path(void)
{
	return capture.network_trace[0] ? capture.network_trace : NULL;
}

void trace_capture_stop(void)
{
	if (!capture.started || capture.stop_requested)
		return;
	if (capture.ring_buffer) {
		struct timespec boottime, monotonic;
		if (!clock_gettime(CLOCK_BOOTTIME, &boottime) &&
		    !clock_gettime(CLOCK_MONOTONIC, &monotonic)) {
			capture.stop_boottime_ns = (u64)boottime.tv_sec * 1000000000ULL + boottime.tv_nsec;
			capture.stop_monotonic_ns = (u64)monotonic.tv_sec * 1000000000ULL + monotonic.tv_nsec;
		}
	}
	if (kill(capture.perfetto_pid, SIGTERM) && errno != ESRCH)
		pr_warn("failed to request system Perfetto stop: %s\n",
			strerror(errno));
	capture.stop_requested = true;
}

int trace_capture_finish(void)
{
	u64 boottime_cutoff_ns = 0, monotonic_cutoff_ns = 0;
	int status = 0, err;

	if (!capture.started)
		return -EINVAL;
	if (capture.child_reaped) {
		status = capture.child_status;
		err = 0;
	} else {
		err = capture.stop_requested ? -ETIMEDOUT :
			wait_child(capture.perfetto_pid, 250, &status);
		if (err == -ETIMEDOUT)
			err = stop_perfetto(&status);
	}
	capture.started = false;
	if (err) {
		pr_err("system Perfetto did not stop cleanly: %s\n", strerror(-err));
		goto out;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		err = -ECHILD;
		pr_err("system Perfetto exited unsuccessfully (status %d)\n", status);
		goto out;
	}
	if (capture.ring_buffer) {
		struct timespec boottime, monotonic;
		u64 window_ns = (u64)capture.window_s * 1000000000ULL;

		boottime_cutoff_ns = capture.stop_boottime_ns;
		monotonic_cutoff_ns = capture.stop_monotonic_ns;
		if (!boottime_cutoff_ns || !monotonic_cutoff_ns) {
			if (clock_gettime(CLOCK_BOOTTIME, &boottime) ||
			    clock_gettime(CLOCK_MONOTONIC, &monotonic)) {
				err = -errno;
				pr_err("failed to read ring-buffer cutoff clock: %s\n",
				       strerror(-err));
				goto out;
			}
			boottime_cutoff_ns = (u64)boottime.tv_sec * 1000000000ULL +
				boottime.tv_nsec;
			monotonic_cutoff_ns = (u64)monotonic.tv_sec * 1000000000ULL +
				monotonic.tv_nsec;
		}
		if (boottime_cutoff_ns > window_ns)
			boottime_cutoff_ns -= window_ns;
		else
			boottime_cutoff_ns = 0;
		if (monotonic_cutoff_ns > window_ns)
			monotonic_cutoff_ns -= window_ns;
		else
			monotonic_cutoff_ns = 0;
	}
	err = file_nonempty(capture.system_trace);
	if (err) {
		pr_err("system Perfetto trace is missing or empty: %s (%s)\n",
		       capture.system_trace, strerror(-err));
		goto out;
	}
	if (!capture.system_only) {
		err = file_nonempty(capture.network_trace);
		if (err) {
			pr_err("Anettrace Perfetto trace is missing or empty\n");
			goto out;
		}
	}
	err = merge_traces(boottime_cutoff_ns, monotonic_cutoff_ns);
	if (err) {
		pr_err("failed to create trace %s: %s\n",
		       capture.output, strerror(-err));
		goto out;
	}
	pr_info("%s trace: %s\n", capture.system_only ? "system" : "combined",
		capture.output);

out:
	oplus_sched_assist_restore();
	cleanup_temporary(err != 0);
	return err;
}

void trace_capture_abort(void)
{
	int status;

	if (capture.started && !capture.child_reaped) {
		stop_perfetto(&status);
		capture.started = false;
	}
	oplus_sched_assist_restore();
	cleanup_temporary(true);
}
