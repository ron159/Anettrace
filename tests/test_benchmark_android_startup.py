import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools import benchmark_android_startup as bench


class StartupBenchmarkTests(unittest.TestCase):
    def test_verifier_ranking_keeps_missing_kernel_statistics_unknown(self):
        rows = bench.verifier_programs(
            "verifier stats: program=b insns_cnt=12\nkernel verifier statistics unavailable\n"
            "verifier stats: program=a insns_cnt=24 jited_prog_len=32\n"
            "verification time 17 usec\nprocessed 180 insns (limit 1000000) "
            "max_states_per_insn 2 total_states 9 peak_states 4 mark_read 5\n")
        self.assertEqual(rows, [
            {"program": "a", "insns_cnt": 24, "jited_prog_len": 32, "verification_us": 17,
             "processed_insns": 180, "max_states_per_insn": 2, "total_states": 9, "peak_states": 4},
            {"program": "b", "insns_cnt": 12}])

    def test_strace_names_and_durations_include_failed_and_resumed_calls(self):
        calls = bench.parse_strace([
            '744 1700000000.000001 bpf(BPF_MAP_CREATE, {map_name="events"}, 72) = 4 <0.000290>',
            '744 1700000000.000002 bpf(BPF_PROG_LOAD, {prog_name="tcp"}, 148 <unfinished ...>',
            '[pid 99] 1700000000.000003 ioctl(7, FIONREAD, [0]) = 0 <0.000002>',
            '744 1700000000.000004 <... bpf resumed>) = -1 EINVAL (Invalid argument) <0.025000>',
            '1700000001.000000 perf_event_open({}, -1, 0, -1, 0) = 7 <0.000100>',
        ])
        self.assertEqual([c["elapsed_us"] for c in calls], [290, 2, 25000, 100])
        self.assertEqual([c["object_name"] for c in calls], ["events", None, "tcp", None])
        self.assertEqual((calls[2]["operation"], calls[2]["pid"], calls[2]["start_epoch_s"]),
                         ("BPF_PROG_LOAD", 744, "1700000000.000002"))
        self.assertIn("EINVAL", calls[2]["result"])

    def test_ab_ba_and_diagnostics_stay_out_of_normal_samples(self):
        plan = list(bench.run_order(2, True, True))
        self.assertEqual(plan, [(1, "baseline", "normal"), (1, "candidate", "normal"),
                                (2, "candidate", "normal"), (2, "baseline", "normal"),
                                (1, "baseline", "strace"), (1, "candidate", "strace"),
                                (1, "candidate", "verifier")])
        records = [{"round": i, "variant": v, "mode": m, "status": "ok",
                    "host_ready_ms": i * (100 if m == "normal" else 9000),
                    "selected_probes": ["both"] + (["moved"] if v == "baseline" else []),
                    "device_elapsed_ms": {"ready": 75}, "device_duration_ms": {"load": 25}}
                   for i, v, m in plan]
        summary = bench.summarize(records)
        self.assertEqual(summary["candidate"]["median_host_ready_ms"], 150)
        self.assertEqual(summary["candidate"]["normal_runs"], 2)
        self.assertEqual(summary["candidate"]["median_device_ready_ms"], 75)
        self.assertEqual(summary["selected_probe_comparisons"][1]["missing_from_candidate"], ["moved"])

    def test_stages_with_older_or_newer_logs(self):
        result = bench.capture_evidence(
            "trace startup: stage=prepare_begin elapsed_ms=0.001\n"
            "trace startup: stage=load_begin elapsed_ms=10.000\n"
            "trace startup: stage=skel_open_begin elapsed_ms=11.100\n"
            "trace startup: stage=skel_open_end elapsed_ms=12.300\n"
            "trace startup: stage=load_end elapsed_ms=25.000\n"
            "trace startup: stage=attach_end elapsed_ms=27.000\n"
            "trace startup: stage=ready elapsed_ms=30.001\n"
            "  kprobe/kretprobe: tcp_sendmsg, prog: __trace_tcp, status: 0x1\n"
            "WARN: capture lost 123 events (5 in export queue)\n")
        self.assertEqual(result["device_duration_ms"], {
            "load": 15.0, "attach": 2.0, "skel_open": 1.2, "prepare_to_ready": 30.0})
        self.assertEqual(result["selected_probes"], ["kprobe/kretprobe tcp_sendmsg __trace_tcp 0x1"])
        self.assertIn("123 events", result["coverage_and_loss_messages"][0])
        self.assertFalse(bench.capture_evidence("begin trace...")["device_elapsed_ms"])

    def test_ipv6_workload_trace_queries(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            output.joinpath("workload.log").write_text("\n".join(
                f"flow protocol={proto} pid=100 local_port=5000 remote=::1 remote_port=5001"
                for proto in ("tcp", "udp")))
            result = subprocess.CompletedProcess([], 0, "trace_ends,lost_events,queue_lost_events,probe_status_events,tcp_flows,udp_flows\n1,0,0,0,1,1\n", "")
            with patch.object(subprocess, "run", return_value=result):
                self.assertEqual(bench.trace_evidence("tp", output, "ipv6")["udp_flows"], 1)
            self.assertIn("debug.remote_addr')='::1'", output.joinpath("coverage.sql").read_text())
            with self.assertRaisesRegex(RuntimeError, "endpoints"):
                bench.trace_evidence("tp", output, "ipv4")

    def test_device_trial_and_kernel_mismatch_with_mock_adb(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            # Only the streamed foreground command uses Popen; keep real pipe timing.
            fake = root / "adb.py"
            fake.write_text("import time\nprint('begin trace...', flush=True)\ntime.sleep(0.15)\n")
            binary = root / "binary"
            binary.write_bytes(b"static fixture")
            checksum = bench.capture.sha256_file(binary)
            actions = []

            class MockAdb:
                def __init__(self, executable, serial, root_command):
                    self.base = [sys.executable, str(fake)]
                    self.serial = serial
                    self.root_command = root_command

                def shell(self, script, check=True):
                    actions.append((self.serial, script))
                    rc, msg = 0, ""
                    if script == "uname -r":
                        msg = "6.6.118-android15-8"
                    elif script == "id -u":
                        msg = "0"
                    elif "sha256sum" in script:
                        msg = checksum + "  remote"
                    elif "/workload --start-delay" in script:
                        msg = "complete protocol=tcp rounds=2 verified=true\ncomplete protocol=udp rounds=2 verified=true"
                    elif script.startswith("test -s") and script.endswith(".strace"):
                        rc = 1
                    return subprocess.CompletedProcess([], rc, msg, "")

                def push(self, source, dest):
                    actions.append((self.serial, "push " + dest))

                def pull(self, source, dest):
                    dest.write_bytes(b"synthetic trace")

            out = root / "results"
            argv = ["--out", str(out), "--rounds", "1", "--baseline", str(binary),
                    "--candidate", str(binary), "--workload", str(binary),
                    "--device", "5.10=wrong-device", "--device", "6.6=right-device"]
            with patch.object(bench, "Adb", MockAdb):
                self.assertEqual(bench.main(argv), 1)
            report = json.loads((out / "summary.json").read_text())
            self.assertEqual([d["status"] for d in report["devices"]], ["error", "ok"])
            self.assertEqual([cmd for device, cmd in actions if device == "wrong-device"], ["uname -r"])
            device_out = out / report["devices"][1]["artifacts"]
            device = json.loads((device_out / "device.json").read_text())
            self.assertEqual(device["binaries"]["baseline"]["sha256"], checksum)
            self.assertEqual(device["runs"][0]["workload_verified"], ["tcp", "udp"])
            self.assertGreater(device["runs"][0]["host_ready_ms"], 0)
            for entry in device["runs"]:
                trial = device_out / entry["artifacts"]
                self.assertEqual((trial / "capture.log").read_text(), "begin trace...\n")
                self.assertGreater((trial / "capture.pftrace").stat().st_size, 0)
            self.assertTrue(any(cmd.startswith("rm -rf /data/local/tmp/anettrace-benchmark-")
                                for _, cmd in actions))
            self.assertTrue(all("--family" not in cmd for _, cmd in actions if "/workload --" in cmd))
            actions.clear()
            argv[1] = str(root / "ipv6")
            with patch.object(bench, "Adb", MockAdb):
                self.assertEqual(bench.main([*argv[:-4], "--device", "6.6=right-device",
                                             "--family", "ipv6"]), 0)
            self.assertEqual(sum("--family ipv6" in cmd for _, cmd in actions), 2)


if __name__ == "__main__":
    unittest.main()
