#!/usr/bin/env python3
"""Compare Android Anettrace startup on explicitly selected kernel/device pairs."""

import argparse
from collections import Counter
import csv
import json
from pathlib import Path
import re
import shlex
from statistics import median
import subprocess
import sys
import threading
import time
import uuid

if __package__:
    from . import capture_android_trace as capture
else:
    import capture_android_trace as capture


KERNELS = ("5.10", "5.15", "6.6")
STAGE = re.compile(r"trace startup: stage=(\w+) elapsed_ms=([\d.]+)")
PROBE = re.compile(r"(kprobe(?:/kretprobe)?|tracepoint): (\S+), prog: (\S+), status: (0x[\da-fA-F]+)")
PAIRS = {
    "prepare_to_ready": ("prepare_begin", "ready"),
    "attach": ("load_end", "attach_end"),
    "ready_to_first_sample": ("ready", "first_sample"),
}


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def capture_evidence(log):
    stages = {name: float(value) for name, value in STAGE.findall(log)}
    pairs = dict(PAIRS)
    for name in stages:
        if name.endswith("_begin"):
            base = name.removesuffix("_begin")
            pairs[base] = (name, base + "_end")
    warnings = [line for line in log.splitlines()
                if re.search(r'coverage degraded|capture lost \d+|lost \d+ events|'
                             r'failed to .*attach|unavailable|not found, skipped', line, re.I)]
    return {
        "device_elapsed_ms": stages,
        "device_duration_ms": {key: round(stages[end] - stages[start], 3)
                               for key, (start, end) in pairs.items()
                               if start in stages and end in stages},
        "selected_probes": sorted({" ".join(probe) for probe in PROBE.findall(log)}),
        "coverage_and_loss_messages": warnings,
    }


def parse_strace(lines):
    """Decode completed calls; retain PID and raw output for undecoded kernel fields."""
    pending = {}
    calls = []
    for line in lines:
        match = re.match(r'\s*(?:(?:\[pid\s+(\d+)\]|(\d+))\s+)?(\d+\.\d+)\s+(.*)', line)
        if not match:
            continue
        pid = match[1] or match[2]
        stamp, body = match[3], match[4]
        if body.endswith("<unfinished ...>"):
            pending[pid] = (stamp, body.removesuffix("<unfinished ...>"))
            continue
        resumed = re.match(r'<\.\.\. (\w+) resumed>(.*)', body)
        if resumed:
            if pid not in pending:
                continue
            stamp, prefix = pending.pop(pid)
            body = prefix + resumed[2]
        call = re.match(r'(bpf|perf_event_open|ioctl)\((.*)\)\s+=\s+(.*?)\s+<(\d+\.\d+)>$', body)
        if not call:
            continue
        syscall, args, result, elapsed = call.groups()
        op = syscall
        if syscall == "bpf":
            op = args.partition(",")[0]
        elif syscall == "ioctl":
            request = re.search(r", (PERF_EVENT_IOC_\w+)", args)
            if request:
                op = request[1]
        name = re.search(r'\b(?:prog_name|map_name)="([^"]+)"', args)
        insns = re.search(r'\binsn_cnt=(\d+)', args)
        calls.append({"pid": int(pid) if pid else None, "start_epoch_s": stamp,
                      "operation": op, "object_name": name[1] if name else None,
                      "insn_cnt": int(insns[1]) if insns else None,
                      "elapsed_us": round(float(elapsed) * 1e6), "result": result})
    return calls


def verifier_programs(log):
    programs = []
    for block in re.split(r"(?m)^verifier stats: program=", log)[1:]:
        name, _, tail = block.partition(" ")
        fields = {k: int(v) for k, v in re.findall(
            r"\b(insns_cnt|jited_prog_len|max_states_per_insn|total_states|peak_states)[= ](\d+)", tail)}
        for key, pattern in (("verification_us", r"verification time (\d+) usec"),
                             ("processed_insns", r"processed (\d+) insns")):
            if match := re.search(pattern, tail):
                fields[key] = int(match[1])
        programs.append({"program": name, **fields})
    return sorted(programs, key=lambda program: -program.get("verification_us", -1))


def run_order(rounds, diagnose, verifier_stats=False, warmups=0):
    for mode, count in (("warmup", warmups), ("normal", rounds)):
        for idx in range(count):
            for variant in (("baseline", "candidate") if idx % 2 == 0 else ("candidate", "baseline")):
                yield idx + 1, variant, mode
    if diagnose:
        for variant in ("baseline", "candidate"):
            yield 1, variant, "strace"
    if verifier_stats:
        yield 1, "candidate", "verifier"


class Adb(capture.Adb):
    def run(self, *args, check=True):
        return subprocess.run([*self.base, *args], check=check, capture_output=True,
                              text=True, errors="replace", timeout=120)


def measure(adb, script, work, binary, pidfile, output, timeout):
    # Read continuously: a full logging pipe would change BPF load timing.
    ready = threading.Event()
    host_ready = []
    command = [*adb.base, "shell", capture.wrap_device_shell(script, adb.root_command)]
    with (output / "capture.log").open("wb") as log:
        started = time.monotonic()
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

        def read_log():
            with process.stdout:
                for line in process.stdout:
                    log.write(line)
                    if capture.ANETTRACE_READY_MARKER.encode() in line and not host_ready:
                        host_ready.append(round((time.monotonic() - started) * 1000, 3))
                        ready.set()
            ready.set()  # Wake the controller if startup failed.

        reader = threading.Thread(target=read_log, daemon=True)
        reader.start()
        try:
            if not ready.wait(timeout) or not host_ready:
                raise RuntimeError("capture did not reach 'begin trace...'; see capture.log")
            if process.poll() is not None:
                raise RuntimeError("capture exited before the loopback workload started")
            result = adb.shell(work, check=False)
            (output / "workload.log").write_text(result.stdout + result.stderr, encoding="utf-8")
            if result.returncode or not all(
                    f"complete protocol={proto} rounds=2 verified=true" in result.stdout
                    for proto in ("tcp", "udp")):
                raise RuntimeError("TCP/UDP loopback workload failed; see workload.log")
            if process.poll() is not None:
                raise RuntimeError("capture exited before workload completion was confirmed")
            rc = process.wait(timeout=timeout)
            if rc:
                raise RuntimeError(f"capture exited with status {rc}; see capture.log")
        finally:
            try:
                if process.poll() is None:
                    pid = adb.shell(f"cat {pidfile}", check=False).stdout.strip()
                    if re.fullmatch(r"[1-9]\d*", pid):
                        trace = capture.RemoteProcess("capture", int(pid), "", binary)
                        if not capture.stop_remote(adb, trace, "INT", timeout_s=5):
                            raise RuntimeError(f"could not stop remote capture {pid}")
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait()
                reader.join()
    return host_ready[0]


def trace_evidence(processor, output, family="ipv4"):
    # Match the workload's private loopback port pair, independent of other traffic.
    workload = (output / "workload.log").read_text()
    ports = re.findall(r"flow protocol=(tcp|udp) .*? local_port=(\d+) remote=(\S+) remote_port=(\d+)", workload)
    loopback = "::1" if family == "ipv6" else "127.0.0.1"
    if (len(ports) != 2 or {p[0] for p in ports} != {"tcp", "udp"}
            or any(address != loopback for _, _, address, _ in ports)):
        raise RuntimeError("missing workload flow endpoints in workload.log")
    fields = [
        "(SELECT count(*) FROM slice WHERE category='anettrace.metadata' AND name='trace_end') AS trace_ends",
        "(SELECT max(CAST(extract_arg(arg_set_id,'debug.lost_events') AS INT)) FROM slice "
        "WHERE category='anettrace.metadata' AND name='trace_end') AS lost_events",
        "(SELECT max(CAST(extract_arg(arg_set_id,'debug.lost_events') AS INT)) FROM slice "
        "WHERE category='anettrace.metadata' AND name='capture_queue') AS queue_lost_events",
        "(SELECT count(*) FROM slice WHERE category='anettrace.metadata' AND name='probe_status') AS probe_status_events",
    ]
    for proto, local, _, remote in ports:
        fields.append("(SELECT count(*) FROM slice WHERE category='anettrace.flow' "
                      f"AND extract_arg(arg_set_id,'debug.protocol')='{proto}' "
                      f"AND extract_arg(arg_set_id,'debug.remote_addr')='{loopback}' "
                      f"AND CAST(extract_arg(arg_set_id,'debug.local_port') AS INT)={local} "
                      f"AND CAST(extract_arg(arg_set_id,'debug.remote_port') AS INT)={remote}) AS {proto}_flows")
    query = output / "coverage.sql"
    query.write_text("SELECT\n  " + ",\n  ".join(fields) + ";\n", encoding="utf-8")
    result = subprocess.run([str(processor), "--query-file", str(query),
                             str(output / "capture.pftrace")], capture_output=True, text=True,
                            check=True, timeout=120)
    rows = list(csv.DictReader(result.stdout.splitlines()))
    if len(rows) != 1 or set(rows[0]) != {"trace_ends", "lost_events", "queue_lost_events", "probe_status_events",
                                         "tcp_flows", "udp_flows"}:
        raise RuntimeError("unexpected trace processor response")
    return {key: int(value) if value and value.isdigit() else None for key, value in rows[0].items()}


def run_one(adb, remote, output, variant, mode, duration, family, processor, strace):
    output.mkdir()
    binary = f"{remote}/{variant}"
    # Name each trace separately so a failed run cannot pull stale evidence.
    prefix = f"{remote}/{output.name}"
    trace, pidfile, syscalls = prefix + ".pftrace", prefix + ".pid", prefix + ".strace"
    command = [binary, "--capture-trace", "--duration", str(duration), "--output", trace,
               "--force", "--debug"]
    if mode == "verifier":
        command.append("--verifier-stats")
    inner = f"echo $$ > {pidfile}; exec {shlex.join(command)}"
    cmd = ["sh", "-c", inner]
    if mode == "strace":
        cmd = [strace, "-f", "-T", "-ttt", "-s", "80", "-e", "trace=bpf,perf_event_open,ioctl",
               "-o", syscalls, *cmd]
    timeout = duration + 90
    # Device-side limit survives a disconnected host, including during startup.
    script = shlex.join(["toybox", "timeout", "-k", "5", "-s", "INT", str(timeout), *cmd])
    work = ["toybox", "timeout", "10", f"{remote}/workload", "--start-delay-ms", "0",
            "--rounds", "2", "--chunks", "3", "--bytes", "128",
            "--delay-ms", "5", "--interval-ms", "0"]
    if family == "ipv6":
        work.extend(("--family", "ipv6"))
    try:
        host_ready = measure(adb, script, shlex.join(work), binary, pidfile, output, timeout + 10)
    finally:
        for source, name in [(trace, "capture.pftrace"), (syscalls, "strace.log")]:
            if adb.shell(f"test -s {source}", check=False).returncode == 0:
                adb.pull(source, output / name)
    if not (output / "capture.pftrace").is_file() or not (output / "capture.pftrace").stat().st_size:
        raise RuntimeError("capture exited without producing a nonempty trace")
    log = (output / "capture.log").read_text(errors="replace")
    result = capture_evidence(log)
    result.update(host_ready_ms=host_ready, workload_verified=["tcp", "udp"])
    if processor:
        result["trace_evidence"] = trace_evidence(processor, output, family)
    if mode == "verifier":
        programs = verifier_programs(log)
        if not programs:
            raise RuntimeError("no per-program verifier records; see capture.log")
        write_json(output / "verifier.json", programs)
    if mode == "strace":
        with (output / "strace.log").open(errors="replace") as log:
            calls = parse_strace(log)
        write_json(output / "syscalls.json", calls)
        if not any(c["operation"] == "BPF_PROG_LOAD" for c in calls):
            raise RuntimeError("strace produced no decodable BPF_PROG_LOAD timings")
        totals = Counter()
        for call in calls:
            totals[call["operation"]] += call["elapsed_us"]
        result["whole_capture_syscall_total_us"] = dict(totals)
    return result


def summarize(runs):
    summary = {}
    for variant in ("baseline", "candidate"):
        samples = [r for r in runs if r["variant"] == variant and r["mode"] == "normal"
                   and r.get("status") == "ok"]
        if samples:
            devices = [run["device_duration_ms"] for run in samples]
            summary[variant] = {
                "normal_runs": len(samples),
                "median_host_ready_ms": median(run["host_ready_ms"] for run in samples),
                "median_device_duration_ms": {k: median(d[k] for d in devices)
                                              for k in sorted(set.intersection(*(set(d) for d in devices)))},
            }
            ready_times = [r["device_elapsed_ms"].get("ready") for r in samples]
            if all(value is not None for value in ready_times):
                summary[variant]["median_device_ready_ms"] = median(ready_times)
    for idx in sorted({run["round"] for run in runs if run["mode"] == "normal"}):
        pair = {r["variant"]: r for r in runs if r["round"] == idx and r["mode"] == "normal"
                and r.get("status") == "ok"}
        if len(pair) == 2:
            baseline = set(pair["baseline"]["selected_probes"])
            candidate = set(pair["candidate"]["selected_probes"])
            summary.setdefault("selected_probe_comparisons", []).append({
                "round": idx, "evidence_available": bool(baseline and candidate),
                "missing_from_candidate": sorted(baseline - candidate),
                "new_in_candidate": sorted(candidate - baseline),
                "new_warnings": sorted(set(pair["candidate"].get("coverage_and_loss_messages", []))
                                       - set(pair["baseline"].get("coverage_and_loss_messages", []))),
            })
    return summary


def benchmark_device(args, family, serial, output, artifacts):
    # Use Adb's staged push/pull even with adbd root. The sync service never
    # has to access our private run directory or read root-owned capture files.
    adb = Adb(args.adb, serial, args.root_command or "sh -c")
    kernel = adb.shell("uname -r").stdout.strip()
    if not re.match(re.escape(family) + r"(?:[.\-+]|$)", kernel):
        raise RuntimeError(f"expected {family} kernel on {serial}, found {kernel!r}")
    if adb.shell("id -u").stdout.strip() != "0":
        raise RuntimeError("root shell required; supply --root-command 'su -c' if needed")
    remote = f"{capture.REMOTE_ROOT}/anettrace-benchmark-{uuid.uuid4().hex}"
    device = {"kernel": kernel, "serial": serial, "model": adb.shell("getprop ro.product.model").stdout.strip(),
              "binaries": {}, "runs": []}
    manifest = output / "device.json"
    write_json(manifest, device)
    adb.shell(f"mkdir -m 0700 {remote}")
    try:
        for name, (path, checksum) in artifacts.items():
            dest = f"{remote}/{name}"
            adb.push(path, dest)
            adb.shell(f"chmod 0700 {dest}")
            reported = adb.shell(f"toybox sha256sum {dest}").stdout.split()
            if not reported or reported[0] != checksum:
                raise RuntimeError(f"device SHA-256 mismatch for {name}")
            device["binaries"][name] = {"sha256": checksum}
            if name != "workload":
                device["binaries"][name]["version"] = adb.shell(f"{dest} --version").stdout.strip()
        for index, variant, mode in run_order(args.rounds, args.strace, args.verifier_stats, args.warmups):
            run_output = output / f"{mode}-{index:02d}-{variant}"
            entry = {"mode": mode, "round": index, "variant": variant, "artifacts": run_output.name}
            device["runs"].append(entry)
            try:
                entry.update(run_one(adb, remote, run_output, variant, mode, args.duration,
                                     args.family, args.trace_processor, args.strace))
                entry["status"] = "ok"
                if args.trace_processor:
                    evidence = entry["trace_evidence"]
                    if (evidence["trace_ends"] != 1 or evidence["lost_events"] != 0
                            or evidence["queue_lost_events"] != 0
                            or not evidence["tcp_flows"] or not evidence["udp_flows"]):
                        entry.update(status="invalid", error="incomplete or lossy workload trace")
            except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
                entry.update(status="error", error=str(exc))
                raise
            finally:
                device["summary"] = summarize(device["runs"])
                write_json(manifest, device)
        if any(run["status"] != "ok" for run in device["runs"]):
            raise RuntimeError("trace validation failed; see device.json")
        if any(pair["missing_from_candidate"] or pair["new_warnings"]
               for pair in device["summary"].get("selected_probe_comparisons", [])):
            raise RuntimeError("candidate probe coverage changed; see device.json")
    finally:
        adb.shell(f"rm -rf {remote}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device", action="append", required=True, metavar="KERNEL=SERIAL",
                        help="repeat for any of 5.10, 5.15, 6.6; validate each with uname -r")
    for name in ("baseline", "candidate", "workload"):
        parser.add_argument("--" + name, required=True, type=Path,
                            help="local arm64 executable" if name != "workload" else
                            "local anettrace-socket-chain-workload executable")
    parser.add_argument("--rounds", type=int, default=5, help="normal A/B pairs per device")
    parser.add_argument("--warmups", type=int, default=0, help="unmeasured A/B pairs before normal runs")
    parser.add_argument("--duration", type=int, default=5, help="capture seconds after ready")
    parser.add_argument("--family", choices=("ipv4", "ipv6"), default="ipv4",
                        help="loopback workload address family; ipv6 requires a --family-aware workload")
    parser.add_argument("--strace", nargs="?", const="strace", metavar="DEVICE_PATH",
                        help="add one diagnostic pair using strace on the device")
    parser.add_argument("--verifier-stats", action="store_true", help="add a separate candidate verifier log run")
    parser.add_argument("--trace-processor", type=Path, help="host Trace Processor for loss and TCP/UDP flow counts")
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--root-command", help="device privilege wrapper, e.g. 'su -c'")
    parser.add_argument("--out", required=True, type=Path, help="new or empty evidence directory")
    args = parser.parse_args(argv)
    if args.warmups < 0 or args.rounds < 0 or args.duration < 2:
        parser.error("round counts must be nonnegative and capture duration at least two seconds")
    if not (args.rounds or args.strace or args.verifier_stats):
        parser.error("request at least one normal or diagnostic run")
    devices = []
    for arg in args.device:
        family, sep, serial = arg.partition("=")
        if family not in KERNELS or not sep or not serial or serial in {s for _, s in devices}:
            parser.error(f"invalid or duplicate device: {arg}")
        devices.append((family, serial))
    for name in ("baseline", "candidate", "workload"):
        if not getattr(args, name).is_file():
            parser.error(f"missing {name}: {getattr(args, name)}")
    args.out.mkdir(parents=True, exist_ok=True, mode=0o700)
    if any(args.out.iterdir()):
        parser.error("output directory must be empty")
    artifacts = {}
    for name in ("baseline", "candidate", "workload"):
        path = getattr(args, name)
        artifacts[name] = (path, capture.sha256_file(path))
    report = {"rounds": args.rounds, "warmups": args.warmups, "duration_s": args.duration, "workload_family": args.family,
              "sha256": {k: value[1] for k, value in artifacts.items()}, "devices": []}
    for index, (family, serial) in enumerate(devices, start=1):
        output = args.out / f"{index:02d}-linux-{family}"
        output.mkdir()
        entry = {"expected_kernel": family, "serial": serial, "artifacts": output.name}
        report["devices"].append(entry)
        try:
            benchmark_device(args, family, serial, output, artifacts)
            entry["status"] = "ok"
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            entry.update(status="error", error=str(exc))
            print(f"{serial}: {exc}", file=sys.stderr)
        finally:
            write_json(args.out / "summary.json", report)
    return int(any(d.get("status") != "ok" for d in report["devices"]))


if __name__ == "__main__":
    sys.exit(main())
