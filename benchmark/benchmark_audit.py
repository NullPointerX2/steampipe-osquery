#!/usr/bin/env python3

# Standard library imports used for:
# - running external commands
# - measuring time
# - parsing JSON
# - reading system/process metadata
# - writing CSV/JSON/TXT output
# - background monitoring
import subprocess
import time
import json
import os
import platform
import shutil
import statistics
import csv
import threading
from datetime import datetime
from collections import Counter

# ============================================================
# CONFIGURATION
# ============================================================
# These constants define:
# - which commands are used for Steampipe, Powerpipe, Docker
# - where reports are stored
# - which Docker container acts as the osquery client
# - how many benchmark repetitions are executed
# - how often runtime resource usage is sampled
# - where the Powerpipe mod lives
# - which Powerpipe benchmark targets are executed
#
# The CSV/report structure follows the benchmark template, which
# includes fields like:
# Controls Checked (#), Total Execution Time [s] per Run,
# Avg Time per Control [s], P95 Time per Control [s],
# Throughput [controls/s], Accuracy [%], False Positives [%],
# False Negatives [%], Benchmark Coverage [%],
# Reproducibility over Runs [%], Repetitions (N), Notes [1].
STEAMPIPE_CMD = shutil.which("steampipe") or "steampipe"
POWERPIPE_CMD = shutil.which("powerpipe") or "powerpipe"
DOCKER_CMD = shutil.which("docker") or "docker"

OUTPUT_BASE = os.path.expanduser("~/audit_reports")
DOCKER_CONTAINER_NAME = None

REPETITIONS = 10
SAMPLE_INTERVAL = 1.0
CACHE_EXPECTED_ENABLED = False

# This must point to the Powerpipe mod directory that contains
# the usable mod.pp and benchmark definitions.
POWERPIPE_MOD_LOCATION = "/home/mit/steampipe-osquery/mods"

# These are the Powerpipe benchmark targets to execute.
POWERPIPE_TARGETS = [
    "local.benchmark.access_to_fs",
    "local.benchmark.access_to_package_mangement_system",
    "local.benchmark.get_runtime_information_about_os_components",
    "local.benchmark.get_runtime_information_about_the_operating_system_from_kernel",
    "local.benchmark.parse_file_content",
]

POWERPIPE_TIMEOUT = 1800

# Process-name matchers used by the runtime monitor.
# "server" refers to host-side benchmark/query tooling.
# "client" refers to osquery/extension-side helper processes.
PROCESS_MATCHERS_SERVER = ["powerpipe", "steampipe"]
PROCESS_MATCHERS_CLIENT = ["osqueryd", "steampipe_extension", "file_read_extension"]

# If True, Notes will mention that service-based controls may be
# problematic or not applicable in container-style environments.
CONTAINER_CONTEXT_HINT = False


# ============================================================
# BASIC HELPERS
# ============================================================
def run_cmd(cmd, timeout=180, cwd=None):
    """
    Execute a subprocess and return a structured result.

    The function never raises timeout or execution exceptions
    to the caller; instead, it returns a dict containing:
    - returncode
    - stdout
    - stderr

    cwd is especially important for Powerpipe because benchmark
    execution must happen inside the correct mod directory.
    """
    try:
        p = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=cwd
        )
        return {"returncode": p.returncode, "stdout": p.stdout, "stderr": p.stderr}
    except subprocess.TimeoutExpired:
        return {"returncode": 124, "stdout": "", "stderr": f"Timed out after {timeout}s"}
    except Exception as e:
        return {"returncode": 1, "stdout": "", "stderr": str(e)}


def safe_mean(values):
    """Return the rounded mean or 0.0 for empty input."""
    return round(statistics.mean(values), 4) if values else 0.0


def safe_median(values):
    """Return the rounded median or 0.0 for empty input."""
    return round(statistics.median(values), 4) if values else 0.0


def safe_max(values):
    """Return the rounded max or 0.0 for empty input."""
    return round(max(values), 4) if values else 0.0


def clamp_pct(v):
    """Clamp a numeric value into [0, 100] and round it."""
    return round(max(0.0, min(100.0, v)), 2)


def p95(values):
    """
    Approximate the 95th percentile from a sorted value list.
    Used for timing summaries.
    """
    if not values:
        return 0.0
    vals = sorted(values)
    idx = int(round(0.95 * (len(vals) - 1)))
    return round(vals[idx], 4)


def bytes_to_mb(x):
    """Convert bytes to MB-ish units used in the report."""
    return round(x / 1024 / 1024, 2)


def values_within_tolerance(a, b, tolerance_percent):
    """
    Compare two numeric values using a percentage tolerance.

    This is used for reproducibility scoring across runs.
    """
    if a == b:
        return True
    if tolerance_percent == 0:
        return False
    if a == 0 and b == 0:
        return True
    reference = max(abs(a), abs(b), 1e-12)
    diff_percent = (abs(a - b) / reference) * 100.0
    return diff_percent <= tolerance_percent


def get_tolerance_percent():
    """
    Ask the user for the reproducibility tolerance.

    Example:
    - 0 means exact equality
    - 2 means values may vary by up to 2%
    """
    while True:
        raw = input("Enter reproducibility tolerance in % (0-100): ").strip()
        try:
            value = float(raw)
            if 0 <= value <= 100:
                return value
            print("Please enter a value between 0 and 100.")
        except ValueError:
            print("Invalid input. Please enter a number.")


# ============================================================
# SYSTEM / ENVIRONMENT DISCOVERY
# ============================================================
def get_cpu_info():
    """
    Read host CPU model and logical core count from /proc/cpuinfo.
    """
    model = "Unknown"
    logical = os.cpu_count() or 0
    try:
        with open("/proc/cpuinfo", "r") as f:
            for line in f:
                if "model name" in line:
                    model = line.split(":", 1)[1].strip()
                    break
    except Exception:
        pass
    return {"model": model, "logical": logical}


def get_mem_total_mb():
    """Read host total RAM from /proc/meminfo."""
    try:
        with open("/proc/meminfo", "r") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    return round(int(line.split()[1]) / 1024, 2)
    except Exception:
        pass
    return 0.0


def get_storage_info():
    """Get root filesystem total/used/free capacity."""
    st = shutil.disk_usage("/")
    return {
        "total_mb": bytes_to_mb(st.total),
        "used_mb": bytes_to_mb(st.used),
        "free_mb": bytes_to_mb(st.free),
    }


def get_os_kernel():
    """Return a compact host OS/kernel string."""
    return f"{platform.system()} {platform.release()}"


def get_steampipe_version():
    """Detect the installed Steampipe version string."""
    r = run_cmd([STEAMPIPE_CMD, "--version"], timeout=30)
    return (r["stdout"] or r["stderr"]).strip() or "Unknown"


def get_powerpipe_version():
    """Detect the installed Powerpipe version string."""
    r = run_cmd([POWERPIPE_CMD, "--version"], timeout=30)
    return (r["stdout"] or r["stderr"]).strip() or "Unknown"


def get_plugin_info():
    """
    Report whether the local osquery plugin binary exists,
    including file size if present.
    """
    plugin_path = os.path.expanduser("~/.steampipe/plugins/local/osquery/osquery.plugin")
    if os.path.exists(plugin_path):
        size = os.stat(plugin_path).st_size
        return f"local/osquery (local build, {size} bytes)"
    return "local/osquery (not found)"


def get_osquery_version():
    """
    Determine local bare-metal osquery version.
    Try osqueryi first, then osqueryd.
    """
    for cmd in [["osqueryi", "--version"], ["osqueryd", "--version"]]:
        r = run_cmd(cmd, timeout=30)
        text = (r["stdout"] or r["stderr"]).strip()
        if r["returncode"] == 0 and text:
            return text
    return "Unknown"


def get_network_counters():
    """
    Read cumulative host RX/TX bytes from /proc/net/dev.
    Used for total network delta during measured runs.
    """
    rx = 0
    tx = 0
    try:
        with open("/proc/net/dev", "r") as f:
            lines = f.readlines()[2:]
        for line in lines:
            if ":" not in line:
                continue
            _, data = line.split(":", 1)
            parts = data.split()
            if len(parts) >= 16:
                rx += int(parts[0])
                tx += int(parts[8])
    except Exception:
        pass
    return {"rx_bytes": rx, "tx_bytes": tx}


def get_docker_container_stats(container_name):
    """
    Query Docker one-shot stats for the target container.

    Returns CPU %, memory usage, memory limit, and PIDs.
    """
    fmt = "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.PIDs}}"
    r = run_cmd([DOCKER_CMD, "stats", "--no-stream", "--format", fmt, container_name], timeout=30)
    if r["returncode"] != 0 or not r["stdout"].strip():
        return None

    line = r["stdout"].strip().splitlines()[0]
    parts = line.split("\t")
    if len(parts) < 4:
        return None

    name, cpu_perc, mem_usage, pids = parts[:4]

    try:
        cpu_value = float(cpu_perc.strip().replace("%", ""))
    except Exception:
        cpu_value = 0.0

    def parse_mb(part):
        try:
            value = ""
            unit = ""
            for ch in part:
                if ch.isdigit() or ch == ".":
                    value += ch
                else:
                    unit += ch
            value = float(value)
            unit = unit.strip().lower()
            if unit == "gib":
                return round(value * 1024, 2)
            if unit == "mib":
                return round(value, 2)
            if unit == "kib":
                return round(value / 1024, 2)
            if unit == "b":
                return round(value / 1024 / 1024, 2)
        except Exception:
            pass
        return 0.0

    mem_part = mem_usage.split("/")[0].strip()
    limit_part = mem_usage.split("/")[1].strip() if "/" in mem_usage else "0MiB"

    return {
        "name": name,
        "cpu_pct": cpu_value,
        "mem_mb": parse_mb(mem_part),
        "mem_limit_mb": parse_mb(limit_part),
        "pids": pids
    }


def get_client_storage_info():
    return get_storage_info()


def get_client_cpu_info():
    cpu = get_cpu_info()
    return cpu["model"]


def get_client_total_ram_mb():
    return get_mem_total_mb()


# ============================================================
# RUNTIME MONITORING
# ============================================================
def read_proc_stat(pid):
    """
    Read Linux process CPU ticks and RSS from /proc/<pid>/stat.
    """
    try:
        with open(f"/proc/{pid}/stat", "r") as f:
            data = f.read().split()
        utime = int(data[13])
        stime = int(data[14])
        rss = int(data[23]) * os.sysconf("SC_PAGE_SIZE")
        return {"cpu_ticks": utime + stime, "rss_bytes": rss}
    except Exception:
        return None


def list_processes():
    """
    Enumerate Linux processes from /proc and collect lightweight
    identity info for matching server/client helper processes.
    """
    procs = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue

        cmdline = ""
        comm = ""

        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmdline = f.read().replace(b"\x00", b" ").decode(errors="ignore").strip()
        except Exception:
            pass

        try:
            with open(f"/proc/{pid}/comm", "r") as f:
                comm = f.read().strip()
        except Exception:
            pass

        procs.append({"pid": int(pid), "cmdline": cmdline, "comm": comm})
    return procs


def match_pids(matchers):
    """
    Return PIDs whose cmdline or process name matches any of the
    given matcher strings.
    """
    pids = []
    for proc in list_processes():
        text = (proc["cmdline"] + " " + proc["comm"]).lower()
        if any(m.lower() in text for m in matchers):
            pids.append(proc["pid"])
    return sorted(set(pids))


def get_total_cpu_ticks():
    """
    Read aggregate CPU ticks from /proc/stat.
    Used as denominator for rough process CPU % estimation.
    """
    try:
        with open("/proc/stat", "r") as f:
            first = f.readline().split()
        vals = list(map(int, first[1:]))
        return sum(vals)
    except Exception:
        return 0


class Monitor:
    """
    Background sampler used during the measured benchmark phase.
    Records host-side server metrics, client helper metrics,
    Docker stats, and network deltas.
    """
    def __init__(self):
        self.stop_event = threading.Event()
        self.samples = []
        self.thread = None

    def sample_once(self):
        total_ticks_1 = get_total_cpu_ticks()

        server_pids = match_pids(PROCESS_MATCHERS_SERVER)
        client_pids = match_pids(PROCESS_MATCHERS_CLIENT)

        server_stats_1 = {pid: read_proc_stat(pid) for pid in server_pids}
        client_stats_1 = {pid: read_proc_stat(pid) for pid in client_pids}
        net_1 = get_network_counters()

        time.sleep(SAMPLE_INTERVAL)

        total_ticks_2 = get_total_cpu_ticks()
        server_stats_2 = {pid: read_proc_stat(pid) for pid in server_pids}
        client_stats_2 = {pid: read_proc_stat(pid) for pid in client_pids}
        net_2 = get_network_counters()
        docker_stats_2 = get_docker_container_stats(DOCKER_CONTAINER_NAME) if DOCKER_CONTAINER_NAME else None

        delta_total = max(total_ticks_2 - total_ticks_1, 1)

        def calc_cpu_percent(stats1, stats2):
            delta = 0
            rss = 0
            for pid in stats1:
                if stats1[pid] and stats2.get(pid):
                    delta += max(stats2[pid]["cpu_ticks"] - stats1[pid]["cpu_ticks"], 0)
                    rss += stats2[pid]["rss_bytes"]
            cpu_pct = 100.0 * delta / delta_total
            return round(cpu_pct, 2), bytes_to_mb(rss)

        server_cpu, server_ram = calc_cpu_percent(server_stats_1, server_stats_2)
        client_cpu, client_ram = calc_cpu_percent(client_stats_1, client_stats_2)

        docker_cpu = docker_stats_2["cpu_pct"] if docker_stats_2 else 0.0
        docker_mem = docker_stats_2["mem_mb"] if docker_stats_2 else 0.0
        docker_mem_limit = docker_stats_2["mem_limit_mb"] if docker_stats_2 else 0.0

        self.samples.append({
            "ts": time.time(),
            "server_cpu_pct": server_cpu,
            "server_ram_mb": server_ram,
            "client_cpu_pct": client_cpu,
            "client_ram_mb": client_ram,
            "docker_cpu_pct": docker_cpu,
            "docker_mem_mb": docker_mem,
            "docker_mem_limit_mb": docker_mem_limit,
            "delta_net_rx_mb": bytes_to_mb(max(net_2["rx_bytes"] - net_1["rx_bytes"], 0)),
            "delta_net_tx_mb": bytes_to_mb(max(net_2["tx_bytes"] - net_1["tx_bytes"], 0)),
        })

    def run(self):
        while not self.stop_event.is_set():
            self.sample_once()

    def start(self):
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout=3)


# ============================================================
# POWERPIPE EXECUTION / PARSING
# ============================================================
def run_powerpipe_benchmark(target, timeout=POWERPIPE_TIMEOUT):
    cmd = [POWERPIPE_CMD, "benchmark", "run", target, "--output", "json"]
    start = time.perf_counter()
    result = run_cmd(cmd, timeout=timeout, cwd=POWERPIPE_MOD_LOCATION)
    end = time.perf_counter()

    parsed = None
    if result["stdout"].strip():
        try:
            parsed = json.loads(result["stdout"])
        except Exception:
            parsed = None

    return {
        "target": target,
        "duration_s": end - start,
        "returncode": result["returncode"],
        "stdout": result["stdout"],
        "stderr": result["stderr"],
        "parsed": parsed,
    }


def normalize_status(status):
    """
    Normalize Powerpipe result statuses into a compact stable vocabulary.
    """
    s = str(status or "").strip().lower()
    if s in ("ok", "pass", "passed"):
        return "ok"
    if s in ("alarm", "fail", "failed"):
        return "alarm"
    if s in ("error", "errored"):
        return "error"
    if s in ("skip", "skipped"):
        return "skip"
    if s in ("info",):
        return "info"
    return s or "unknown"


def extract_control_entries(parsed):
    """
    Extract per-control entries from the observed Powerpipe JSON shape.

    The provided benchmark JSON exposes controls like:
    - control_id
    - summary
    - results
    - run_error

    We derive:
    - normalized status
    - optional duration
    - run_error

    The current Powerpipe JSON examples do not expose reliable per-control
    durations, so duration_s is usually None.
    """
    entries = []

    def add_entry(control_id, status, duration_s=None, run_error=""):
        if not control_id:
            return
        entries.append({
            "id": str(control_id),
            "status": normalize_status(status),
            "duration_s": duration_s,
            "run_error": run_error or ""
        })

    def walk(obj):
        if isinstance(obj, dict):
            if "control_id" in obj:
                control_id = obj.get("control_id")
                status = None
                duration_s = None
                run_error = obj.get("run_error", "")

                # Preferred source: first result object's status
                results = obj.get("results")
                if isinstance(results, list) and results:
                    first = results[0]
                    if isinstance(first, dict):
                        status = first.get("status")

                # Fallback: infer status from per-control summary counters
                if status is None and isinstance(obj.get("summary"), dict):
                    s = obj["summary"]
                    for candidate in ("ok", "alarm", "error", "skip", "info"):
                        try:
                            if int(s.get(candidate, 0)) > 0:
                                status = candidate
                                break
                        except Exception:
                            pass

                # If there is an explicit run_error and no status yet,
                # force status=error.
                if status is None and run_error:
                    status = "error"

                add_entry(control_id, status or "unknown", duration_s, run_error)

            for v in obj.values():
                walk(v)

        elif isinstance(obj, list):
            for item in obj:
                walk(item)

    walk(parsed)

    # Deduplicate by control id while preserving first occurrence
    dedup = {}
    for e in entries:
        if e["id"] not in dedup:
            dedup[e["id"]] = e

    return list(dedup.values())


def summarize_powerpipe_result(result):
    """
    Convert raw Powerpipe output into a compact summary used by the
    benchmark runner.

    Includes:
    - counts of ok/alarm/error/skip
    - a control_status_map
    - a list of error_controls for reporting
    """
    parsed = result.get("parsed")
    control_entries = extract_control_entries(parsed) if parsed is not None else []

    passed = sum(1 for e in control_entries if e["status"] == "ok")
    failed = sum(1 for e in control_entries if e["status"] == "alarm")
    errored = sum(1 for e in control_entries if e["status"] == "error")
    skipped = sum(1 for e in control_entries if e["status"] == "skip")

    error_controls = [
        {
            "control_id": e["id"],
            "run_error": e["run_error"]
        }
        for e in control_entries
        if e["status"] == "error" or e["run_error"]
    ]

    return {
        "controls_total": len(control_entries),
        "passed": passed,
        "failed": failed,
        "errored": errored,
        "skipped": skipped,
        "control_entries": control_entries,
        "control_status_map": {e["id"]: e["status"] for e in control_entries},
        "per_control_durations": [e["duration_s"] for e in control_entries if isinstance(e["duration_s"], (int, float))],
        "error_controls": error_controls,
    }


def powerpipe_run_is_usable(pp, summary):
    """
    Treat a Powerpipe run as usable if we could parse JSON and detect
    at least one control, even if the process return code is non-zero.

    This is important because some Powerpipe runs may still emit valid
    JSON despite returning non-zero.
    """
    return (
        summary is not None
        and summary.get("controls_total", 0) > 0
    )


def execute_powerpipe_runs(tag, repetitions, targets):
    """
    Execute all configured Powerpipe targets repeatedly.

    Restart Steampipe before each repetition to avoid stale plugin state
    during repeated rapid benchmark execution.
    """
    results = []

    for rep in range(1, repetitions + 1):
        #restart_steampipe_service()
        print(f"[PREFLIGHT] phase={tag} rep={rep}", flush=True)
        preflight_steampipe_osquery()

        for target in targets:
            print(f"[START] phase={tag} rep={rep} target={target}", flush=True)
            pp = run_powerpipe_benchmark(target, timeout=POWERPIPE_TIMEOUT)
            check = run_cmd(
                [STEAMPIPE_CMD, "query",
                "select name, version, platform, arch from osquery.os_version limit 1;"],
                timeout=120,
                cwd=POWERPIPE_MOD_LOCATION,
            )
            if check["returncode"] != 0:
                print(f"Benchmark return code: {pp['returncode']}", flush=True)
                print(f"Benchmark stdout:\n{pp['stdout']}", flush=True)
                print(f"Benchmark stderr:\n{pp['stderr']}", flush=True)
                raise RuntimeError(
                    f"Osquery failed after phase={tag} rep={rep} target={target}\n"
                    f"STDOUT:\n{check['stdout']}\nSTDERR:\n{check['stderr']}"
                )
            print(
                f"[END] phase={tag} rep={rep} target={target} "
                f"returncode={pp['returncode']}",
                flush=True,
            )
            pp_summary = summarize_powerpipe_result(pp)
            
            if pp_summary["errored"] > 0 or pp["returncode"] != 0:
                print(f"[DEBUG] target={target} rep={rep} returncode={pp['returncode']}")
                print("[DEBUG] STDOUT:")
                print(pp["stdout"])
                print("[DEBUG] STDERR:")
                print(pp["stderr"])

            if not powerpipe_run_is_usable(pp, pp_summary):
                pp_summary = {
                    "controls_total": 0,
                    "passed": 0,
                    "failed": 0,
                    "errored": 0,
                    "skipped": 0,
                    "control_entries": [],
                    "control_status_map": {},
                    "per_control_durations": [],
                    "error_controls": [],
                }

            results.append({
                "tag": tag,
                "repetition": rep,
                "target": target,
                "powerpipe": pp,
                "summary": pp_summary,
            })

            time.sleep(1)

    return results


# ============================================================
# CONSISTENCY / "ACCURACY-FP-FN" MODEL FOR POWERPIPE RUNS
# IMPORTANT:
# Evaluate consistency per (target, control_id) pair.
# This avoids artificial "missing" results for controls that do not
# belong to other benchmark targets.
# ============================================================
def majority_status(statuses):
    """Return the most common status or 'unknown' for empty input."""
    if not statuses:
        return "unknown"
    c = Counter(statuses)
    return c.most_common(1)[0][0]


def build_reference_control_status(measured_results):
    """
    Build a reference status map per (target, control_id) using the
    majority status across measured repetitions.

    This is the key fix compared to the earlier flawed version that
    compared controls across unrelated targets.
    """
    per_target_control = {}
    for r in measured_results:
        target = r["target"]
        for cid, status in r["summary"]["control_status_map"].items():
            key = (target, cid)
            per_target_control.setdefault(key, []).append(status)

    reference = {}
    for key, statuses in per_target_control.items():
        reference[key] = majority_status(statuses)
    return reference


def compute_consistency_metrics(measured_results):
    """
    Compute Powerpipe-centric replacements for the old CSV fields:
    - Accuracy [%]
    - False Positives [%]
    - False Negatives [%]

    Interpretation:
    - Accuracy = percentage of target-control assignments matching the
      reference status across repeated runs
    - FP = percentage of assignments that deviate to 'ok'
    - FN = percentage of assignments where reference is 'ok' but current is not

    IMPORTANT:
    Consistency is computed per (target, control_id), not globally per control.
    """
    reference = build_reference_control_status(measured_results)
    if not reference:
        return {
            "accuracy_pct": 0.0,
            "fp_pct": 0.0,
            "fn_pct": 0.0,
            "stable_controls_pct": 0.0,
            "stable_controls_count": 0,
            "unstable_controls_count": 0,
            "unstable_controls": [],
            "reference_status_map": {},
        }

    total_target_controls = len(reference)
    unstable_controls = []
    stable_count = 0

    # Build lookup by (target, repetition)
    by_target_rep = {}
    for r in measured_results:
        by_target_rep[(r["target"], r["repetition"])] = r

    all_assignments = 0
    matching_assignments = 0
    fp_count = 0
    fn_count = 0

    for (target, cid), ref_status in reference.items():
        statuses = []

        for rep in range(1, REPETITIONS + 1):
            run = by_target_rep.get((target, rep))
            if not run:
                current = "missing"
            else:
                current = run["summary"]["control_status_map"].get(cid, "missing")

            statuses.append(current)
            all_assignments += 1

            if current == ref_status:
                matching_assignments += 1
            else:
                if current == "ok" and ref_status != "ok":
                    fp_count += 1
                if ref_status == "ok" and current != "ok":
                    fn_count += 1

        if all(s == ref_status for s in statuses):
            stable_count += 1
        else:
            unstable_controls.append({
                "target": target,
                "control_id": cid,
                "reference_status": ref_status,
                "observed_statuses": statuses
            })

    accuracy_pct = clamp_pct((matching_assignments / all_assignments) * 100.0) if all_assignments else 0.0
    fp_pct = clamp_pct((fp_count / all_assignments) * 100.0) if all_assignments else 0.0
    fn_pct = clamp_pct((fn_count / all_assignments) * 100.0) if all_assignments else 0.0
    stable_controls_pct = clamp_pct((stable_count / total_target_controls) * 100.0) if total_target_controls else 0.0

    return {
        "accuracy_pct": accuracy_pct,
        "fp_pct": fp_pct,
        "fn_pct": fn_pct,
        "stable_controls_pct": stable_controls_pct,
        "stable_controls_count": stable_count,
        "unstable_controls_count": len(unstable_controls),
        "unstable_controls": unstable_controls,
        "reference_status_map": {
            f"{target}::{cid}": status for (target, cid), status in reference.items()
        },
    }


# ============================================================
# RUN SUMMARIES / REPRODUCIBILITY
# ============================================================
def build_powerpipe_run_summary(run_results, run_index):
    """
    Build one aggregate summary for one measured repetition.

    A repetition consists of all configured benchmark targets executed once.
    """
    durations = [r["powerpipe"]["duration_s"] for r in run_results]
    total_time = sum(durations)

    controls_total = sum(r["summary"]["controls_total"] for r in run_results)
    passed = sum(r["summary"]["passed"] for r in run_results)
    failed = sum(r["summary"]["failed"] for r in run_results)
    errored = sum(r["summary"]["errored"] for r in run_results)
    skipped = sum(r["summary"]["skipped"] for r in run_results)

    throughput = round((controls_total / total_time), 4) if total_time > 0 else 0.0
    avg_time_per_control = round((total_time / controls_total), 4) if controls_total > 0 else 0.0

    per_control_durations = []
    for r in run_results:
        per_control_durations.extend(r["summary"]["per_control_durations"])

    # If Powerpipe does not expose per-control timings, approximate P95
    # with the average time per control.
    p95_time_per_control = p95(per_control_durations) if per_control_durations else avg_time_per_control

    return {
        "run": run_index,
        "total_time": round(total_time, 4),
        "avg_time_per_control": avg_time_per_control,
        "p95_time_per_control": p95_time_per_control,
        "throughput": throughput,
        "controls_total": controls_total,
        "passed": passed,
        "failed": failed,
        "errored": errored,
        "skipped": skipped,
    }


def compute_run_metric_reproducibility(run_summaries, tolerance_percent):
    """
    Score run-level performance reproducibility.

    Numeric timing metrics are compared against the median with the
    user-provided tolerance. Count metrics must match exactly.

    This is in line with the benchmark template's general notion of
    reproducibility based on median comparison and tolerance [1].
    """
    if len(run_summaries) < 2:
        return 100.0

    metrics = [
        "total_time",
        "avg_time_per_control",
        "p95_time_per_control",
        "throughput",
        "controls_total",
        "passed",
        "failed",
        "errored",
        "skipped",
    ]

    metric_scores = []
    for metric in metrics:
        values = [run.get(metric, 0) for run in run_summaries]
        reference = statistics.median(values)
        matches = 0

        for run in run_summaries:
            current_value = run.get(metric, 0)
            if metric in ("controls_total", "passed", "failed", "errored", "skipped"):
                if current_value == reference:
                    matches += 1
            else:
                if values_within_tolerance(reference, current_value, tolerance_percent):
                    matches += 1

        score = (matches / len(run_summaries)) * 100.0
        metric_scores.append(score)

    return round(sum(metric_scores) / len(metric_scores), 2) if metric_scores else 100.0


def combine_reproducibility(perf_repro, result_consistency_pct):
    """
    Combine run-level performance reproducibility and result stability
    into one final percentage.
    """
    return round((perf_repro + result_consistency_pct) / 2.0, 2)

def restart_steampipe_service():
    """
    Restart Steampipe service explicitly so Powerpipe can connect to port 9193.
    """
    run_cmd([STEAMPIPE_CMD, "service", "stop"], timeout=60, cwd=POWERPIPE_MOD_LOCATION)
    time.sleep(2)

    start_result = run_cmd([STEAMPIPE_CMD, "service", "start"], timeout=60, cwd=POWERPIPE_MOD_LOCATION)

    if start_result["returncode"] != 0:
        raise RuntimeError(
            "Failed to start Steampipe service.\n"
            f"STDOUT:\n{start_result['stdout']}\n\n"
            f"STDERR:\n{start_result['stderr']}"
        )

    time.sleep(4)


def preflight_steampipe_osquery():
    """
    Verify that Steampipe service is reachable and osquery works.
    Retry a few times because service startup can take a moment.
    """
    last = None

    for attempt in range(1, 6):
        r = run_cmd(
            [STEAMPIPE_CMD, "query", "select name, version, platform, arch from osquery.os_version limit 1;"],
            timeout=120,
            cwd=POWERPIPE_MOD_LOCATION
        )

        if r["returncode"] == 0:
            return

        last = r
        time.sleep(3)

    raise RuntimeError(
        "Steampipe osquery preflight failed after retries.\n"
        f"STDOUT:\n{last['stdout'] if last else ''}\n\n"
        f"STDERR:\n{last['stderr'] if last else ''}"
    )

# ============================================================
# MAIN PROGRAM FLOW
# ============================================================
def main():
    """
    High-level execution flow:

    1. Ask for reproducibility tolerance
    2. Create output directory and report files
    3. Collect host/client metadata
    4. Verify Powerpipe availability
    5. Run an initial benchmark sanity check
    6. Execute cold and warm runs
    7. Start runtime monitoring
    8. Execute measured repetitions
    9. Stop monitor and aggregate metrics
    10. Write TXT / CSV / JSON reports
    """
    tolerance_percent = get_tolerance_percent()

    start_dt = datetime.now()
    run_id = start_dt.strftime("%Y%m%d_%H%M%S")
    output_dir = os.path.join(OUTPUT_BASE, f"run_{run_id}")
    os.makedirs(output_dir, exist_ok=True)

    txt_path = os.path.join(output_dir, "audit_report.txt")
    csv_path = os.path.join(output_dir, "summary.csv")
    json_path = os.path.join(output_dir, "raw_results.json")
    
    #restart_steampipe_service()
    preflight_steampipe_osquery()

    # Collect environment context for the final report.
    host = platform.node()
    os_kernel = get_os_kernel()
    cpu_info = get_cpu_info()
    ram_mb_total_server = get_mem_total_mb()
    storage = get_storage_info()
    steampipe_version = get_steampipe_version()
    powerpipe_version = get_powerpipe_version()
    plugin_info = get_plugin_info()
    osquery_version = get_osquery_version()
    ram_mb_total_client = get_client_total_ram_mb()

    # Fail early if Powerpipe is not available.
    pp_check = run_cmd([POWERPIPE_CMD, "--version"], timeout=30)
    if pp_check["returncode"] != 0:
        with open(txt_path, "w", encoding="utf-8") as f:
            f.write("Audit failed.\n")
            f.write("Powerpipe not available.\n")
            f.write(pp_check["stderr"] + "\n")
        print(f"Audit failed. See {txt_path}")
        return

    # Initial target check.
    # The run is accepted if Powerpipe emits usable JSON with at least
    # one recognized control, even if the process exit code is non-zero.
    test_run = run_powerpipe_benchmark(POWERPIPE_TARGETS[0], timeout=POWERPIPE_TIMEOUT)
    test_summary = summarize_powerpipe_result(test_run)
    initial_ok = powerpipe_run_is_usable(test_run, test_summary)

    if not initial_ok:
        with open(txt_path, "w", encoding="utf-8") as f:
            f.write("Audit failed.\n")
            f.write("Initial Powerpipe benchmark test failed.\n")
            f.write(f"Target: {POWERPIPE_TARGETS[0]}\n")
            f.write(f"CWD: {POWERPIPE_MOD_LOCATION}\n")
            f.write(f"Return code: {test_run['returncode']}\n")
            f.write(f"Parsed controls_total: {test_summary['controls_total']}\n")
            f.write(f"Parsed passed: {test_summary['passed']}\n")
            f.write(f"Parsed failed: {test_summary['failed']}\n")
            f.write(f"Parsed errored: {test_summary['errored']}\n")
            f.write(f"Parsed skipped: {test_summary['skipped']}\n")
            f.write("STDERR:\n")
            f.write((test_run["stderr"] or "") + "\n")
            f.write("STDOUT:\n")
            f.write((test_run["stdout"] or "") + "\n")
        print(f"Audit failed. See {txt_path}")
        return

    # Cold and warm passes.
    cold_results = execute_powerpipe_runs("cold", 1, POWERPIPE_TARGETS)
    warm_results = execute_powerpipe_runs("warm", 1, POWERPIPE_TARGETS)

    # Measured phase with resource monitoring enabled.
    monitor = Monitor()
    net_start = get_network_counters()
    monitor.start()
    measured_results = execute_powerpipe_runs("measured", REPETITIONS, POWERPIPE_TARGETS)
    monitor.stop()
    net_end = get_network_counters()

    end_dt = datetime.now()

    # Build one run-level summary per measured repetition.
    run_summaries = []
    for rep in range(1, REPETITIONS + 1):
        run_results = [r for r in measured_results if r["repetition"] == rep]
        run_summaries.append(build_powerpipe_run_summary(run_results, rep))

    # Aggregate run-level metrics using medians.
    total_execution_time = safe_median([r["total_time"] for r in run_summaries])
    avg_time_per_control = safe_median([r["avg_time_per_control"] for r in run_summaries])
    p95_time_per_control = safe_median([r["p95_time_per_control"] for r in run_summaries])
    throughput = safe_median([r["throughput"] for r in run_summaries])

    controls_checked = int(statistics.median([r["controls_total"] for r in run_summaries])) if run_summaries else 0

    # Result consistency mapped to old CSV fields.
    consistency = compute_consistency_metrics(measured_results)
    accuracy = consistency["accuracy_pct"]
    false_positives = consistency["fp_pct"]
    false_negatives = consistency["fn_pct"]

    # Final reproducibility = performance stability + result stability.
    perf_reproducibility = compute_run_metric_reproducibility(run_summaries, tolerance_percent)
    reproducibility = combine_reproducibility(perf_reproducibility, consistency["stable_controls_pct"])

    # Resource metrics from monitor samples.
    server_cpu_vals = [s["server_cpu_pct"] for s in monitor.samples]
    client_cpu_vals_proc = [s["client_cpu_pct"] for s in monitor.samples]
    server_ram_vals = [s["server_ram_mb"] for s in monitor.samples]
    client_ram_vals_proc = [s["client_ram_mb"] for s in monitor.samples]
    docker_cpu_vals = [s["docker_cpu_pct"] for s in monitor.samples]
    docker_mem_vals = [s["docker_mem_mb"] for s in monitor.samples]
    docker_mem_limit_vals = [s["docker_mem_limit_mb"] for s in monitor.samples if s["docker_mem_limit_mb"] > 0]

    client_host = host
    client_cpu = get_client_cpu_info()
    client_storage = get_client_storage_info()

    network_tx_mb = bytes_to_mb(max(net_end["tx_bytes"] - net_start["tx_bytes"], 0))
    network_rx_mb = bytes_to_mb(max(net_end["rx_bytes"] - net_start["rx_bytes"], 0))

    # Under Powerpipe, "Rows Returned" is approximated by the number of
    # extracted control result entries across measured runs.
    rows_returned_sum = sum(
        len(r["summary"]["control_entries"])
        for r in measured_results
        if r["summary"]["controls_total"] > 0
    )

    # Optional cache approximation from cold vs warm total time.
    cold_sum = sum(r["powerpipe"]["duration_s"] for r in cold_results if r["summary"]["controls_total"] > 0)
    warm_sum = sum(r["powerpipe"]["duration_s"] for r in warm_results if r["summary"]["controls_total"] > 0)
    cache_hit_rate = 0.0
    if CACHE_EXPECTED_ENABLED and cold_sum > 0:
        cache_hit_rate = clamp_pct(((cold_sum - warm_sum) / cold_sum) * 100.0)

    # Coverage = percentage of planned target runs that produced usable results.
    total_controls_seen = sum(
        r["summary"]["controls_total"]
        for r in measured_results
    )

    usable_controls = sum(
        r["summary"]["passed"] + r["summary"]["failed"] + r["summary"]["skipped"]
        for r in measured_results
    )

    benchmark_coverage = clamp_pct((usable_controls / total_controls_seen) * 100.0) if total_controls_seen else 0.0

    client_total_ram_final = safe_max(docker_mem_limit_vals) if docker_mem_limit_vals else ram_mb_total_client

    passed_median = int(statistics.median([r["passed"] for r in run_summaries])) if run_summaries else 0
    failed_median = int(statistics.median([r["failed"] for r in run_summaries])) if run_summaries else 0
    errored_median = int(statistics.median([r["errored"] for r in run_summaries])) if run_summaries else 0
    skipped_median = int(statistics.median([r["skipped"] for r in run_summaries])) if run_summaries else 0

    # Build compact notes/debug metadata.
    unstable_preview = ",".join([f"{u['target']}::{u['control_id']}" for u in consistency["unstable_controls"][:10]])
    if consistency["unstable_controls_count"] > 10:
        unstable_preview += ",..."

    error_controls = []
    for r in measured_results:
        for ec in r["summary"].get("error_controls", []):
            error_controls.append({
                "target": r["target"],
                "repetition": r["repetition"],
                "control_id": ec["control_id"],
                "run_error": ec["run_error"],
            })

    error_preview = ",".join(sorted(set(f"{ec['target']}::{ec['control_id']}" for ec in error_controls[:10])))

    notes_parts = [
        "powerpipe benchmark mode",
        f"targets={','.join(POWERPIPE_TARGETS)}",
        "accuracy/fp/fn interpreted as cross-run control-status consistency per target+control",
        f"controls_stable={consistency['stable_controls_count']}",
        f"controls_unstable={consistency['unstable_controls_count']}",
        f"unstable_preview={unstable_preview or 'none'}",
        f"median_passed={passed_median}",
        f"median_failed={failed_median}",
        f"median_errored={errored_median}",
        f"median_skipped={skipped_median}",
        f"reproducibility_tolerance={tolerance_percent}%",
        "final_aggregation=median_of_repetitions",
    ]

    if error_controls:
        notes_parts.append(f"error_controls_preview={error_preview or 'none'}")

    if CONTAINER_CONTEXT_HINT:
        notes_parts.append("container_hint=some service-based controls may fail or be inapplicable in container-like environments but remain relevant for full server/VM targets")

    notes = "; ".join(notes_parts)

    # The final report keeps the old benchmark template's column names.
    columns = [
        "Setting",
        "Number of Clients",
        "Server: Host/CPU/RAM/Storage",
        "Server: OS/Kernel",
        "Server: Steampipe Version",
        "Server: Steampipe Plugin (name & version)",
        "Client(s): Host/CPU/RAM/Storage",
        "Client(s): OS/Kernel",
        "Client(s): osquery Version",
        "Client(s): Client Plugin (name & version)",
        "Transport",
        "Controls Checked (#)",
        "Total Execution Time [s] per Run",
        "Avg Time per Control [s]",
        "P95 Time per Control [s]",
        "Throughput [controls/s]",
        "Server CPU Avg [%]",
        "Server CPU Peak [%]",
        "Client CPU Avg [%]",
        "Client CPU Peak [%]",
        "Server RAM Avg [MB]",
        "Server RAM Peak [MB]",
        "Client RAM Avg [MB]",
        "Client RAM Peak [MB]",
        "Network Traffic Total [MB] (Tx/Rx)",
        "Rows Returned (Sum)",
        "Cache Hit Rate [%]",
        "Accuracy [%]",
        "False Positives [%]",
        "False Negatives [%]",
        "Benchmark Coverage [%]",
        "Reproducibility over Runs [%]",
        "Repetitions (N)",
        "Timeframe (Start–End)",
        "Notes",
    ]

    summary = {
        "Setting": "Single local VM bare-metal setup: Powerpipe + Steampipe + local osquery plugin + local osquery",
        "Number of Clients": 1,
        "Server: Host/CPU/RAM/Storage": f"{host} / {cpu_info['model']} / total_ram={ram_mb_total_server} MB / total={storage['total_mb']} MB used={storage['used_mb']} MB free={storage['free_mb']} MB",
        "Server: OS/Kernel": os_kernel,
        "Server: Steampipe Version": steampipe_version,
        "Server: Steampipe Plugin (name & version)": plugin_info,
        "Client(s): Host/CPU/RAM/Storage": f"{client_host} / {client_cpu} / total_ram={client_total_ram_final} MB / total={client_storage['total_mb']} MB used={client_storage['used_mb']} MB free={client_storage['free_mb']} MB",
        "Client(s): OS/Kernel": os_kernel,
        "Client(s): osquery Version": osquery_version,
        "Client(s): Client Plugin (name & version)": "osquery-steampipe helper extensions (local build)",
        "Transport": "local",
        "Controls Checked (#)": controls_checked,
        "Total Execution Time [s] per Run": total_execution_time,
        "Avg Time per Control [s]": avg_time_per_control,
        "P95 Time per Control [s]": p95_time_per_control,
        "Throughput [controls/s]": throughput,
        "Server CPU Avg [%]": safe_median(server_cpu_vals),
        "Server CPU Peak [%]": safe_max(server_cpu_vals),
        "Client CPU Avg [%]": safe_median(client_cpu_vals_proc),
        "Client CPU Peak [%]": safe_max(client_cpu_vals_proc),
        "Server RAM Avg [MB]": safe_median(server_ram_vals),
        "Server RAM Peak [MB]": safe_max(server_ram_vals),
        "Client RAM Avg [MB]": safe_median(client_ram_vals_proc),
        "Client RAM Peak [MB]": safe_max(client_ram_vals_proc),
        "Network Traffic Total [MB] (Tx/Rx)": f"{network_tx_mb}/{network_rx_mb}",
        "Rows Returned (Sum)": rows_returned_sum,
        "Cache Hit Rate [%]": cache_hit_rate,
        "Accuracy [%]": accuracy,
        "False Positives [%]": false_positives,
        "False Negatives [%]": false_negatives,
        "Benchmark Coverage [%]": benchmark_coverage,
        "Reproducibility over Runs [%]": reproducibility,
        "Repetitions (N)": REPETITIONS,
        "Timeframe (Start–End)": f"{start_dt.isoformat()} -> {end_dt.isoformat()}",
        "Notes": notes,
    }

    # Write one-row summary CSV.
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        writer.writerow(summary)

    # Write machine-readable full JSON report.
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump({
            "summary": summary,
            "run_summaries": run_summaries,
            "cold_results": cold_results,
            "warm_results": warm_results,
            "measured_results": measured_results,
            "consistency_metrics": consistency,
            "error_controls": error_controls,
            "monitor_samples": monitor.samples,
            "methodology": {
                "benchmark_mode": "powerpipe_mod_run",
                "targets": POWERPIPE_TARGETS,
                "execution_model": "cold_warm_measured",
                "repetitions": REPETITIONS,
                "accuracy_definition": "percentage of control result assignments matching the majority/reference status across runs, evaluated per target+control",
                "fp_definition": "percentage of assignments that deviate from reference and switch to ok",
                "fn_definition": "percentage of assignments where reference is ok and current is not ok",
                "reproducibility_definition": "combined performance reproducibility and stable target-control status percentage",
                "container_hint": "service-oriented controls may fail or be inapplicable in container-like environments; full server/VM targets should be evaluated separately"
            }
        }, f, indent=2)

    # Write human-readable TXT report.
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("AUDIT / BENCHMARK REPORT\n")
        f.write("=" * 100 + "\n")
        for col in columns:
            f.write(f"{col}: {summary[col]}\n")

        if error_controls:
            f.write("\nERROR CONTROLS\n")
            f.write("-" * 100 + "\n")
            for ec in error_controls:
                f.write(
                    f"target={ec['target']} repetition={ec['repetition']} "
                    f"control={ec['control_id']} error={ec['run_error']}\n"
                )

        if consistency["unstable_controls"]:
            f.write("\nUNSTABLE CONTROLS\n")
            f.write("-" * 100 + "\n")
            for uc in consistency["unstable_controls"]:
                f.write(
                    f"target={uc['target']} "
                    f"control={uc['control_id']} "
                    f"reference={uc['reference_status']} "
                    f"observed={uc['observed_statuses']}\n"
                )

    print("Done.")
    print(f"TXT:  {txt_path}")
    print(f"CSV:  {csv_path}")
    print(f"JSON: {json_path}")

if __name__ == "__main__":
    main()
