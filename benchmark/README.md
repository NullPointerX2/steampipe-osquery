# CloudeSecAuditScriptLocalDocker

A benchmarking and accuracy-audit tool for a **Steampipe + osquery** stack. It runs a set of security audit controls against two sources simultaneously — direct ground truth commands executed inside a Docker container, and Steampipe SQL queries — then compares, benchmarks, and reports.

---

## Overview

```
Docker container (osquery)
        │
        │  ground truth shell commands
        ▼
benchmark_audit.py  ──────────────────────────►  comparison
        │                                               │
        │  Steampipe SQL queries                        ▼
        ▼                                      audit_reports/
  Steampipe server (local)                   ├── audit_report.txt
  └── steampipe-plugin-osquery               ├── summary.csv
                                             └── raw_results.json
```

The script measures accuracy (did Steampipe return the same data as the OS?), performance (timing, throughput, CPU, RAM, network), and reproducibility (how consistent are results across repeated runs?).

---

## Requirements

| Dependency | Purpose |
|------------|---------|
| Python 3.8+ | Runtime |
| `steampipe` | Query engine (must be on `PATH`) |
| `docker` | Runs the osquery client container |
| Docker container named `osq` | The audited system; must have osqueryd installed |
| Steampipe osquery plugin | Installed at `~/.steampipe/plugins/local/osquery/` |

Standard library only — no `pip install` needed.

---

## Quick Start

```bash
python3 benchmark_audit.py
# Enter reproducibility tolerance in % (0-100): 5
```

Output lands in `~/audit_reports/run_<YYYYMMDD_HHMMSS>/`.

---

## Configuration

All config is at the top of the file.

| Variable | Default | Description |
|----------|---------|-------------|
| `STEAMPIPE_CMD` | auto-detected | Path to `steampipe` binary |
| `DOCKER_CMD` | auto-detected | Path to `docker` binary |
| `OUTPUT_BASE` | `~/audit_reports` | Root directory for all report runs |
| `CONNECTION_NAME` | `osquery` | Steampipe connection name |
| `DOCKER_CONTAINER_NAME` | `osq` | Docker container running osquery |
| `REPETITIONS` | `10` | Number of measured benchmark repetitions |
| `SAMPLE_INTERVAL` | `1.0` | Seconds between resource monitor samples |
| `CACHE_EXPECTED_ENABLED` | `False` | Enable cache hit rate calculation |

---

## Execution Phases

### 1. Interactive Input
Prompts for a **reproducibility tolerance percentage** (0–100). This is the allowed deviation between runs before a metric is considered non-reproducible.

### 2. Environment Discovery
Collects metadata about both sides of the benchmark:
- **Server** (the host running Steampipe): CPU model, total RAM, disk usage, OS/kernel, Steampipe version, plugin info
- **Client** (the Docker container running osquery): CPU, RAM limit, disk usage, osquery version

### 3. Connectivity Check
Runs a test Steampipe query (`osquery_info`) to verify the connection is live before proceeding. Exits early with an error report if it fails.

### 4. Cold Run
Executes all controls once with no prior warm-up — captures first-call latency.

### 5. Warm Run
Executes all controls again immediately — captures any caching effect.

### 6. Measured Runs (with monitoring)
Executes all controls `REPETITIONS` times with the resource monitor running in a background thread. This is the data used for all final metrics.

### 7. Reporting
Aggregates all data and writes three output files.

---

## Controls

Each control defines one audit check. The full list is in the `CONTROLS` array (lines 47–247).

### Control Definition

```python
{
    "name":              str,            # unique ID
    "family":            str,            # category (see below)
    "ground_truth_cmd":  list[str],      # shell command run via docker exec
    "steampipe_sql":     str,            # SQL query sent to Steampipe
    "compare_type":      str,            # how to compare the two results
    "sp_field":          str,            # (single-value controls) Steampipe column to extract
    "sp_fields":         list[str],      # (multi-field controls) columns to extract
    "volatile":          bool,           # if True, excluded from accuracy scoring
}
```

### Families

| Family | Controls |
|--------|----------|
| `os/system` | osquery version, kernel version, hostname, OS name, uptime |
| `identity` | root user record, all users, all groups |
| `network` | listening ports, interface addresses, routes |
| `filesystem` | mounts, /etc/passwd, /etc/shadow, /etc/sudoers, /tmp, /var/tmp |
| `persistence` | crontab presence |
| `runtime` | process environment variables |

### Compare Types

| Type | Ground Truth Source | Steampipe Source | Match Logic |
|------|---------------------|------------------|-------------|
| `exact_string` | Single trimmed string | Single column value | String equality |
| `exact_record` | JSON object (single row) | Row projected to named fields | Field-by-field equality after canonicalization |
| `exact_set` | JSONL (one record per line) | All rows projected to named fields | Sorted set equality after canonicalization |
| `bool_exists` | Shell `echo true/false` | Row count > 0 | Boolean equality |
| `exact_bool_from_rows` | Shell `echo true/false` | Row count > 0 | Boolean equality |
| `min_rows` | Integer count | Row count | Threshold comparison |

### Classification Results

| Result | Meaning |
|--------|---------|
| `TP` | Both sources agree the condition is true |
| `TN` | Both sources agree the condition is false |
| `FP` | Steampipe reports true, ground truth says false |
| `FN` | Steampipe reports false, ground truth says true |
| `MISMATCH` | Exact comparisons that don't match |
| `ERROR` | One or both commands failed |

Volatile controls (`"volatile": True`) are excluded from accuracy calculations because their data changes between the ground truth and Steampipe calls.

---

## Data Normalization & Canonicalization

Before comparison, both sides are normalized so trivial formatting differences don't cause false mismatches.

### `canonicalize_record(rec)`
Applies field-specific normalization:

| Field | Normalization |
|-------|---------------|
| `directory`, `shell`, `path` | `os.path.normpath` |
| `protocol` | lowercase |
| `address` | strip CIDR prefix (`/24` removed) |
| `destination` | `"default"` → `"0.0.0.0"`, strip CIDR |
| `username`, `groupname`, `hostname`, `interface`, `device`, `type`, `name`, `gateway` | strip whitespace |
| numeric fields | round floats to 6 decimal places |

### `stable_sig(rec)`
Serializes a canonicalized record to a deterministic JSON string (sorted keys, no spaces). Used as the hash key when comparing sets of records.

---

## Resource Monitor

The `Monitor` class (lines 652–716) runs in a background thread during the measured benchmark, sampling every `SAMPLE_INTERVAL` seconds.

**What it measures per sample:**
- Server-side CPU % and RSS (from `/proc/<pid>/stat`, matching `steampipe` processes)
- Client-side CPU % and RSS (from `/proc/<pid>/stat`, matching `osqueryd`/extension processes)
- Docker container CPU % and memory (via `docker stats --no-stream`)
- Network Rx/Tx bytes delta (from `/proc/net/dev`)

**CPU calculation:** Delta CPU ticks for matched processes divided by total system CPU ticks delta over the same interval — gives a normalized percentage relative to total system capacity.

---

## Performance Metrics

All timing metrics are computed **per repetition**, then the final reported value is the **median across all repetitions**.

| Metric | Definition |
|--------|------------|
| Total Execution Time | Sum of all Steampipe query durations in one repetition |
| Avg Time per Control | Mean query duration across controls in one repetition |
| P95 Time per Control | 95th percentile query duration |
| Throughput | Controls per second (`n_controls / total_time`) |
| Rows Returned | Total rows across all queries in one repetition |

---

## Reproducibility Score

Computed by `compute_run_metric_reproducibility()`. For each of 5 metrics (`total_time`, `avg_time`, `p95_time`, `throughput`, `rows_returned`):

1. Compute the median value across all runs as the reference
2. Count how many runs fall within the configured tolerance (numeric metrics) or match exactly (`rows_returned`)
3. Score = `(matches / total_runs) * 100`

Final reproducibility = average of all 5 metric scores.

`rows_returned` always uses exact matching regardless of tolerance — a different row count is always a reproducibility failure.

---

## Accuracy Metrics

Computed from all non-volatile control classifications across all measured repetitions:

```
accuracy         = (TP + TN) / (TP + TN + FP + FN + MISMATCH) * 100
false_positives  = FP / (TP + TN + FP + FN + MISMATCH) * 100
false_negatives  = FN / (TP + TN + FP + FN + MISMATCH) * 100
```

`ERROR` results are excluded from the denominator (they indicate infrastructure failure, not data disagreement).

---

## Output Files

All three files are written to `~/audit_reports/run_<YYYYMMDD_HHMMSS>/`.

### `audit_report.txt`
Human-readable flat key-value summary. One line per column from the CSV schema.

### `summary.csv`
Single-row CSV with 34 columns covering the full benchmark result. Columns:

- Environment: Setting, Number of Clients, Server/Client hardware and software details, Transport
- Performance: Controls Checked, Total Execution Time, Avg/P95 Time per Control, Throughput, Rows Returned, Cache Hit Rate
- Resources: Server/Client CPU (avg, peak), Server/Client RAM (avg, peak), Network Traffic
- Quality: Accuracy, False Positives, False Negatives, Benchmark Coverage, Reproducibility
- Metadata: Repetitions, Timeframe, Notes

### `raw_results.json`
Full structured data:
```json
{
  "summary": { ... },          // same as CSV row
  "run_summaries": [ ... ],    // per-repetition timing aggregates
  "measured_results": [ ... ], // every control × every repetition
  "methodology": { ... }       // description of comparison approach
}
```

Each entry in `measured_results` includes the ground truth result, Steampipe result, normalized values for both, the classification, and a `debug_diff` object for any FP/FN/MISMATCH.

---

## Key Functions Reference

| Function | Location | Purpose |
|----------|----------|---------|
| `get_tolerance_percent()` | line 32 | Interactive prompt for tolerance input |
| `run_cmd(cmd, timeout)` | line 257 | Execute any shell command, return stdout/stderr/returncode |
| `run_steampipe_query(sql)` | line 266 | Run a Steampipe SQL query, parse JSON output, measure duration |
| `steampipe_rows(sp)` | line 301 | Normalize Steampipe output to a flat list of row dicts |
| `canonicalize_record(rec)` | line 375 | Normalize a record dict for comparison |
| `stable_sig(rec)` | line 406 | Deterministic JSON string for a record (set membership key) |
| `normalize_ground_truth(control, stdout)` | line 722 | Parse raw shell output into a comparable value |
| `normalize_steampipe_result(control, sp)` | line 773 | Extract a comparable value from Steampipe output |
| `compare_control(control, gt, sp)` | line 816 | Classify one comparison as TP/TN/FP/FN/MISMATCH/ERROR |
| `execute_controls(tag, repetitions)` | line 860 | Run all controls N times, return list of results |
| `build_run_summary(run_results, run_index)` | line 899 | Aggregate timing metrics for one repetition |
| `compute_run_metric_reproducibility(...)` | line 917 | Score consistency across all repetitions |
| `main()` | line 954 | Orchestrates the full benchmark run and writes all output |

---

## Extending the Script

### Adding a New Control

Add an entry to the `CONTROLS` list:

```python
{
    "name": "my_control",
    "family": "filesystem",          # pick an existing family or add a new one
    "ground_truth_cmd": ["docker", "exec", DOCKER_CONTAINER_NAME, "sh", "-c", "..."],
    "steampipe_sql": f"select col from {CONNECTION_NAME}.table_name;",
    "compare_type": "exact_string",  # pick from the compare types table above
    "sp_field": "col",
}
```

### Marking a Control as Volatile

Add `"volatile": True` to any control whose data changes between the ground truth and Steampipe calls (e.g., process lists, open ports). Volatile controls still run and appear in raw output, but are excluded from accuracy scoring.

### Enabling Cache Hit Rate

Set `CACHE_EXPECTED_ENABLED = True`. The cache hit rate is computed as the relative speedup from the cold run to the warm run:
```
cache_hit_rate = ((cold_total - warm_total) / cold_total) * 100
```

---
### Setup and Run Guide

## Scope
This setup corresponds to the local benchmark scenario:
- **Setting:** Local Server (Steampipe + plugin) and Local Client (osquery + plugin)
- **Number of Clients:** 1
- **Transport:** local [1]

*Assumption:* **Steampipe and osquery are already installed**

---

## 1. Start the local Docker osquery client
```bash
docker rm -f osq 2>/dev/null || true
rm -rf "$HOME/osqshare"
mkdir -p "$HOME/osqshare/extensions"
chmod 777 "$HOME/osqshare" "$HOME/osqshare/extensions"
docker run -d --name osq \
  -v "$HOME/osqshare:/var/osquery" \
  osquery/osquery:latest \
  sh -c '
    osqueryd \
      --extensions_socket=/var/osquery/osquery.em \
      --extensions_autoload=/var/osquery/extensions/extensions.load \
      --disable_events=true \
      --disable_logging=true &
    sleep 2
    chmod 777 /var/osquery /var/osquery/extensions /var/osquery/osquery.em
    wait
  '
```

---

## 2. Verify the osquery socket and container
```bash
ls -l "$HOME/osqshare/osquery.em"
docker ps
```

---

## 3. Create the Steampipe connection config
```bash
cat > "$HOME/.steampipe/config/osquery.spc" <<'EOF'
connection "osquery" {
  plugin = "local/osquery"
  osquery_server = "/bin/true"
  osquery_json = "$HOME/.osquery/steampipe_extension --socket $HOME/osqshare/osquery.em"
  osquery_file_read = "$HOME/.osquery/file_read_extension --socket $HOME/osqshare/osquery.em"
}
options "database" {
  cache = false
}
EOF
```

---

## 4. Install required networking tools inside the container
```bash
docker exec -it osq sh -c "apt-get update && apt-get install -y iproute2"
```

---

## 5. Start the Steampipe service
```bash
steampipe service start
```

---

## 6. Test the Steampipe ↔ osquery connection
```bash
steampipe query "select * from osquery.osquery_info limit 1"
```

---

## 7. Run the benchmark script
```bash
python3 ~/benchmark_audit.py
```

---

## Notes

- This script was written to be used on a WSL Ubuntu 26.04 setup, which than ran a docker inside the WSL to emulate the      client. For any other use case or use in a Virtual Machine Setup or multi client setup it needs to be adapted
- The script reads `/proc` directly for server-side resource monitoring, so it must run on a Linux host (or WSL).
- Docker stats for the client are preferred over `/proc` sampling when available, as they reflect container-scoped limits.
- All final metrics use the **median** across repetitions to reduce the influence of outliers.
- `debug_diff` is only populated for FP, FN, and MISMATCH results — check `raw_results.json` to diagnose comparison failures.
