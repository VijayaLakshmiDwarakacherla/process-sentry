# ProcessSentry

**Local-first process resource leak and anomaly detector for developers.**

ProcessSentry detects processes silently leaking memory, file descriptors/handles, threads, child processes, or disk I/O — even when CPU utilization looks normal.

## Features

- **PID-reuse-safe process identity**: Tracks `(pid, create_time_ms, exe/name)` so recycled PIDs never inherit stale baselines.
- **Cross-platform OS signals**: Uses `psutil` on Windows and Linux (`num_handles()` / `num_fds()`, RSS, CPU%, threads, child processes, disk I/O rates) with optional Linux `/proc/<pid>` enrichment (`smaps_rollup` PSS and `/proc/<pid>/fd` breakdown).
- **Adaptive baseline without ML**: Rolling median + scaled MAD with metric-specific noise floors, positive trend verification, `K`-tick persistence gating to suppress temporary spikes, and baseline freezing to prevent slow leaks from poisoning their own baseline.
- **SQLite WAL persistence**: Crash-recoverable process history, baselines, and anomaly timelines.
- **Zero-infra CLI**: `monitor`, `report`, and `test` commands with Rich terminal output and portable JSON export.

## Installation

```bash
pip install -e ".[dev]"
```

## Quickstart

```bash
# Monitor a specific PID
processsentry monitor --pid 1234

# Monitor by process name and include child processes
processsentry monitor --name python --include-children --interval 2.0

# Generate a diagnostic report and export JSON
processsentry report --pid 1234 --json report.json

# Run controlled leak/spike scenarios and measure precision/recall/latency
processsentry test --scenario all
```

## Architecture

1. `collector.py` (`ProcessCollector`): Cross-platform OS discovery, handle/memory/IO extraction, per-field `AccessDenied` isolation, PID reuse detection.
2. `storage.py` (`SQLiteStorage`): WAL-mode SQLite persistence for process instances, samples, baselines, and anomalies.
3. `baseline.py` (`BaselineEngine`): Bounded rolling windows, median/MAD calculation, baseline freeze/recovery.
4. `detector.py` (`AnomalyDetector`): Robust z-scores, OLS slope & monotonicity checks, spike suppression, severity scoring, and root-cause correlation.
5. `monitor.py` & `reporter.py`: `asyncio` sampling loop, Rich live view, diagnostic report generation, and JSON export.
