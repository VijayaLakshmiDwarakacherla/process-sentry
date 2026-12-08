"""Controlled subprocess leak/spike simulation scenarios and accuracy benchmarks."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Optional

import psutil

from processsentry.config import DetectorConfig, SentryConfig
from processsentry.models import MetricName
from processsentry.monitor import ResourceMonitor
from processsentry.storage import SQLiteStorage

_SCENARIO_SCRIPTS: dict[str, str] = {
    "normal": """
import time
buf = bytearray(8 * 1024 * 1024)
i = 0
while True:
    buf[i % len(buf)] = i % 256
    i += 1
    time.sleep(0.2)
""",
    "memory-leak": """
import time
# Warm up stable baseline first (~4s), then steadily retain ~3 MB every 0.4s
base = bytearray(12 * 1024 * 1024)
leaked = []
time.sleep(4.2)
while True:
    chunk = bytearray(3 * 1024 * 1024)
    for idx in range(0, len(chunk), 4096):
        chunk[idx] = 1
    leaked.append(chunk)
    time.sleep(0.4)
""",
    "fd-leak": """
from dataclasses import dataclass, field
import os, shutil, tempfile, time
# Warm up baseline (~4s), then open files without closing them
base = bytearray(8 * 1024 * 1024)
handles = []
tmpdir = tempfile.mkdtemp(prefix="ps_fd_leak_")
time.sleep(4.2)
try:
    i = 0
    while True:
        p = os.path.join(tmpdir, f"leak_{i}.tmp")
        f = open(p, "w", encoding="utf-8")
        f.write("x")
        handles.append(f)
        i += 1
        time.sleep(0.25)
finally:
    for f in handles:
        try:
            f.close()
        except Exception:
            pass
    shutil.rmtree(tmpdir, ignore_errors=True)
""",
    "spike": """
import gc, time
# Warm up baseline (~4s), burst allocate 90 MB briefly for ~0.9s, free it, stay normal
base = bytearray(10 * 1024 * 1024)
time.sleep(4.2)
spike = bytearray(90 * 1024 * 1024)
for idx in range(0, len(spike), 4096):
    spike[idx] = 7
time.sleep(0.9)
del spike
gc.collect()
while True:
    time.sleep(0.25)
""",
    "slow-leak": """
import time
# Warm up baseline (~4s), then drip-leak ~1.2 MB every 0.5s
base = bytearray(12 * 1024 * 1024)
leaked = []
time.sleep(4.2)
while True:
    chunk = bytearray(b"s") * (1200 * 1024)
    leaked.append(chunk)
    time.sleep(0.5)
""",
    "sawtooth-leak": """
import gc, time
# Warm up baseline (~4s), then oscillate up (+6 MB) and partial GC down (-3.5 MB) so floor climbs
base = bytearray(12 * 1024 * 1024)
retained = []
time.sleep(4.2)
while True:
    scratch = bytearray(b"t") * (4 * 1024 * 1024)
    keep = bytearray(b"k") * (2500 * 1024)
    retained.append(keep)
    time.sleep(0.45)
    del scratch
    gc.collect()
    time.sleep(0.45)
""",
    "cache-plateau": """
import time
# Warm up baseline (~4s), load a one-time 60 MB cache, then stay completely flat
base = bytearray(12 * 1024 * 1024)
time.sleep(4.2)
cache = bytearray(b"c") * (60 * 1024 * 1024)
while True:
    time.sleep(0.3)
""",
    "long-spike": """
import gc, time
# Warm up baseline (~4s), burst 90 MB for ~2.0s (4 ticks at 0.5s), then free it
base = bytearray(10 * 1024 * 1024)
time.sleep(4.2)
spike = bytearray(b"b") * (90 * 1024 * 1024)
time.sleep(2.0)
del spike
gc.collect()
while True:
    time.sleep(0.3)
""",
}

EXPECTED_LEAK_METRICS: dict[str, Optional[MetricName]] = {
    "normal": None,
    "memory-leak": MetricName.RSS_MB,
    "fd-leak": MetricName.HANDLES,
    "spike": None,
    "slow-leak": MetricName.RSS_MB,
    "sawtooth-leak": MetricName.RSS_MB,
    "cache-plateau": None,
    "long-spike": None,
}


@dataclass(slots=True)
class ScenarioResult:
    """Outcome of running ProcessSentry against one controlled workload."""

    scenario: str
    expected_metric: Optional[str]
    detected_metrics: list[str]
    passed: bool
    detection_latency_sec: Optional[float]
    false_alerts: int
    sample_count: int
    duration_sec: float


@dataclass(slots=True)
class BenchmarkSummary:
    """Aggregated precision, recall, latency, false alert rate, and overhead metrics."""

    results: list[ScenarioResult] = field(default_factory=list)
    precision: float = 1.0
    recall: float = 1.0
    false_alerts_per_hour: float = 0.0
    avg_detection_latency_sec: Optional[float] = None
    monitor_rss_mb: float = 0.0
    monitor_cpu_pct: float = 0.0


def available_scenarios() -> list[str]:
    """Return supported simulation scenario names."""
    return list(_SCENARIO_SCRIPTS.keys())


def run_scenario(
    scenario: str,
    interval_sec: float = 0.5,
    duration_sec: float = 14.0,
    db_path: Optional[Path] = None,
) -> ScenarioResult:
    """Spawn a controlled subprocess workload and monitor it with ProcessSentry."""
    if scenario not in _SCENARIO_SCRIPTS:
        raise ValueError(f"Unknown scenario: {scenario}")

    script = _SCENARIO_SCRIPTS[scenario]
    expected = EXPECTED_LEAK_METRICS[scenario]

    proc = subprocess.Popen(
        [sys.executable, "-c", script],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    tmp_ctx = None
    if db_path is None:
        tmp_ctx = tempfile.TemporaryDirectory(prefix="processsentry_test_")
        actual_db = Path(tmp_ctx.name) / "test.db"
    else:
        actual_db = db_path

    detector_cfg = DetectorConfig(
        baseline_window_size=40,
        detect_window_size=10,
        min_baseline_samples=6,
        min_detect_samples=5,
        persistence_ticks=4,
    )
    config = SentryConfig(
        sample_interval_sec=interval_sec,
        db_path=actual_db,
        detector=detector_cfg,
    )

    storage = SQLiteStorage(actual_db)
    monitor = ResourceMonitor(config=config, storage=storage)
    start_ts = time.time()
    detected_metrics: list[str] = []
    first_expected_ts: Optional[float] = None
    false_alerts = 0
    sample_count = 0

    try:
        ticks = monitor.run_sync(
            pids=[proc.pid],
            duration_sec=duration_sec,
        )
        for tick in ticks:
            sample_count += len(tick.samples)
            for alert in tick.alerts:
                if alert.is_resolution:
                    continue
                m_name = alert.anomaly.metric.value
                if m_name not in detected_metrics:
                    detected_metrics.append(m_name)
                if expected is not None and alert.anomaly.metric == expected:
                    if first_expected_ts is None:
                        first_expected_ts = alert.anomaly.detected_ts
                else:
                    # Only count alerts on unexpected metrics as false alerts for non-leak scenarios
                    if expected is None:
                        false_alerts += 1
    finally:
        monitor.close()
        storage.close()
        proc.terminate()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5.0)
        if tmp_ctx is not None:
            tmp_ctx.cleanup()

    elapsed = time.time() - start_ts
    if expected is None:
        passed = len(detected_metrics) == 0
        latency = None
    else:
        passed = expected.value in detected_metrics
        # Subtract the 4.2s intentional baseline warmup in the leak scripts when computing leak latency
        latency = (
            max(0.0, round((first_expected_ts - start_ts) - 4.2, 2))
            if first_expected_ts is not None
            else None
        )

    return ScenarioResult(
        scenario=scenario,
        expected_metric=expected.value if expected else None,
        detected_metrics=detected_metrics,
        passed=passed,
        detection_latency_sec=latency,
        false_alerts=false_alerts,
        sample_count=sample_count,
        duration_sec=round(elapsed, 2),
    )


def run_benchmark_suite(
    scenarios: Optional[list[str]] = None,
    interval_sec: float = 0.5,
    duration_sec: float = 14.0,
) -> BenchmarkSummary:
    """Run multiple controlled scenarios and compute precision/recall/overhead."""
    chosen = scenarios or available_scenarios()
    self_proc = psutil.Process(os.getpid())
    self_proc.cpu_percent(interval=None)

    results: list[ScenarioResult] = []
    tp = 0
    fp = 0
    fn = 0
    total_false_alerts = 0
    total_duration = 0.0
    latencies: list[float] = []

    for sc in chosen:
        res = run_scenario(sc, interval_sec=interval_sec, duration_sec=duration_sec)
        results.append(res)
        total_duration += res.duration_sec
        total_false_alerts += res.false_alerts

        if res.expected_metric is not None:
            if res.expected_metric in res.detected_metrics:
                tp += 1
            else:
                fn += 1
        else:
            fp += len(res.detected_metrics)

        if res.detection_latency_sec is not None:
            latencies.append(res.detection_latency_sec)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    hours = total_duration / 3600.0
    false_per_hour = (total_false_alerts / hours) if hours > 0 else 0.0
    avg_latency = (sum(latencies) / len(latencies)) if latencies else None

    monitor_rss_mb = round(self_proc.memory_info().rss / (1024 * 1024), 2)
    monitor_cpu_pct = round(self_proc.cpu_percent(interval=None), 2)

    return BenchmarkSummary(
        results=results,
        precision=round(precision, 3),
        recall=round(recall, 3),
        false_alerts_per_hour=round(false_per_hour, 2),
        avg_detection_latency_sec=round(avg_latency, 2) if avg_latency is not None else None,
        monitor_rss_mb=monitor_rss_mb,
        monitor_cpu_pct=monitor_cpu_pct,
    )
