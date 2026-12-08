"""Unit tests for BaselineEngine and AnomalyDetector."""

from __future__ import annotations

from processsentry.baseline import BaselineEngine, compute_median_and_mad
from processsentry.config import DetectorConfig
from processsentry.detector import AnomalyDetector
from processsentry.models import (
    MetricName,
    ProcessInstance,
    ProcessSample,
    Severity,
)


def _make_instance(instance_id: str = "inst-1", pid: int = 1001) -> ProcessInstance:
    return ProcessInstance(
        instance_id=instance_id,
        pid=pid,
        ppid=1,
        parent_instance_id=None,
        name="python.exe",
        exe="/usr/bin/python",
        cmdline="python app.py",
        create_time_ms=1_700_000_000_000,
        platform="linux",
        handle_kind="fd",
        first_seen_ts=1000.0,
        last_seen_ts=1000.0,
    )


def _make_sample(
    ts: float,
    rss_mb: float = 100.0,
    handles: int = 24,
    threads: int = 4,
    cpu_pct: float = 3.0,
    instance_id: str = "inst-1",
    pid: int = 1001,
) -> ProcessSample:
    return ProcessSample(
        instance_id=instance_id,
        pid=pid,
        ts_wall=ts,
        ts_mono=ts,
        rss_bytes=int(rss_mb * 1024 * 1024),
        vms_bytes=int(rss_mb * 2 * 1024 * 1024),
        cpu_pct=cpu_pct,
        threads=threads,
        handles=handles,
        child_count=0,
        io_read_bps=0.0,
        io_write_bps=0.0,
    )


def test_median_and_mad_flat_series() -> None:
    med, mad = compute_median_and_mad([50.0, 50.0, 50.0, 50.0])
    assert med == 50.0
    assert mad == 0.0


def test_normal_application_produces_no_alerts() -> None:
    cfg = DetectorConfig(min_baseline_samples=6, min_detect_samples=5, persistence_ticks=3)
    engine = BaselineEngine(cfg)
    detector = AnomalyDetector(cfg, engine)
    inst = _make_instance()

    alerts = []
    # Slight realistic oscillation around 120 MB and 24 handles
    for i in range(30):
        rss = 120.0 + ((i % 4) - 1.5) * 1.5
        handles = 24 + (i % 2)
        sample = _make_sample(1000.0 + i * 2.0, rss_mb=rss, handles=handles, cpu_pct=8.0)
        engine.ingest_sample(sample, persist_baselines=False)
        _, emitted = detector.evaluate_sample(inst, sample)
        alerts.extend(emitted)

    assert alerts == []


def test_gradual_memory_leak_detected_and_baseline_frozen() -> None:
    cfg = DetectorConfig(min_baseline_samples=6, min_detect_samples=5, persistence_ticks=3)
    engine = BaselineEngine(cfg)
    detector = AnomalyDetector(cfg, engine)
    inst = _make_instance()

    alerts = []
    # 10 healthy baseline samples at ~100 MB
    for i in range(10):
        sample = _make_sample(1000.0 + i * 2.0, rss_mb=100.0 + (i % 2), cpu_pct=4.0)
        engine.ingest_sample(sample, persist_baselines=False)
        _, emitted = detector.evaluate_sample(inst, sample)
        alerts.extend(emitted)
    assert alerts == []

    # Gradual sustained memory leak (+6 MB per tick)
    for j in range(1, 12):
        sample = _make_sample(1020.0 + j * 2.0, rss_mb=100.0 + j * 6.0, cpu_pct=4.0)
        engine.ingest_sample(sample, persist_baselines=False)
        _, emitted = detector.evaluate_sample(inst, sample)
        alerts.extend(emitted)

    rss_alerts = [a for a in alerts if a.anomaly.metric == MetricName.RSS_MB and not a.is_resolution]
    assert len(rss_alerts) >= 1
    first = rss_alerts[0]
    assert first.anomaly.severity in (Severity.WARNING, Severity.CRITICAL)
    assert "CPU usage remains low" in first.anomaly.diagnosis

    # Baseline must have frozen near ~100 MB instead of poisoning up to 166 MB
    b_state = engine.get_baseline(inst.instance_id, MetricName.RSS_MB)
    assert b_state is not None
    assert b_state.frozen is True
    assert b_state.median < 115.0


def test_temporary_memory_spike_suppressed() -> None:
    cfg = DetectorConfig(min_baseline_samples=6, min_detect_samples=5, persistence_ticks=3)
    engine = BaselineEngine(cfg)
    detector = AnomalyDetector(cfg, engine)
    inst = _make_instance()

    alerts = []
    # Healthy baseline
    for i in range(10):
        s = _make_sample(1000.0 + i * 2.0, rss_mb=100.0)
        engine.ingest_sample(s, persist_baselines=False)
        _, emitted = detector.evaluate_sample(inst, s)
        alerts.extend(emitted)

    # 2-tick temporary spike (100 -> 260 -> 260 -> 102)
    for k, spike_rss in enumerate([260.0, 260.0, 102.0, 101.0, 100.0]):
        s = _make_sample(1020.0 + k * 2.0, rss_mb=spike_rss)
        engine.ingest_sample(s, persist_baselines=False)
        _, emitted = detector.evaluate_sample(inst, s)
        alerts.extend(emitted)

    assert alerts == []
    b_state = engine.get_baseline(inst.instance_id, MetricName.RSS_MB)
    assert b_state is not None
    assert b_state.frozen is False


def test_file_handle_leak_and_correlation() -> None:
    cfg = DetectorConfig(min_baseline_samples=6, min_detect_samples=5, persistence_ticks=3)
    engine = BaselineEngine(cfg)
    detector = AnomalyDetector(cfg, engine)
    inst = _make_instance()

    alerts = []
    for i in range(8):
        s = _make_sample(1000.0 + i * 2.0, rss_mb=80.0, handles=20, cpu_pct=2.0)
        engine.ingest_sample(s, persist_baselines=False)
        _, emitted = detector.evaluate_sample(inst, s)
        alerts.extend(emitted)

    # Simultaneous handle + memory growth
    for j in range(1, 12):
        s = _make_sample(
            1016.0 + j * 2.0,
            rss_mb=80.0 + j * 5.0,
            handles=20 + j * 6,
            cpu_pct=2.5,
        )
        engine.ingest_sample(s, persist_baselines=False)
        _, emitted = detector.evaluate_sample(inst, s)
        alerts.extend(emitted)

    metrics_alerted = {a.anomaly.metric for a in alerts if not a.is_resolution}
    assert MetricName.HANDLES in metrics_alerted
    assert MetricName.RSS_MB in metrics_alerted
    assert any("multi-resource leak" in a.anomaly.diagnosis.lower() for a in alerts)


def test_cache_plateau_does_not_false_alert() -> None:
    cfg = DetectorConfig(min_baseline_samples=6, min_detect_samples=5, persistence_ticks=4)
    engine = BaselineEngine(cfg)
    detector = AnomalyDetector(cfg, engine)
    inst = _make_instance()

    alerts = []
    for i in range(8):
        s = _make_sample(1000.0 + i * 2.0, rss_mb=50.0)
        engine.ingest_sample(s, persist_baselines=False)
        _, emitted = detector.evaluate_sample(inst, s)
        alerts.extend(emitted)

    # One-time cache allocation jumps to 140 MB and stays flat
    for j in range(10):
        s = _make_sample(1016.0 + j * 2.0, rss_mb=140.0)
        engine.ingest_sample(s, persist_baselines=False)
        _, emitted = detector.evaluate_sample(inst, s)
        alerts.extend(emitted)

    assert alerts == []


def test_sawtooth_gc_leak_detected() -> None:
    cfg = DetectorConfig(min_baseline_samples=6, min_detect_samples=5, persistence_ticks=4)
    engine = BaselineEngine(cfg)
    detector = AnomalyDetector(cfg, engine)
    inst = _make_instance()

    alerts = []
    for i in range(8):
        s = _make_sample(1000.0 + i * 2.0, rss_mb=50.0, cpu_pct=5.0)
        engine.ingest_sample(s, persist_baselines=False)
        _, emitted = detector.evaluate_sample(inst, s)
        alerts.extend(emitted)

    # Oscillates (+8, -4) per pair so floor climbs steadily while raw diffs alternate
    rss = 50.0
    for j in range(16):
        rss += 8.0 if j % 2 == 0 else -4.0
        s = _make_sample(1016.0 + j * 2.0, rss_mb=rss, cpu_pct=5.0)
        engine.ingest_sample(s, persist_baselines=False)
        _, emitted = detector.evaluate_sample(inst, s)
        alerts.extend(emitted)

    assert any(a.anomaly.metric == MetricName.RSS_MB and not a.is_resolution for a in alerts)
