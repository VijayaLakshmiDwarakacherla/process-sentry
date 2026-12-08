"""Configuration dataclasses and default thresholds for ProcessSentry."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from processsentry.models import MetricName


@dataclass(frozen=True, slots=True)
class MetricThreshold:
    """Per-metric noise floors and practical significance limits."""

    rel_floor: float
    abs_floor: float
    min_abs_delta: float
    min_pct_delta: float
    z_watch: float = 2.2
    z_warn: float = 3.0
    z_critical: float = 6.0


DEFAULT_METRIC_THRESHOLDS: dict[MetricName, MetricThreshold] = {
    MetricName.RSS_MB: MetricThreshold(
        rel_floor=0.03,
        abs_floor=4.0,
        min_abs_delta=10.0,
        min_pct_delta=0.10,
    ),
    MetricName.HANDLES: MetricThreshold(
        rel_floor=0.05,
        abs_floor=3.0,
        min_abs_delta=5.0,
        min_pct_delta=0.15,
    ),
    MetricName.THREADS: MetricThreshold(
        rel_floor=0.05,
        abs_floor=2.0,
        min_abs_delta=3.0,
        min_pct_delta=0.20,
    ),
    MetricName.CHILD_COUNT: MetricThreshold(
        rel_floor=0.0,
        abs_floor=1.0,
        min_abs_delta=2.0,
        min_pct_delta=0.25,
    ),
    MetricName.IO_WRITE_KBPS: MetricThreshold(
        rel_floor=0.25,
        abs_floor=64.0,
        min_abs_delta=256.0,
        min_pct_delta=0.50,
    ),
    MetricName.IO_READ_KBPS: MetricThreshold(
        rel_floor=0.25,
        abs_floor=64.0,
        min_abs_delta=256.0,
        min_pct_delta=0.50,
    ),
}


@dataclass(slots=True)
class DetectorConfig:
    """Tunable parameters for BaselineEngine and AnomalyDetector."""

    baseline_window_size: int = 60
    detect_window_size: int = 12
    min_baseline_samples: int = 8
    min_detect_samples: int = 5
    persistence_ticks: int = 4
    min_monotonic_ratio: float = 0.60
    alert_cooldown_sec: float = 30.0
    thresholds: dict[MetricName, MetricThreshold] = field(
        default_factory=lambda: dict(DEFAULT_METRIC_THRESHOLDS)
    )


def default_db_path() -> Path:
    """Return the default local SQLite path under ~/.processsentry/history.db."""
    return Path.home() / ".processsentry" / "history.db"


@dataclass(slots=True)
class SentryConfig:
    """Top-level configuration for a ProcessSentry monitoring session."""

    sample_interval_sec: float = 2.0
    db_path: Path = field(default_factory=default_db_path)
    include_children: bool = False
    detector: DetectorConfig = field(default_factory=DetectorConfig)
