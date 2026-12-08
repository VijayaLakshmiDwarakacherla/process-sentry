"""Core domain models for ProcessSentry."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from typing import Optional


class ProcessStatus(StrEnum):
    """Lifecycle status of an observed OS process instance."""

    ACTIVE = "active"
    TERMINATED = "terminated"


class MetricName(StrEnum):
    """Supported process resource metrics."""

    RSS_MB = "rss_mb"
    HANDLES = "handles"
    THREADS = "threads"
    CHILD_COUNT = "child_count"
    IO_WRITE_KBPS = "io_write_kbps"
    IO_READ_KBPS = "io_read_kbps"
    CPU_PCT = "cpu_pct"


class Severity(StrEnum):
    """Anomaly severity levels."""

    NORMAL = "NORMAL"
    WATCH = "WATCH"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"


class AccessFlag(IntEnum):
    """Bitmask indicating which OS metric groups were inaccessible."""

    NONE = 0
    MEMORY_DENIED = 1 << 0
    HANDLES_DENIED = 1 << 1
    THREADS_DENIED = 1 << 2
    IO_DENIED = 1 << 3
    CHILDREN_DENIED = 1 << 4
    EXE_DENIED = 1 << 5
    CMDLINE_DENIED = 1 << 6


@dataclass(slots=True)
class ProcessInstance:
    """Unique OS process instance keyed against PID reuse."""

    instance_id: str
    pid: int
    ppid: Optional[int]
    parent_instance_id: Optional[str]
    name: str
    exe: Optional[str]
    cmdline: str
    create_time_ms: int
    platform: str
    handle_kind: str
    first_seen_ts: float
    last_seen_ts: float
    status: ProcessStatus = ProcessStatus.ACTIVE
    terminated_ts: Optional[float] = None


@dataclass(slots=True)
class ProcessSample:
    """Single point-in-time resource snapshot for a ProcessInstance."""

    instance_id: str
    pid: int
    ts_wall: float
    ts_mono: float
    rss_bytes: Optional[int] = None
    vms_bytes: Optional[int] = None
    pss_bytes: Optional[int] = None
    cpu_pct: Optional[float] = None
    threads: Optional[int] = None
    handles: Optional[int] = None
    child_count: Optional[int] = None
    io_read_bps: Optional[float] = None
    io_write_bps: Optional[float] = None
    fd_breakdown: Optional[dict[str, int]] = None
    access_flags: int = AccessFlag.NONE

    def get_metric_value(self, metric: MetricName) -> Optional[float]:
        """Return the normalized numeric value for the given metric."""
        if metric == MetricName.RSS_MB:
            return None if self.rss_bytes is None else self.rss_bytes / (1024.0 * 1024.0)
        if metric == MetricName.HANDLES:
            return None if self.handles is None else float(self.handles)
        if metric == MetricName.THREADS:
            return None if self.threads is None else float(self.threads)
        if metric == MetricName.CHILD_COUNT:
            return None if self.child_count is None else float(self.child_count)
        if metric == MetricName.IO_WRITE_KBPS:
            return None if self.io_write_bps is None else self.io_write_bps / 1024.0
        if metric == MetricName.IO_READ_KBPS:
            return None if self.io_read_bps is None else self.io_read_bps / 1024.0
        if metric == MetricName.CPU_PCT:
            return self.cpu_pct
        return None


@dataclass(slots=True)
class BaselineState:
    """Adaptive per-(instance, metric) rolling baseline state."""

    instance_id: str
    metric: MetricName
    window: list[float] = field(default_factory=list)
    median: float = 0.0
    mad: float = 0.0
    frozen: bool = False
    updated_ts: float = 0.0


@dataclass(slots=True)
class MetricEvaluation:
    """Result of evaluating one metric at a single tick."""

    metric: MetricName
    current_value: float
    baseline_median: float
    baseline_mad: float
    effective_scale: float
    z_score: float
    slope_per_min: float
    monotonic_ratio: float
    pct_change: float
    abs_change: float
    severity: Severity
    score: float
    consecutive_hits: int
    is_anomalous: bool


@dataclass(slots=True)
class AnomalyRecord:
    """Persisted or active anomaly/leak episode."""

    instance_id: str
    metric: MetricName
    started_ts: float
    detected_ts: float
    severity: Severity
    score: float
    initial_value: float
    current_value: float
    slope_per_min: float
    diagnosis: str
    recommendation: str
    resolved_ts: Optional[float] = None
    id: Optional[int] = None


@dataclass(slots=True)
class AlertEvent:
    """Alert emitted by AlertManager after deduplication/cooldown checks."""

    instance: ProcessInstance
    anomaly: AnomalyRecord
    is_resolution: bool = False
    correlated_metrics: list[MetricName] = field(default_factory=list)
