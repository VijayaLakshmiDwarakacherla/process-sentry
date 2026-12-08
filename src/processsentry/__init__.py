"""ProcessSentry — Local-first process resource leak and anomaly detector."""

__version__ = "0.1.0"

from processsentry.config import DetectorConfig, MetricThreshold, SentryConfig
from processsentry.models import (
    AlertEvent,
    AnomalyRecord,
    BaselineState,
    MetricName,
    ProcessInstance,
    ProcessSample,
    ProcessStatus,
    Severity,
)

__all__ = [
    "__version__",
    "AlertEvent",
    "AnomalyRecord",
    "BaselineState",
    "DetectorConfig",
    "MetricName",
    "MetricThreshold",
    "ProcessInstance",
    "ProcessSample",
    "ProcessStatus",
    "SentryConfig",
    "Severity",
]
