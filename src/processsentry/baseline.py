"""Adaptive per-process baseline learning engine using rolling median and MAD."""

from __future__ import annotations

from collections import deque
import statistics
from typing import Optional

from processsentry.config import DetectorConfig
from processsentry.models import BaselineState, MetricName, ProcessSample
from processsentry.storage import SQLiteStorage


def compute_median_and_mad(values: list[float]) -> tuple[float, float]:
    """Return (median, MAD) for a non-empty list of floats."""
    if not values:
        return 0.0, 0.0
    med = float(statistics.median(values))
    deviations = [abs(v - med) for v in values]
    mad = float(statistics.median(deviations))
    return med, mad


class BaselineEngine:
    """Maintains bounded per-(instance, metric) baselines and detection windows."""

    def __init__(
        self,
        config: DetectorConfig,
        storage: Optional[SQLiteStorage] = None,
    ) -> None:
        self._config = config
        self._storage = storage
        self._baselines: dict[str, dict[MetricName, BaselineState]] = {}
        self._detect_windows: dict[str, dict[MetricName, deque[tuple[float, float]]]] = {}
        self._cpu_windows: dict[str, deque[float]] = {}

    def recover_instance(self, instance_id: str) -> bool:
        """Reload persisted baselines and recent samples from SQLite on restart.

        Returns True if any prior state was recovered.
        """
        if self._storage is None:
            return False

        loaded = self._storage.load_baselines(instance_id)
        if loaded:
            self._baselines[instance_id] = loaded

        recent_samples = self._storage.get_samples(
            instance_id,
            limit=self._config.detect_window_size,
            newest_first=True,
        )
        if not loaded and not recent_samples:
            return False

        recent_samples.reverse()
        det_map = self._detect_windows.setdefault(instance_id, {})
        cpu_win = self._cpu_windows.setdefault(
            instance_id, deque(maxlen=self._config.detect_window_size)
        )
        for sample in recent_samples:
            if sample.cpu_pct is not None:
                cpu_win.append(sample.cpu_pct)
            for metric in self._config.thresholds:
                val = sample.get_metric_value(metric)
                if val is None:
                    continue
                dq = det_map.setdefault(
                    metric, deque(maxlen=self._config.detect_window_size)
                )
                dq.append((sample.ts_wall, val))
        return True

    def ingest_sample(self, sample: ProcessSample, persist_baselines: bool = True) -> None:
        """Update detection windows and non-frozen baselines from a new sample."""
        inst_id = sample.instance_id
        if sample.cpu_pct is not None:
            cpu_win = self._cpu_windows.setdefault(
                inst_id, deque(maxlen=self._config.detect_window_size)
            )
            cpu_win.append(sample.cpu_pct)

        base_map = self._baselines.setdefault(inst_id, {})
        det_map = self._detect_windows.setdefault(inst_id, {})

        for metric in self._config.thresholds:
            val = sample.get_metric_value(metric)
            if val is None:
                continue

            dq = det_map.setdefault(metric, deque(maxlen=self._config.detect_window_size))
            dq.append((sample.ts_wall, val))

            state = base_map.get(metric)
            if state is None:
                state = BaselineState(instance_id=inst_id, metric=metric)
                base_map[metric] = state

            if not state.frozen:
                state.window.append(val)
                if len(state.window) > self._config.baseline_window_size:
                    del state.window[: len(state.window) - self._config.baseline_window_size]
                med, mad = compute_median_and_mad(state.window)
                state.median = med
                state.mad = mad
                state.updated_ts = sample.ts_wall
                if persist_baselines and self._storage is not None:
                    self._storage.upsert_baseline(state)

    def get_baseline(self, instance_id: str, metric: MetricName) -> Optional[BaselineState]:
        """Return the BaselineState for an instance and metric if available."""
        return self._baselines.get(instance_id, {}).get(metric)

    def get_detect_window(
        self, instance_id: str, metric: MetricName
    ) -> list[tuple[float, float]]:
        """Return chronological (ts_wall, value) points in the recent detection window."""
        dq = self._detect_windows.get(instance_id, {}).get(metric)
        return list(dq) if dq else []

    def get_recent_cpu_avg(self, instance_id: str) -> Optional[float]:
        """Return average recent CPU utilization (%) if samples exist."""
        cpu_win = self._cpu_windows.get(instance_id)
        if not cpu_win:
            return None
        return sum(cpu_win) / len(cpu_win)

    def set_frozen(
        self,
        instance_id: str,
        metric: MetricName,
        frozen: bool,
        persist: bool = True,
    ) -> None:
        """Freeze or unfreeze baseline updates to prevent leak poisoning."""
        state = self._baselines.get(instance_id, {}).get(metric)
        if state is None or state.frozen == frozen:
            return
        state.frozen = frozen
        if persist and self._storage is not None:
            self._storage.upsert_baseline(state)
