"""Sustained anomaly and resource leak detection using MAD, slope, and correlation."""

from __future__ import annotations

import statistics
from typing import Optional

from processsentry.baseline import BaselineEngine
from processsentry.config import DetectorConfig, MetricThreshold
from processsentry.models import (
    AlertEvent,
    AnomalyRecord,
    MetricEvaluation,
    MetricName,
    ProcessInstance,
    ProcessSample,
    Severity,
)
from processsentry.storage import SQLiteStorage


def compute_ols_slope_per_min(points: list[tuple[float, float]]) -> float:
    """Compute ordinary least-squares slope in units per minute over (ts_sec, value)."""
    n = len(points)
    if n < 2:
        return 0.0
    t0 = points[0][0]
    xs = [(t - t0) / 60.0 for t, _ in points]
    ys = [v for _, v in points]
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n
    denom = sum((x - mean_x) ** 2 for x in xs)
    if denom <= 1e-12:
        return 0.0
    numer = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
    return numer / denom


def compute_monotonic_ratio(values: list[float]) -> float:
    """Return fraction of non-decreasing steps on a 3-point smoothed series.

    Smoothing suppresses sawtooth GC oscillations while preserving true upward
    or downward trends.
    """
    if len(values) < 2:
        return 0.0
    if len(values) >= 4:
        series = [
            (values[i] + values[i + 1] + values[i + 2]) / 3.0
            for i in range(len(values) - 2)
        ]
    else:
        series = values
    if len(series) < 2:
        return 0.0
    non_dec = sum(1 for i in range(1, len(series)) if series[i] >= series[i - 1])
    return non_dec / (len(series) - 1)


def compute_tail_active_growth(
    points: list[tuple[float, float]],
    tail_size: int = 4,
) -> tuple[bool, float]:
    """Verify the recent tail is still actively growing rather than sitting on a plateau.

    Rejects flat plateaus (tiny range in the last `tail_size` points) while allowing
    sawtooth GC leaks whose longer 6-point tail OLS trend remains upward.
    """
    if len(points) < tail_size:
        return True, compute_ols_slope_per_min(points)
    window_gain = points[-1][1] - points[0][1]
    if window_gain <= 0:
        return False, 0.0

    tail = points[-tail_size:]
    tail_vals = [v for _, v in tail]
    tail_range = max(tail_vals) - min(tail_vals)
    if tail_range < 0.10 * window_gain:
        return False, 0.0

    trend_tail = points[-min(6, len(points)) :]
    tail_slope = compute_ols_slope_per_min(trend_tail)
    tail_dt_min = max((trend_tail[-1][0] - trend_tail[0][0]) / 60.0, 1e-6)
    tail_ols_gain = tail_slope * tail_dt_min
    return (tail_ols_gain >= 0.10 * window_gain and tail_slope > 0.0), tail_slope


def compute_effective_scale(
    median: float, mad: float, threshold: MetricThreshold
) -> float:
    """Compute noise-floored robust scale sigma_eff from MAD."""
    scaled_mad = 1.4826 * mad
    return max(scaled_mad, threshold.rel_floor * abs(median), threshold.abs_floor)


def _metric_label(metric: MetricName, handle_kind: str = "handle") -> str:
    if metric == MetricName.RSS_MB:
        return "Memory (RSS)"
    if metric == MetricName.HANDLES:
        return "Open file descriptors" if handle_kind == "fd" else "Open handles"
    if metric == MetricName.THREADS:
        return "Thread count"
    if metric == MetricName.CHILD_COUNT:
        return "Child process count"
    if metric == MetricName.IO_WRITE_KBPS:
        return "Disk write rate"
    if metric == MetricName.IO_READ_KBPS:
        return "Disk read rate"
    return metric.value


def build_diagnosis(
    primary_metric: MetricName,
    correlated_metrics: list[MetricName],
    cpu_avg: Optional[float],
    handle_kind: str,
) -> tuple[str, str]:
    """Generate human-readable diagnosis and investigation recommendation."""
    cpu_low = cpu_avg is not None and cpu_avg < 20.0
    cpu_note = (
        f"CPU usage remains low ({cpu_avg:.1f}%)."
        if cpu_low
        else ("CPU usage is elevated." if cpu_avg is not None else "CPU baseline still warming.")
    )

    active_set = {primary_metric, *correlated_metrics}
    if MetricName.RSS_MB in active_set and MetricName.HANDLES in active_set:
        diagnosis = (
            f"Memory and {_metric_label(MetricName.HANDLES, handle_kind).lower()} "
            f"have continuously increased. {cpu_note} "
            "The process exhibits a persistent multi-resource leak pattern."
        )
        rec = (
            "Investigate file/socket lifecycle management, unclosed connections, "
            "and in-memory object retention."
        )
        return diagnosis, rec

    if primary_metric == MetricName.RSS_MB:
        diagnosis = f"Sustained memory growth detected. {cpu_note}"
        rec = "Investigate memory retention, unbounded caches, and object lifecycles."
    elif primary_metric == MetricName.HANDLES:
        label = _metric_label(MetricName.HANDLES, handle_kind)
        diagnosis = f"Sustained growth in {label.lower()} detected. {cpu_note}"
        rec = "Check file, socket, and resource handle cleanup (missing close()/context managers)."
    elif primary_metric == MetricName.THREADS:
        diagnosis = f"Unexpected sustained thread count growth detected. {cpu_note}"
        rec = "Check thread pool bounds, unjoined worker threads, and task spawning loops."
    elif primary_metric == MetricName.CHILD_COUNT:
        diagnosis = f"Child process accumulation detected. {cpu_note}"
        rec = "Check subprocess spawning/reaping (wait()/communicate()) and worker supervision."
    elif primary_metric in (MetricName.IO_WRITE_KBPS, MetricName.IO_READ_KBPS):
        direction = "write" if primary_metric == MetricName.IO_WRITE_KBPS else "read"
        diagnosis = f"Sustained abnormal disk {direction} I/O growth detected. {cpu_note}"
        rec = "Check verbose logging, unbuffered flush loops, or runaway file/temp writes."
    else:
        diagnosis = f"Sustained growth detected for {primary_metric.value}. {cpu_note}"
        rec = "Inspect resource allocation lifecycle for this process."

    return diagnosis, rec


class AnomalyDetector:
    """Evaluates process samples against adaptive baselines to detect sustained leaks."""

    def __init__(
        self,
        config: DetectorConfig,
        baseline_engine: BaselineEngine,
        storage: Optional[SQLiteStorage] = None,
    ) -> None:
        self._config = config
        self._baseline = baseline_engine
        self._storage = storage
        self._consecutive_hits: dict[tuple[str, MetricName], int] = {}
        self._consecutive_clear: dict[tuple[str, MetricName], int] = {}
        self._onset_ts: dict[tuple[str, MetricName], float] = {}
        self._active_anomalies: dict[tuple[str, MetricName], AnomalyRecord] = {}
        self._last_alert_ts: dict[tuple[str, MetricName], float] = {}

    def recover_instance(self, instance_id: str) -> None:
        """Restore active anomalies from SQLite after a restart."""
        if self._storage is None:
            return
        for rec in self._storage.get_anomalies(instance_id, active_only=True):
            key = (instance_id, rec.metric)
            self._active_anomalies[key] = rec
            self._onset_ts[key] = rec.started_ts
            self._consecutive_hits[key] = self._config.persistence_ticks

    def evaluate_sample(
        self,
        instance: ProcessInstance,
        sample: ProcessSample,
    ) -> tuple[list[MetricEvaluation], list[AlertEvent]]:
        """Evaluate all configured metrics for a single sample.

        Returns (metric_evaluations, emitted_alerts).
        """
        inst_id = instance.instance_id
        evaluations: list[MetricEvaluation] = []
        triggered_metrics: list[MetricName] = []

        for metric, threshold in self._config.thresholds.items():
            ev = self._evaluate_metric(inst_id, sample, metric, threshold)
            if ev is not None:
                evaluations.append(ev)
                if ev.is_anomalous:
                    triggered_metrics.append(metric)

        alerts: list[AlertEvent] = []
        cpu_avg = self._baseline.get_recent_cpu_avg(inst_id)

        for ev in evaluations:
            key = (inst_id, ev.metric)
            if ev.is_anomalous:
                correlated = [m for m in triggered_metrics if m != ev.metric]
                diagnosis, rec = build_diagnosis(
                    ev.metric, correlated, cpu_avg, instance.handle_kind
                )
                active = self._active_anomalies.get(key)
                if active is None:
                    started = self._onset_ts.get(key, sample.ts_wall)
                    rec_obj = AnomalyRecord(
                        instance_id=inst_id,
                        metric=ev.metric,
                        started_ts=started,
                        detected_ts=sample.ts_wall,
                        severity=ev.severity,
                        score=ev.score,
                        initial_value=ev.baseline_median,
                        current_value=ev.current_value,
                        slope_per_min=ev.slope_per_min,
                        diagnosis=diagnosis,
                        recommendation=rec,
                    )
                    if self._storage is not None:
                        self._storage.insert_anomaly(rec_obj)
                    self._active_anomalies[key] = rec_obj
                    self._last_alert_ts[key] = sample.ts_wall
                    alerts.append(
                        AlertEvent(
                            instance=instance,
                            anomaly=rec_obj,
                            is_resolution=False,
                            correlated_metrics=correlated,
                        )
                    )
                else:
                    escalated = (
                        active.severity == Severity.WARNING
                        and ev.severity == Severity.CRITICAL
                    )
                    active.severity = ev.severity
                    active.score = max(active.score, ev.score)
                    active.current_value = ev.current_value
                    active.slope_per_min = ev.slope_per_min
                    active.diagnosis = diagnosis
                    active.recommendation = rec
                    if self._storage is not None and active.id is not None:
                        self._storage.update_anomaly(active)

                    last_ts = self._last_alert_ts.get(key, 0.0)
                    if escalated or (sample.ts_wall - last_ts >= self._config.alert_cooldown_sec):
                        self._last_alert_ts[key] = sample.ts_wall
                        alerts.append(
                            AlertEvent(
                                instance=instance,
                                anomaly=active,
                                is_resolution=False,
                                correlated_metrics=correlated,
                            )
                        )
            else:
                active = self._active_anomalies.get(key)
                if active is not None and self._consecutive_clear.get(key, 0) >= self._config.persistence_ticks:
                    active.resolved_ts = sample.ts_wall
                    active.current_value = ev.current_value
                    if self._storage is not None and active.id is not None:
                        self._storage.update_anomaly(active)
                    self._active_anomalies.pop(key, None)
                    self._onset_ts.pop(key, None)
                    self._baseline.set_frozen(inst_id, ev.metric, frozen=False)
                    alerts.append(
                        AlertEvent(
                            instance=instance,
                            anomaly=active,
                            is_resolution=True,
                        )
                    )

        return evaluations, alerts

    def get_active_anomalies(self, instance_id: str) -> list[AnomalyRecord]:
        """Return currently active anomalies for an instance."""
        return [
            rec
            for (iid, _), rec in self._active_anomalies.items()
            if iid == instance_id
        ]

    def _evaluate_metric(
        self,
        instance_id: str,
        sample: ProcessSample,
        metric: MetricName,
        threshold: MetricThreshold,
    ) -> Optional[MetricEvaluation]:
        state = self._baseline.get_baseline(instance_id, metric)
        if state is None or len(state.window) < self._config.min_baseline_samples:
            return None

        points = self._baseline.get_detect_window(instance_id, metric)
        if len(points) < self._config.min_detect_samples:
            return None

        curr_val = sample.get_metric_value(metric)
        if curr_val is None:
            return None

        sigma_eff = compute_effective_scale(state.median, state.mad, threshold)
        z_curr = (curr_val - state.median) / sigma_eff

        values = [v for _, v in points]
        tail_vals = values[-min(3, len(values)) :]
        tail_median = float(statistics.median(tail_vals))
        z_tail = (tail_median - state.median) / sigma_eff

        slope_per_min = compute_ols_slope_per_min(points)
        mono_ratio = compute_monotonic_ratio(values)
        tail_growing, _ = compute_tail_active_growth(points)

        abs_change = curr_val - state.median
        pct_change = abs_change / max(abs(state.median), 1e-6)

        practically_significant = (
            abs_change >= threshold.min_abs_delta
            and pct_change >= threshold.min_pct_delta
        )
        trending_up = (
            slope_per_min > 0.0
            and mono_ratio >= self._config.min_monotonic_ratio
            and values[-1] > values[0]
            and tail_growing
        )

        key = (instance_id, metric)

        # Watch condition freezes baseline early so slow leaks cannot poison their baseline
        if z_curr >= threshold.z_watch and practically_significant and slope_per_min > 0.0:
            self._baseline.set_frozen(instance_id, metric, frozen=True)
            self._onset_ts.setdefault(key, sample.ts_wall)
        elif key not in self._active_anomalies and z_curr < threshold.z_watch:
            self._baseline.set_frozen(instance_id, metric, frozen=False)
            self._onset_ts.pop(key, None)

        tick_suspect = (
            z_curr >= threshold.z_warn
            and z_tail >= threshold.z_warn
            and practically_significant
            and trending_up
        )

        if tick_suspect:
            hits = self._consecutive_hits.get(key, 0) + 1
            self._consecutive_hits[key] = hits
            self._consecutive_clear[key] = 0
        else:
            hits = 0
            self._consecutive_hits[key] = 0
            if z_curr < threshold.z_watch:
                self._consecutive_clear[key] = self._consecutive_clear.get(key, 0) + 1
            else:
                self._consecutive_clear[key] = 0

        is_anomalous = hits >= self._config.persistence_ticks
        score = self._compute_score(
            instance_id=instance_id,
            z_score=z_curr,
            pct_change=pct_change,
            hits=hits,
            slope_per_min=slope_per_min,
            practically_significant=practically_significant,
        )

        if is_anomalous:
            severity = (
                Severity.CRITICAL
                if (z_curr >= threshold.z_critical or score >= 75.0)
                else Severity.WARNING
            )
        elif z_curr >= threshold.z_watch and practically_significant and slope_per_min > 0.0:
            severity = Severity.WATCH
        else:
            severity = Severity.NORMAL

        return MetricEvaluation(
            metric=metric,
            current_value=curr_val,
            baseline_median=state.median,
            baseline_mad=state.mad,
            effective_scale=sigma_eff,
            z_score=z_curr,
            slope_per_min=slope_per_min,
            monotonic_ratio=mono_ratio,
            pct_change=pct_change,
            abs_change=abs_change,
            severity=severity,
            score=score,
            consecutive_hits=hits,
            is_anomalous=is_anomalous,
        )

    def _compute_score(
        self,
        instance_id: str,
        z_score: float,
        pct_change: float,
        hits: int,
        slope_per_min: float,
        practically_significant: bool,
    ) -> float:
        if z_score <= 0 or slope_per_min <= 0 or not practically_significant:
            return 0.0
        z_part = min(z_score / 10.0, 1.0) * 35.0
        persist_part = min(hits / max(self._config.persistence_ticks * 2, 1), 1.0) * 25.0
        growth_part = min(pct_change / 1.0, 1.0) * 25.0
        cpu_avg = self._baseline.get_recent_cpu_avg(instance_id)
        silent_bonus = 15.0 if (cpu_avg is not None and cpu_avg < 20.0) else 5.0
        return round(min(100.0, z_part + persist_part + growth_part + silent_bonus), 1)
