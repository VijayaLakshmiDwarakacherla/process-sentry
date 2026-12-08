"""Asynchronous resource sampling monitor coordinating collection, baselines, and alerts."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import time
from typing import Callable, Optional

from processsentry.baseline import BaselineEngine
from processsentry.collector import ProcessCollector
from processsentry.config import SentryConfig
from processsentry.detector import AnomalyDetector
from processsentry.models import (
    AlertEvent,
    MetricEvaluation,
    ProcessInstance,
    ProcessSample,
    ProcessStatus,
)
from processsentry.storage import SQLiteStorage


@dataclass(slots=True)
class TickResult:
    """Output produced by a single monitoring tick."""

    ts_wall: float
    instances: list[ProcessInstance] = field(default_factory=list)
    samples: list[ProcessSample] = field(default_factory=list)
    terminated: list[ProcessInstance] = field(default_factory=list)
    evaluations: dict[str, list[MetricEvaluation]] = field(default_factory=dict)
    alerts: list[AlertEvent] = field(default_factory=list)


class ResourceMonitor:
    """Coordinates process collection, SQLite persistence, baselines, and anomaly detection."""

    def __init__(
        self,
        config: SentryConfig,
        storage: Optional[SQLiteStorage] = None,
        collector: Optional[ProcessCollector] = None,
    ) -> None:
        self._config = config
        self._owns_storage = storage is None
        self._storage = storage or SQLiteStorage(config.db_path)
        self._collector = collector or ProcessCollector()
        self._baseline = BaselineEngine(config.detector, storage=self._storage)
        self._detector = AnomalyDetector(
            config.detector, baseline_engine=self._baseline, storage=self._storage
        )
        self._recovered_ids: set[str] = set()
        self._stop_requested = False

    @property
    def storage(self) -> SQLiteStorage:
        """Return underlying SQLiteStorage."""
        return self._storage

    @property
    def baseline_engine(self) -> BaselineEngine:
        """Return BaselineEngine instance."""
        return self._baseline

    @property
    def detector(self) -> AnomalyDetector:
        """Return AnomalyDetector instance."""
        return self._detector

    def close(self) -> None:
        """Close owned storage resources."""
        if self._owns_storage:
            self._storage.close()

    def request_stop(self) -> None:
        """Signal the async monitoring loop to stop gracefully."""
        self._stop_requested = True

    def recover_active_instances(self) -> list[ProcessInstance]:
        """Reload previously active instances from SQLite into collector/baseline/detector."""
        active = self._storage.find_instances(active_only=True)
        self._collector.register_existing_instances(active)
        for inst in active:
            self._ensure_recovered(inst.instance_id)
        return active

    def _ensure_recovered(self, instance_id: str) -> None:
        if instance_id in self._recovered_ids:
            return
        self._baseline.recover_instance(instance_id)
        self._detector.recover_instance(instance_id)
        self._recovered_ids.add(instance_id)

    def step(
        self,
        pids: Optional[list[int]] = None,
        name_filter: Optional[str] = None,
        collect_all: bool = False,
    ) -> TickResult:
        """Execute one synchronous collection + detection + persistence cycle."""
        now_wall = time.time()
        instances, samples, terminated = self._collector.collect_targets(
            pids=pids,
            name_filter=name_filter,
            include_children=self._config.include_children,
            collect_all=collect_all,
        )

        for term_inst in terminated:
            self._storage.mark_terminated(
                term_inst.instance_id, term_inst.terminated_ts or now_wall
            )

        for inst in instances:
            self._storage.upsert_instance(inst)
            self._ensure_recovered(inst.instance_id)

        if samples:
            self._storage.insert_samples_batch(samples)

        inst_by_id = {inst.instance_id: inst for inst in instances}
        evaluations: dict[str, list[MetricEvaluation]] = {}
        all_alerts: list[AlertEvent] = []

        for sample in samples:
            inst = inst_by_id[sample.instance_id]
            self._baseline.ingest_sample(sample, persist_baselines=True)
            evals, alerts = self._detector.evaluate_sample(inst, sample)
            evaluations[sample.instance_id] = evals
            all_alerts.extend(alerts)

        return TickResult(
            ts_wall=now_wall,
            instances=instances,
            samples=samples,
            terminated=terminated,
            evaluations=evaluations,
            alerts=all_alerts,
        )

    def _next_sleep_duration(
        self,
        tick_start: float,
        start_mono: float,
        duration_sec: Optional[float],
    ) -> Optional[float]:
        """Compute remaining sleep time for the tick, or None if duration expired."""
        if duration_sec is not None and (time.monotonic() - start_mono) >= duration_sec:
            return None
        elapsed_tick = time.monotonic() - tick_start
        sleep_for = max(0.0, self._config.sample_interval_sec - elapsed_tick)
        if duration_sec is not None:
            remaining = duration_sec - (time.monotonic() - start_mono)
            if remaining <= 0:
                return None
            sleep_for = min(sleep_for, remaining)
        return sleep_for

    def run_sync(
        self,
        pids: Optional[list[int]] = None,
        name_filter: Optional[str] = None,
        collect_all: bool = False,
        duration_sec: Optional[float] = None,
        stop_when_empty: bool = False,
        on_tick: Optional[Callable[[TickResult], None]] = None,
    ) -> list[TickResult]:
        """Run the synchronous monitoring loop without requiring an event loop."""
        self._stop_requested = False
        self.recover_active_instances()
        results: list[TickResult] = []
        start_mono = time.monotonic()

        while not self._stop_requested:
            tick_start = time.monotonic()
            tick = self.step(pids=pids, name_filter=name_filter, collect_all=collect_all)
            results.append(tick)
            if on_tick is not None:
                on_tick(tick)
            if stop_when_empty and not tick.instances:
                break
            sleep_for = self._next_sleep_duration(tick_start, start_mono, duration_sec)
            if sleep_for is None:
                break
            if sleep_for > 0:
                time.sleep(sleep_for)

        return results

    async def run(
        self,
        pids: Optional[list[int]] = None,
        name_filter: Optional[str] = None,
        collect_all: bool = False,
        duration_sec: Optional[float] = None,
        stop_when_empty: bool = False,
        on_tick: Optional[Callable[[TickResult], None]] = None,
    ) -> list[TickResult]:
        """Run the async monitoring loop until duration expires, stop requested, or targets exit."""
        self._stop_requested = False
        self.recover_active_instances()
        results: list[TickResult] = []
        start_mono = time.monotonic()

        while not self._stop_requested:
            tick_start = time.monotonic()
            tick = self.step(pids=pids, name_filter=name_filter, collect_all=collect_all)
            results.append(tick)
            if on_tick is not None:
                on_tick(tick)

            if stop_when_empty and not tick.instances:
                break

            sleep_for = self._next_sleep_duration(tick_start, start_mono, duration_sec)
            if sleep_for is None:
                break
            if sleep_for > 0:
                await asyncio.sleep(sleep_for)

        return results
