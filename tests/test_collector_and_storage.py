"""Tests for ProcessCollector lifecycle, PID reuse, permissions, and SQLite recovery."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import time

import psutil

from processsentry.collector import ProcessCollector, compute_instance_id
from processsentry.config import DetectorConfig, SentryConfig
from processsentry.models import AccessFlag, MetricName, ProcessStatus
from processsentry.monitor import ResourceMonitor
from processsentry.storage import SQLiteStorage


def test_collect_current_process_real_metrics() -> None:
    collector = ProcessCollector()
    pid = os.getpid()

    instances1, samples1, term1 = collector.collect_targets(pids=[pid])
    assert term1 == []
    assert len(instances1) == 1
    assert len(samples1) == 1
    # First tick primes CPU
    assert samples1[0].cpu_pct is None
    assert samples1[0].rss_bytes is not None and samples1[0].rss_bytes > 0
    assert samples1[0].threads is not None and samples1[0].threads >= 1
    assert samples1[0].handles is not None and samples1[0].handles >= 1

    instances2, samples2, _ = collector.collect_targets(pids=[pid])
    assert len(instances2) == 1
    assert instances2[0].instance_id == instances1[0].instance_id
    assert samples2[0].cpu_pct is not None


def test_process_termination_handled_safely(tmp_path: Path) -> None:
    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(1.0)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    db_path = tmp_path / "term.db"
    mon = ResourceMonitor(SentryConfig(sample_interval_sec=0.2, db_path=db_path))
    try:
        t1 = mon.step(pids=[proc.pid])
        assert len(t1.instances) == 1
        inst_id = t1.instances[0].instance_id

        proc.terminate()
        proc.wait(timeout=5.0)
        time.sleep(0.05)

        t2 = mon.step(pids=[proc.pid])
        assert t2.instances == []
        assert len(t2.terminated) == 1
        assert t2.terminated[0].instance_id == inst_id

        stored = mon.storage.get_instance(inst_id)
        assert stored is not None
        assert stored.status == ProcessStatus.TERMINATED
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5.0)
        mon.close()


def test_pid_reuse_distinguishes_new_process() -> None:
    """Simulate OS reusing PID 4242 with a newer create_time and executable."""

    class FakeProc:
        def __init__(self, pid: int, ct: float, name: str, exe: str, rss: int) -> None:
            self.pid = pid
            self._ct = ct
            self._name = name
            self._exe = exe
            self._rss = rss
            self.alive = True

        def status(self) -> str:
            return psutil.STATUS_RUNNING

        def is_running(self) -> bool:
            return self.alive

        def create_time(self) -> float:
            return self._ct

        def name(self) -> str:
            return self._name

        def exe(self) -> str:
            return self._exe

        def cmdline(self) -> list[str]:
            return [self._exe]

        def ppid(self) -> int:
            return 1

        def memory_info(self):
            return type("Mem", (), {"rss": self._rss, "vms": self._rss * 2})()

        def cpu_percent(self, interval=None) -> float:
            return 2.0

        def num_threads(self) -> int:
            return 4

        def num_handles(self) -> int:
            return 20

        def children(self, recursive: bool = False) -> list:
            return []

        def io_counters(self):
            return type("IO", (), {"read_bytes": 100, "write_bytes": 200})()

    p1 = FakeProc(4242, 1000.0, "worker_a", "/bin/worker_a", 50 * 1024 * 1024)
    p2 = FakeProc(4242, 2000.0, "worker_b", "/bin/worker_b", 500 * 1024 * 1024)
    current = {"proc": p1}

    collector = ProcessCollector(process_factory=lambda pid: current["proc"])
    insts1, _, term1 = collector.collect_targets(pids=[4242])
    assert term1 == []
    assert len(insts1) == 1
    id1 = insts1[0].instance_id

    # Simulate old process exiting and PID 4242 getting reassigned to p2
    p1.alive = False
    current["proc"] = p2
    insts2, samples2, term2 = collector.collect_targets(pids=[4242])
    assert len(term2) == 1
    assert term2[0].instance_id == id1
    assert term2[0].status == ProcessStatus.TERMINATED
    assert len(insts2) == 1
    assert insts2[0].instance_id != id1
    assert insts2[0].name == "worker_b"
    assert samples2[0].rss_bytes == 500 * 1024 * 1024


def test_restricted_permissions_continue_other_processes() -> None:
    """AccessDenied on restricted process/fields must not crash or halt accessible targets."""

    class RestrictedProc:
        def __init__(self, pid: int) -> None:
            self.pid = pid

        def status(self) -> str:
            return psutil.STATUS_RUNNING

        def is_running(self) -> bool:
            return True

        def create_time(self) -> float:
            return 5000.0

        def name(self) -> str:
            return "protected.exe"

        def exe(self) -> str:
            raise psutil.AccessDenied(self.pid)

        def cmdline(self) -> list[str]:
            raise psutil.AccessDenied(self.pid)

        def ppid(self) -> int:
            return 1

        def memory_info(self):
            return type("Mem", (), {"rss": 64 * 1024 * 1024, "vms": 128 * 1024 * 1024})()

        def cpu_percent(self, interval=None) -> float:
            raise psutil.AccessDenied(self.pid)

        def num_threads(self) -> int:
            return 2

        def num_handles(self) -> int:
            raise psutil.AccessDenied(self.pid)

        def children(self, recursive: bool = False) -> list:
            raise psutil.AccessDenied(self.pid)

        def io_counters(self):
            raise psutil.AccessDenied(self.pid)

    def selective_ctor(pid: int):
        if pid == 999991:
            return RestrictedProc(pid)
        return psutil.Process(pid)

    collector = ProcessCollector(process_factory=selective_ctor)
    instances, samples, _ = collector.collect_targets(pids=[999991, os.getpid()])
    assert len(instances) == 2
    by_pid = {s.pid: s for s in samples}
    assert by_pid[999991].rss_bytes == 64 * 1024 * 1024
    assert by_pid[999991].handles is None
    assert by_pid[999991].access_flags & AccessFlag.HANDLES_DENIED
    assert by_pid[999991].access_flags & AccessFlag.IO_DENIED
    assert by_pid[os.getpid()].handles is not None


def test_monitor_restart_recovers_stored_history(tmp_path: Path) -> None:
    """When monitor restarts, active instances reload frozen baselines and leak onset timestamps."""
    db_path = tmp_path / "recover.db"
    cfg = SentryConfig(
        sample_interval_sec=0.5,
        db_path=db_path,
        detector=DetectorConfig(
            min_baseline_samples=6, min_detect_samples=5, persistence_ticks=3
        ),
    )

    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(15.0)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        mon1 = ResourceMonitor(cfg)
        tick = mon1.step(pids=[proc.pid])
        inst = tick.instances[0]
        inst_id = inst.instance_id

        # Simulate baseline + leak samples before crash/restart
        from processsentry.models import ProcessSample

        for i in range(8):
            s = ProcessSample(
                instance_id=inst_id,
                pid=proc.pid,
                ts_wall=2000.0 + i * 2.0,
                ts_mono=100.0 + i * 2.0,
                rss_bytes=int(100 * 1024 * 1024),
                cpu_pct=2.0,
                threads=2,
                handles=20,
                child_count=0,
            )
            mon1.storage.insert_sample(s)
            mon1.baseline_engine.ingest_sample(s, persist_baselines=True)
            mon1.detector.evaluate_sample(inst, s)

        for j in range(1, 8):
            s = ProcessSample(
                instance_id=inst_id,
                pid=proc.pid,
                ts_wall=2016.0 + j * 2.0,
                ts_mono=116.0 + j * 2.0,
                rss_bytes=int((100 + j * 8) * 1024 * 1024),
                cpu_pct=2.0,
                threads=2,
                handles=20,
                child_count=0,
            )
            mon1.storage.insert_sample(s)
            mon1.baseline_engine.ingest_sample(s, persist_baselines=True)
            mon1.detector.evaluate_sample(inst, s)

        prior_anomalies = mon1.storage.get_anomalies(inst_id, active_only=True)
        assert len(prior_anomalies) == 1
        onset_before = prior_anomalies[0].started_ts
        mon1.close()

        # Restart a fresh monitor against the same SQLite DB
        mon2 = ResourceMonitor(cfg)
        recovered = mon2.recover_active_instances()
        assert any(r.instance_id == inst_id for r in recovered)

        b_state = mon2.baseline_engine.get_baseline(inst_id, MetricName.RSS_MB)
        assert b_state is not None
        assert b_state.frozen is True
        assert b_state.median < 115.0

        active_after = mon2.detector.get_active_anomalies(inst_id)
        assert len(active_after) == 1
        assert active_after[0].started_ts == onset_before
        mon2.close()
    finally:
        proc.terminate()
        proc.wait(timeout=5.0)


def test_compute_instance_id_deterministic() -> None:
    a = compute_instance_id(123, 999999, "/usr/bin/python")
    b = compute_instance_id(123, 999999, "/usr/bin/python")
    c = compute_instance_id(123, 999998, "/usr/bin/python")
    assert a == b
    assert a != c
