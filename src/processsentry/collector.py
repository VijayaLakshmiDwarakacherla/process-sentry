"""OS-level cross-platform process discovery and resource collection."""

from __future__ import annotations

import hashlib
import os
import sys
import time
from pathlib import Path
from typing import Callable, Iterable, Optional

import psutil

from processsentry.models import (
    AccessFlag,
    ProcessInstance,
    ProcessSample,
    ProcessStatus,
)


def compute_instance_id(pid: int, create_time_ms: int, identity_tag: str) -> str:
    """Build a deterministic process instance ID resilient to PID reuse."""
    raw = f"{pid}:{create_time_ms}:{identity_tag}".encode("utf-8", errors="replace")
    return hashlib.sha256(raw).hexdigest()[:16]


def _default_handle_kind() -> str:
    return "handle" if sys.platform.startswith("win") else "fd"


def _read_linux_smaps_pss(pid: int) -> Optional[int]:
    """Read PSS (in bytes) from Linux /proc/<pid>/smaps_rollup when available."""
    if not sys.platform.startswith("linux"):
        return None
    path = Path(f"/proc/{pid}/smaps_rollup")
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("Pss:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1]) * 1024
    return None


def _read_linux_fd_breakdown(pid: int) -> Optional[dict[str, int]]:
    """Summarize Linux /proc/<pid>/fd targets into socket/pipe/file/other counts."""
    if not sys.platform.startswith("linux"):
        return None
    fd_dir = Path(f"/proc/{pid}/fd")
    counts = {"socket": 0, "pipe": 0, "file": 0, "other": 0}
    try:
        entries = list(fd_dir.iterdir())
    except OSError:
        return None
    for entry in entries:
        try:
            target = os.readlink(entry)
        except OSError:
            counts["other"] += 1
            continue
        if target.startswith("socket:"):
            counts["socket"] += 1
        elif target.startswith("pipe:"):
            counts["pipe"] += 1
        elif target.startswith("/"):
            counts["file"] += 1
        else:
            counts["other"] += 1
    return counts


class ProcessCollector:
    """Collects normalized OS metrics for targeted or discovered processes."""

    def __init__(
        self,
        platform_name: Optional[str] = None,
        process_factory: Callable[[int], psutil.Process] = psutil.Process,
    ) -> None:
        self._platform = platform_name or sys.platform
        self._process_factory = process_factory
        self._proc_cache: dict[int, psutil.Process] = {}
        self._active_instances: dict[str, ProcessInstance] = {}
        self._pid_to_instance: dict[int, str] = {}
        self._cpu_primed: set[str] = set()
        self._prev_io: dict[str, tuple[float, int, int]] = {}

    @property
    def active_instances(self) -> dict[str, ProcessInstance]:
        """Return currently tracked active process instances."""
        return dict(self._active_instances)

    def register_existing_instances(self, instances: Iterable[ProcessInstance]) -> None:
        """Seed collector identity registry (e.g., on monitor restart/recovery)."""
        for inst in instances:
            if inst.status == ProcessStatus.ACTIVE:
                self._active_instances[inst.instance_id] = inst
                self._pid_to_instance[inst.pid] = inst.instance_id

    def collect_targets(
        self,
        pids: Optional[list[int]] = None,
        name_filter: Optional[str] = None,
        include_children: bool = False,
        collect_all: bool = False,
    ) -> tuple[list[ProcessInstance], list[ProcessSample], list[ProcessInstance]]:
        """Collect samples for matching processes.

        Returns (active_or_new_instances, samples, newly_terminated_instances).
        """
        now_wall = time.time()
        target_pids = self._resolve_target_pids(
            pids=pids,
            name_filter=name_filter,
            include_children=include_children,
            collect_all=collect_all,
        )

        sampled_instances: list[ProcessInstance] = []
        samples: list[ProcessSample] = []
        terminated: list[ProcessInstance] = []
        seen_instance_ids: set[str] = set()

        for pid in target_pids:
            inst, sample, old_terminated = self._sample_pid(pid, now_wall)
            if old_terminated is not None:
                terminated.append(old_terminated)
            if inst is not None and sample is not None:
                sampled_instances.append(inst)
                samples.append(sample)
                seen_instance_ids.add(inst.instance_id)

        # Any previously active PID explicitly targeted (or previously tracked) that vanished
        tracked_pids = set(self._pid_to_instance.keys())
        if pids is not None and not include_children and not name_filter and not collect_all:
            check_pids = tracked_pids & set(pids)
        else:
            check_pids = tracked_pids

        for pid in list(check_pids):
            inst_id = self._pid_to_instance.get(pid)
            if inst_id is None or inst_id in seen_instance_ids:
                continue
            # Only mark terminated if the OS process is actually gone or replaced
            if not self._is_same_process_alive(pid, self._active_instances[inst_id]):
                term_inst = self._terminate_instance(inst_id, now_wall)
                if term_inst is not None:
                    terminated.append(term_inst)

        return sampled_instances, samples, terminated

    def _resolve_target_pids(
        self,
        pids: Optional[list[int]],
        name_filter: Optional[str],
        include_children: bool,
        collect_all: bool,
    ) -> list[int]:
        resolved: list[int] = []
        seen: set[int] = set()

        def _add_pid(p: int) -> None:
            if p not in seen:
                seen.add(p)
                resolved.append(p)

        if pids:
            for pid in pids:
                _add_pid(pid)
                if include_children:
                    for child_pid in self._safe_child_pids(pid):
                        _add_pid(child_pid)

        if name_filter or collect_all:
            needle = name_filter.lower() if name_filter else None
            for proc in psutil.process_iter(["pid", "name"]):
                try:
                    pid = proc.info["pid"]
                    pname = (proc.info.get("name") or "").lower()
                    if collect_all or (needle and needle in pname):
                        _add_pid(pid)
                        if include_children:
                            for child_pid in self._safe_child_pids(pid):
                                _add_pid(child_pid)
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue

        return resolved

    def _safe_child_pids(self, pid: int) -> list[int]:
        try:
            proc = self._get_or_create_proc(pid)
            return [c.pid for c in proc.children(recursive=True)]
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return []

    def _get_or_create_proc(self, pid: int) -> psutil.Process:
        proc = self._proc_cache.get(pid)
        if proc is not None:
            try:
                if proc.is_running():
                    return proc
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass
            self._proc_cache.pop(pid, None)
        proc = self._process_factory(pid)
        self._proc_cache[pid] = proc
        return proc

    def _is_same_process_alive(self, pid: int, inst: ProcessInstance) -> bool:
        try:
            proc = self._get_or_create_proc(pid)
            if not proc.is_running() or proc.status() == psutil.STATUS_ZOMBIE:
                return False
            curr_ct = int(round(proc.create_time() * 1000))
            return curr_ct == inst.create_time_ms
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            return False
        except psutil.AccessDenied:
            return True

    def _terminate_instance(self, instance_id: str, ts_wall: float) -> Optional[ProcessInstance]:
        inst = self._active_instances.pop(instance_id, None)
        if inst is None:
            return None
        if self._pid_to_instance.get(inst.pid) == instance_id:
            self._pid_to_instance.pop(inst.pid, None)
        self._proc_cache.pop(inst.pid, None)
        self._cpu_primed.discard(instance_id)
        self._prev_io.pop(instance_id, None)
        inst.status = ProcessStatus.TERMINATED
        inst.terminated_ts = ts_wall
        return inst

    def _sample_pid(
        self, pid: int, now_wall: float
    ) -> tuple[Optional[ProcessInstance], Optional[ProcessSample], Optional[ProcessInstance]]:
        old_terminated: Optional[ProcessInstance] = None
        try:
            proc = self._get_or_create_proc(pid)
            if proc.status() == psutil.STATUS_ZOMBIE:
                existing_id = self._pid_to_instance.get(pid)
                if existing_id:
                    old_terminated = self._terminate_instance(existing_id, now_wall)
                return None, None, old_terminated

            create_time_ms = int(round(proc.create_time() * 1000))
            name = proc.name()
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            existing_id = self._pid_to_instance.get(pid)
            if existing_id:
                old_terminated = self._terminate_instance(existing_id, now_wall)
            return None, None, old_terminated
        except psutil.AccessDenied:
            return None, None, None

        access_flags = AccessFlag.NONE
        exe: Optional[str] = None
        try:
            exe = proc.exe() or None
        except psutil.AccessDenied:
            access_flags |= AccessFlag.EXE_DENIED
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            existing_id = self._pid_to_instance.get(pid)
            if existing_id:
                old_terminated = self._terminate_instance(existing_id, now_wall)
            return None, None, old_terminated

        cmdline = ""
        try:
            parts = proc.cmdline()
            cmdline = " ".join(parts) if parts else name
        except psutil.AccessDenied:
            access_flags |= AccessFlag.CMDLINE_DENIED
            cmdline = name
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            existing_id = self._pid_to_instance.get(pid)
            if existing_id:
                old_terminated = self._terminate_instance(existing_id, now_wall)
            return None, None, old_terminated

        ppid: Optional[int] = None
        try:
            ppid = proc.ppid()
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
            ppid = None

        identity_tag = exe if exe else name
        instance_id = compute_instance_id(pid, create_time_ms, identity_tag)

        # Check for PID reuse against currently mapped instance for this PID
        prev_id = self._pid_to_instance.get(pid)
        if prev_id is not None and prev_id != instance_id:
            old_terminated = self._terminate_instance(prev_id, now_wall)
            # Refresh process handle so stale cached counters aren't reused
            proc = self._process_factory(pid)
            self._proc_cache[pid] = proc

        inst = self._active_instances.get(instance_id)
        if inst is None:
            parent_inst_id = self._resolve_parent_instance_id(ppid, create_time_ms)
            handle_kind = "handle" if hasattr(proc, "num_handles") else "fd"
            inst = ProcessInstance(
                instance_id=instance_id,
                pid=pid,
                ppid=ppid,
                parent_instance_id=parent_inst_id,
                name=name,
                exe=exe,
                cmdline=cmdline,
                create_time_ms=create_time_ms,
                platform=self._platform,
                handle_kind=handle_kind if handle_kind else _default_handle_kind(),
                first_seen_ts=now_wall,
                last_seen_ts=now_wall,
                status=ProcessStatus.ACTIVE,
            )
            self._active_instances[instance_id] = inst
            self._pid_to_instance[pid] = instance_id
        else:
            inst.last_seen_ts = now_wall
            if inst.parent_instance_id is None:
                inst.parent_instance_id = self._resolve_parent_instance_id(ppid, create_time_ms)

        now_mono = time.monotonic()

        # Memory
        rss_bytes: Optional[int] = None
        vms_bytes: Optional[int] = None
        try:
            mem = proc.memory_info()
            rss_bytes = int(mem.rss)
            vms_bytes = int(mem.vms)
        except psutil.AccessDenied:
            access_flags |= AccessFlag.MEMORY_DENIED
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            term = self._terminate_instance(instance_id, now_wall)
            return None, None, term or old_terminated

        pss_bytes = _read_linux_smaps_pss(pid)

        # CPU (prime on first tick)
        cpu_pct: Optional[float] = None
        try:
            if instance_id not in self._cpu_primed:
                proc.cpu_percent(interval=None)
                self._cpu_primed.add(instance_id)
                cpu_pct = None
            else:
                cpu_pct = float(proc.cpu_percent(interval=None))
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
            cpu_pct = None

        # Threads
        threads: Optional[int] = None
        try:
            threads = int(proc.num_threads())
        except psutil.AccessDenied:
            access_flags |= AccessFlag.THREADS_DENIED
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            term = self._terminate_instance(instance_id, now_wall)
            return None, None, term or old_terminated

        # Handles / FDs
        handles: Optional[int] = None
        try:
            if hasattr(proc, "num_handles"):
                handles = int(proc.num_handles())
            elif hasattr(proc, "num_fds"):
                handles = int(proc.num_fds())
        except psutil.AccessDenied:
            access_flags |= AccessFlag.HANDLES_DENIED
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            term = self._terminate_instance(instance_id, now_wall)
            return None, None, term or old_terminated

        fd_breakdown = _read_linux_fd_breakdown(pid)

        # Direct child count
        child_count: Optional[int] = None
        try:
            child_count = len(proc.children(recursive=False))
        except psutil.AccessDenied:
            access_flags |= AccessFlag.CHILDREN_DENIED
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            term = self._terminate_instance(instance_id, now_wall)
            return None, None, term or old_terminated

        # Disk I/O rates
        io_read_bps: Optional[float] = None
        io_write_bps: Optional[float] = None
        try:
            io = proc.io_counters()
            prev = self._prev_io.get(instance_id)
            curr_read = int(io.read_bytes)
            curr_write = int(io.write_bytes)
            if prev is not None:
                prev_mono, prev_read, prev_write = prev
                dt = now_mono - prev_mono
                if dt > 0:
                    if curr_read >= prev_read:
                        io_read_bps = (curr_read - prev_read) / dt
                    if curr_write >= prev_write:
                        io_write_bps = (curr_write - prev_write) / dt
            self._prev_io[instance_id] = (now_mono, curr_read, curr_write)
        except psutil.AccessDenied:
            access_flags |= AccessFlag.IO_DENIED
        except (AttributeError, NotImplementedError):
            pass
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            term = self._terminate_instance(instance_id, now_wall)
            return None, None, term or old_terminated

        sample = ProcessSample(
            instance_id=instance_id,
            pid=pid,
            ts_wall=now_wall,
            ts_mono=now_mono,
            rss_bytes=rss_bytes,
            vms_bytes=vms_bytes,
            pss_bytes=pss_bytes,
            cpu_pct=cpu_pct,
            threads=threads,
            handles=handles,
            child_count=child_count,
            io_read_bps=io_read_bps,
            io_write_bps=io_write_bps,
            fd_breakdown=fd_breakdown,
            access_flags=int(access_flags),
        )
        return inst, sample, old_terminated

    def _resolve_parent_instance_id(
        self, ppid: Optional[int], child_create_time_ms: int
    ) -> Optional[str]:
        if ppid is None or ppid <= 0:
            return None
        parent_id = self._pid_to_instance.get(ppid)
        if parent_id is None:
            return None
        parent = self._active_instances.get(parent_id)
        if parent is not None and parent.create_time_ms <= child_create_time_ms:
            return parent_id
        return None
