"""SQLite persistence layer (WAL mode) for ProcessSentry history & crash recovery."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Iterable, Optional

from processsentry.models import (
    AnomalyRecord,
    BaselineState,
    MetricName,
    ProcessInstance,
    ProcessSample,
    ProcessStatus,
    Severity,
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS process_instances (
    instance_id TEXT PRIMARY KEY,
    pid INTEGER NOT NULL,
    ppid INTEGER,
    parent_instance_id TEXT,
    name TEXT NOT NULL,
    exe TEXT,
    cmdline TEXT NOT NULL,
    create_time_ms INTEGER NOT NULL,
    platform TEXT NOT NULL,
    handle_kind TEXT NOT NULL,
    first_seen_ts REAL NOT NULL,
    last_seen_ts REAL NOT NULL,
    status TEXT NOT NULL,
    terminated_ts REAL
);

CREATE INDEX IF NOT EXISTS idx_instances_pid ON process_instances(pid);
CREATE INDEX IF NOT EXISTS idx_instances_status ON process_instances(status);

CREATE TABLE IF NOT EXISTS samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    instance_id TEXT NOT NULL,
    pid INTEGER NOT NULL,
    ts_wall REAL NOT NULL,
    ts_mono REAL NOT NULL,
    rss_bytes INTEGER,
    vms_bytes INTEGER,
    pss_bytes INTEGER,
    cpu_pct REAL,
    threads INTEGER,
    handles INTEGER,
    child_count INTEGER,
    io_read_bps REAL,
    io_write_bps REAL,
    fd_breakdown_json TEXT,
    access_flags INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (instance_id) REFERENCES process_instances(instance_id)
);

CREATE INDEX IF NOT EXISTS idx_samples_instance_ts ON samples(instance_id, ts_wall);

CREATE TABLE IF NOT EXISTS baselines (
    instance_id TEXT NOT NULL,
    metric TEXT NOT NULL,
    window_json TEXT NOT NULL,
    median REAL NOT NULL,
    mad REAL NOT NULL,
    frozen INTEGER NOT NULL DEFAULT 0,
    updated_ts REAL NOT NULL,
    PRIMARY KEY (instance_id, metric),
    FOREIGN KEY (instance_id) REFERENCES process_instances(instance_id)
);

CREATE TABLE IF NOT EXISTS anomalies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    instance_id TEXT NOT NULL,
    metric TEXT NOT NULL,
    started_ts REAL NOT NULL,
    detected_ts REAL NOT NULL,
    resolved_ts REAL,
    severity TEXT NOT NULL,
    score REAL NOT NULL,
    initial_value REAL NOT NULL,
    current_value REAL NOT NULL,
    slope_per_min REAL NOT NULL,
    diagnosis TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    FOREIGN KEY (instance_id) REFERENCES process_instances(instance_id)
);

CREATE INDEX IF NOT EXISTS idx_anomalies_instance ON anomalies(instance_id, detected_ts);
"""


class SQLiteStorage:
    """Thread/process-safe WAL SQLite store for process instances, samples, baselines, and anomalies."""

    def __init__(self, db_path: Path | str) -> None:
        self._db_path = str(db_path)
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._db_path, timeout=15.0)
        self._conn.row_factory = sqlite3.Row
        self._init_pragmas_and_schema()

    def _init_pragmas_and_schema(self) -> None:
        if self._db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._conn.executescript(SCHEMA_SQL)
        self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()

    def __enter__(self) -> "SQLiteStorage":
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def upsert_instance(self, inst: ProcessInstance) -> None:
        """Insert or update a ProcessInstance record."""
        self._conn.execute(
            """
            INSERT INTO process_instances (
                instance_id, pid, ppid, parent_instance_id, name, exe, cmdline,
                create_time_ms, platform, handle_kind, first_seen_ts, last_seen_ts,
                status, terminated_ts
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(instance_id) DO UPDATE SET
                ppid = excluded.ppid,
                parent_instance_id = COALESCE(process_instances.parent_instance_id, excluded.parent_instance_id),
                last_seen_ts = excluded.last_seen_ts,
                status = excluded.status,
                terminated_ts = excluded.terminated_ts
            """,
            (
                inst.instance_id,
                inst.pid,
                inst.ppid,
                inst.parent_instance_id,
                inst.name,
                inst.exe,
                inst.cmdline,
                inst.create_time_ms,
                inst.platform,
                inst.handle_kind,
                inst.first_seen_ts,
                inst.last_seen_ts,
                inst.status.value,
                inst.terminated_ts,
            ),
        )
        self._conn.commit()

    def mark_terminated(self, instance_id: str, terminated_ts: float) -> None:
        """Mark a process instance as terminated."""
        self._conn.execute(
            """
            UPDATE process_instances
            SET status = ?, terminated_ts = ?, last_seen_ts = MAX(last_seen_ts, ?)
            WHERE instance_id = ?
            """,
            (ProcessStatus.TERMINATED.value, terminated_ts, terminated_ts, instance_id),
        )
        self._conn.commit()

    def insert_sample(self, sample: ProcessSample) -> None:
        """Persist a single ProcessSample."""
        self.insert_samples_batch([sample])

    def insert_samples_batch(self, samples: Iterable[ProcessSample]) -> None:
        """Persist a batch of ProcessSample rows in one transaction."""
        rows = [
            (
                s.instance_id,
                s.pid,
                s.ts_wall,
                s.ts_mono,
                s.rss_bytes,
                s.vms_bytes,
                s.pss_bytes,
                s.cpu_pct,
                s.threads,
                s.handles,
                s.child_count,
                s.io_read_bps,
                s.io_write_bps,
                json.dumps(s.fd_breakdown) if s.fd_breakdown is not None else None,
                s.access_flags,
            )
            for s in samples
        ]
        if not rows:
            return
        self._conn.executemany(
            """
            INSERT INTO samples (
                instance_id, pid, ts_wall, ts_mono, rss_bytes, vms_bytes, pss_bytes,
                cpu_pct, threads, handles, child_count, io_read_bps, io_write_bps,
                fd_breakdown_json, access_flags
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        self._conn.commit()

    def upsert_baseline(self, state: BaselineState) -> None:
        """Persist a BaselineState for crash recovery."""
        self._conn.execute(
            """
            INSERT INTO baselines (
                instance_id, metric, window_json, median, mad, frozen, updated_ts
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(instance_id, metric) DO UPDATE SET
                window_json = excluded.window_json,
                median = excluded.median,
                mad = excluded.mad,
                frozen = excluded.frozen,
                updated_ts = excluded.updated_ts
            """,
            (
                state.instance_id,
                state.metric.value,
                json.dumps(state.window),
                state.median,
                state.mad,
                1 if state.frozen else 0,
                state.updated_ts,
            ),
        )
        self._conn.commit()

    def load_baselines(self, instance_id: str) -> dict[MetricName, BaselineState]:
        """Load persisted BaselineState records for an instance."""
        rows = self._conn.execute(
            "SELECT * FROM baselines WHERE instance_id = ?",
            (instance_id,),
        ).fetchall()
        result: dict[MetricName, BaselineState] = {}
        for row in rows:
            metric = MetricName(row["metric"])
            result[metric] = BaselineState(
                instance_id=row["instance_id"],
                metric=metric,
                window=json.loads(row["window_json"]),
                median=float(row["median"]),
                mad=float(row["mad"]),
                frozen=bool(row["frozen"]),
                updated_ts=float(row["updated_ts"]),
            )
        return result

    def insert_anomaly(self, anomaly: AnomalyRecord) -> int:
        """Insert a new AnomalyRecord and return its row ID."""
        cur = self._conn.execute(
            """
            INSERT INTO anomalies (
                instance_id, metric, started_ts, detected_ts, resolved_ts,
                severity, score, initial_value, current_value, slope_per_min,
                diagnosis, recommendation
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                anomaly.instance_id,
                anomaly.metric.value,
                anomaly.started_ts,
                anomaly.detected_ts,
                anomaly.resolved_ts,
                anomaly.severity.value,
                anomaly.score,
                anomaly.initial_value,
                anomaly.current_value,
                anomaly.slope_per_min,
                anomaly.diagnosis,
                anomaly.recommendation,
            ),
        )
        self._conn.commit()
        anomaly.id = int(cur.lastrowid)
        return anomaly.id

    def update_anomaly(self, anomaly: AnomalyRecord) -> None:
        """Update an existing AnomalyRecord (current_value, severity, resolved_ts, etc.)."""
        if anomaly.id is None:
            raise ValueError("Cannot update AnomalyRecord without id")
        self._conn.execute(
            """
            UPDATE anomalies
            SET resolved_ts = ?, severity = ?, score = ?, current_value = ?,
                slope_per_min = ?, diagnosis = ?, recommendation = ?
            WHERE id = ?
            """,
            (
                anomaly.resolved_ts,
                anomaly.severity.value,
                anomaly.score,
                anomaly.current_value,
                anomaly.slope_per_min,
                anomaly.diagnosis,
                anomaly.recommendation,
                anomaly.id,
            ),
        )
        self._conn.commit()

    def get_instance(self, instance_id: str) -> Optional[ProcessInstance]:
        """Fetch a ProcessInstance by instance_id."""
        row = self._conn.execute(
            "SELECT * FROM process_instances WHERE instance_id = ?",
            (instance_id,),
        ).fetchone()
        return self._row_to_instance(row) if row else None

    def find_instances(
        self,
        pid: Optional[int] = None,
        name: Optional[str] = None,
        active_only: bool = False,
    ) -> list[ProcessInstance]:
        """Query recorded process instances ordered by most recently seen."""
        clauses: list[str] = []
        params: list[object] = []
        if pid is not None:
            clauses.append("pid = ?")
            params.append(pid)
        if name is not None:
            clauses.append("LOWER(name) LIKE ?")
            params.append(f"%{name.lower()}%")
        if active_only:
            clauses.append("status = ?")
            params.append(ProcessStatus.ACTIVE.value)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._conn.execute(
            f"SELECT * FROM process_instances {where_sql} ORDER BY last_seen_ts DESC",
            params,
        ).fetchall()
        return [self._row_to_instance(r) for r in rows]

    def get_samples(
        self,
        instance_id: str,
        limit: Optional[int] = None,
        newest_first: bool = False,
    ) -> list[ProcessSample]:
        """Fetch samples for an instance_id."""
        order = "DESC" if newest_first else "ASC"
        limit_sql = f"LIMIT {int(limit)}" if limit is not None else ""
        rows = self._conn.execute(
            f"SELECT * FROM samples WHERE instance_id = ? ORDER BY ts_wall {order}, id {order} {limit_sql}",
            (instance_id,),
        ).fetchall()
        return [self._row_to_sample(r) for r in rows]

    def get_anomalies(
        self,
        instance_id: str,
        active_only: bool = False,
    ) -> list[AnomalyRecord]:
        """Fetch anomaly records for an instance_id."""
        extra = "AND resolved_ts IS NULL" if active_only else ""
        rows = self._conn.execute(
            f"SELECT * FROM anomalies WHERE instance_id = ? {extra} ORDER BY detected_ts ASC, id ASC",
            (instance_id,),
        ).fetchall()
        return [self._row_to_anomaly(r) for r in rows]

    @staticmethod
    def _row_to_instance(row: sqlite3.Row) -> ProcessInstance:
        return ProcessInstance(
            instance_id=row["instance_id"],
            pid=int(row["pid"]),
            ppid=row["ppid"],
            parent_instance_id=row["parent_instance_id"],
            name=row["name"],
            exe=row["exe"],
            cmdline=row["cmdline"],
            create_time_ms=int(row["create_time_ms"]),
            platform=row["platform"],
            handle_kind=row["handle_kind"],
            first_seen_ts=float(row["first_seen_ts"]),
            last_seen_ts=float(row["last_seen_ts"]),
            status=ProcessStatus(row["status"]),
            terminated_ts=row["terminated_ts"],
        )

    @staticmethod
    def _row_to_sample(row: sqlite3.Row) -> ProcessSample:
        fd_json = row["fd_breakdown_json"]
        return ProcessSample(
            instance_id=row["instance_id"],
            pid=int(row["pid"]),
            ts_wall=float(row["ts_wall"]),
            ts_mono=float(row["ts_mono"]),
            rss_bytes=row["rss_bytes"],
            vms_bytes=row["vms_bytes"],
            pss_bytes=row["pss_bytes"],
            cpu_pct=row["cpu_pct"],
            threads=row["threads"],
            handles=row["handles"],
            child_count=row["child_count"],
            io_read_bps=row["io_read_bps"],
            io_write_bps=row["io_write_bps"],
            fd_breakdown=json.loads(fd_json) if fd_json else None,
            access_flags=int(row["access_flags"]),
        )

    @staticmethod
    def _row_to_anomaly(row: sqlite3.Row) -> AnomalyRecord:
        return AnomalyRecord(
            id=int(row["id"]),
            instance_id=row["instance_id"],
            metric=MetricName(row["metric"]),
            started_ts=float(row["started_ts"]),
            detected_ts=float(row["detected_ts"]),
            resolved_ts=row["resolved_ts"],
            severity=Severity(row["severity"]),
            score=float(row["score"]),
            initial_value=float(row["initial_value"]),
            current_value=float(row["current_value"]),
            slope_per_min=float(row["slope_per_min"]),
            diagnosis=row["diagnosis"],
            recommendation=row["recommendation"],
        )
