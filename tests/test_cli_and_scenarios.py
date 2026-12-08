"""End-to-end integration tests for reporting, CLI, and controlled leak scenarios."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

from typer.testing import CliRunner

from processsentry.cli import app
from processsentry.config import SentryConfig
from processsentry.monitor import ResourceMonitor
from processsentry.reporter import build_diagnostic_report, export_report_json
from processsentry.scenarios import run_benchmark_suite


def test_diagnostic_report_and_json_export(tmp_path: Path) -> None:
    db_path = tmp_path / "rep.db"
    json_path = tmp_path / "out" / "report.json"

    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(5.0)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    mon = ResourceMonitor(SentryConfig(sample_interval_sec=0.2, db_path=db_path))
    try:
        t1 = mon.step(pids=[proc.pid])
        mon.step(pids=[proc.pid])
        inst = t1.instances[0]
        report = build_diagnostic_report(mon.storage, inst)
        assert report.pid == proc.pid
        assert report.sample_count == 2
        assert report.metrics["rss_mb"].current is not None

        saved = export_report_json(report, json_path)
        assert saved.exists()
        payload = json.loads(saved.read_text(encoding="utf-8"))
        assert payload["pid"] == proc.pid
        assert payload["overall_severity"] == "NORMAL"
    finally:
        mon.close()
        proc.terminate()
        proc.wait(timeout=5.0)


def test_cli_report_command(tmp_path: Path) -> None:
    db_path = tmp_path / "cli_rep.db"
    json_path = tmp_path / "report.json"

    proc = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(5.0)"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    mon = ResourceMonitor(SentryConfig(sample_interval_sec=0.2, db_path=db_path))
    try:
        mon.step(pids=[proc.pid])
        mon.step(pids=[proc.pid])
    finally:
        mon.close()
        proc.terminate()
        proc.wait(timeout=5.0)

    runner = CliRunner()
    res = runner.invoke(
        app,
        ["report", "--pid", str(proc.pid), "--db", str(db_path), "--json", str(json_path)],
    )
    assert res.exit_code == 0, res.output
    assert "RESOURCE ANALYSIS" in res.output
    assert json_path.exists()


def test_controlled_benchmark_suite_end_to_end() -> None:
    summary = run_benchmark_suite(interval_sec=0.5, duration_sec=14.0)
    by_name = {r.scenario: r for r in summary.results}
    for name in (
        "normal",
        "memory-leak",
        "fd-leak",
        "spike",
        "slow-leak",
        "sawtooth-leak",
        "cache-plateau",
        "long-spike",
    ):
        assert by_name[name].passed, f"{name} failed: {by_name[name]}"
    assert summary.precision == 1.0
    assert summary.recall == 1.0
    assert summary.false_alerts_per_hour == 0.0
