"""Diagnostic reporting, JSON export, and Rich terminal rendering."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from processsentry import __version__
from processsentry.detector import build_diagnosis
from processsentry.models import (
    AlertEvent,
    AnomalyRecord,
    MetricEvaluation,
    MetricName,
    ProcessInstance,
    ProcessSample,
    Severity,
)
from processsentry.monitor import TickResult
from processsentry.storage import SQLiteStorage


@dataclass(slots=True)
class MetricSummary:
    """Initial vs current/peak summary for one resource metric."""

    metric: str
    unit: str
    initial: Optional[float]
    current: Optional[float]
    peak: Optional[float]
    growth_pct: Optional[float]
    baseline_median: Optional[float]


@dataclass(slots=True)
class DiagnosticReport:
    """Portable diagnostic report for a monitored process instance."""

    tool_version: str
    instance_id: str
    pid: int
    name: str
    exe: Optional[str]
    cmdline: str
    status: str
    platform: str
    handle_kind: str
    sample_count: int
    monitoring_duration_sec: float
    overall_severity: str
    metrics: dict[str, MetricSummary] = field(default_factory=dict)
    anomalies: list[dict[str, object]] = field(default_factory=list)
    analysis_lines: list[str] = field(default_factory=list)
    recommendations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        """Convert report to a JSON-serializable dictionary."""
        return asdict(self)


_METRIC_UNITS: dict[MetricName, str] = {
    MetricName.RSS_MB: "MB",
    MetricName.HANDLES: "count",
    MetricName.THREADS: "count",
    MetricName.CHILD_COUNT: "count",
    MetricName.CPU_PCT: "%",
    MetricName.IO_READ_KBPS: "KB/s",
    MetricName.IO_WRITE_KBPS: "KB/s",
}

_SEVERITY_RANK = {
    Severity.NORMAL.value: 0,
    Severity.WATCH.value: 1,
    Severity.WARNING.value: 2,
    Severity.CRITICAL.value: 3,
}


def build_diagnostic_report(
    storage: SQLiteStorage,
    instance: ProcessInstance,
) -> DiagnosticReport:
    """Assemble a DiagnosticReport from persisted samples, baselines, and anomalies."""
    samples = storage.get_samples(instance.instance_id)
    baselines = storage.load_baselines(instance.instance_id)
    anomalies = storage.get_anomalies(instance.instance_id)

    duration_sec = 0.0
    if len(samples) >= 2:
        duration_sec = max(0.0, samples[-1].ts_wall - samples[0].ts_wall)
    elif instance.last_seen_ts > instance.first_seen_ts:
        duration_sec = instance.last_seen_ts - instance.first_seen_ts

    metric_summaries: dict[str, MetricSummary] = {}
    for metric, unit in _METRIC_UNITS.items():
        vals = [
            v
            for s in samples
            if (v := s.get_metric_value(metric)) is not None
        ]
        b_state = baselines.get(metric)
        if not vals:
            metric_summaries[metric.value] = MetricSummary(
                metric=metric.value,
                unit=unit,
                initial=None,
                current=None,
                peak=None,
                growth_pct=None,
                baseline_median=b_state.median if b_state else None,
            )
            continue

        initial = vals[0]
        current = vals[-1]
        peak = max(vals)
        growth_pct: Optional[float] = None
        if abs(initial) > 1e-6:
            growth_pct = round(((current - initial) / initial) * 100.0, 2)
        elif current > 0:
            growth_pct = 100.0

        metric_summaries[metric.value] = MetricSummary(
            metric=metric.value,
            unit=unit,
            initial=round(initial, 3),
            current=round(current, 3),
            peak=round(peak, 3),
            growth_pct=growth_pct,
            baseline_median=round(b_state.median, 3) if b_state else None,
        )

    overall = Severity.NORMAL.value
    anomaly_dicts: list[dict[str, object]] = []
    analysis_lines: list[str] = []
    recommendations: list[str] = []

    for rec in anomalies:
        if _SEVERITY_RANK.get(rec.severity.value, 0) > _SEVERITY_RANK.get(overall, 0):
            overall = rec.severity.value
        anomaly_dicts.append(
            {
                "id": rec.id,
                "metric": rec.metric.value,
                "severity": rec.severity.value,
                "score": rec.score,
                "started_ts": rec.started_ts,
                "detected_ts": rec.detected_ts,
                "resolved_ts": rec.resolved_ts,
                "initial_value": round(rec.initial_value, 3),
                "current_value": round(rec.current_value, 3),
                "slope_per_min": round(rec.slope_per_min, 3),
                "diagnosis": rec.diagnosis,
                "recommendation": rec.recommendation,
            }
        )
        analysis_lines.append(
            f"[{rec.severity.value}] ({rec.metric.value}: "
            f"{rec.initial_value:.1f} -> {rec.current_value:.1f}, "
            f"{rec.slope_per_min:+.1f}/min) {rec.diagnosis}"
        )
        if rec.recommendation not in recommendations:
            recommendations.append(rec.recommendation)

    if not anomalies:
        cpu_vals = [s.cpu_pct for s in samples if s.cpu_pct is not None]
        cpu_avg = (sum(cpu_vals) / len(cpu_vals)) if cpu_vals else None
        if len(samples) == 0:
            analysis_lines.append("[INFO] No samples recorded for this process instance.")
        else:
            analysis_lines.append(
                "[NORMAL] No sustained resource leak or abnormal growth detected."
            )
            if cpu_avg is not None:
                analysis_lines.append(f"Average CPU utilization: {cpu_avg:.1f}%.")
        recommendations.append("No action required; continue normal monitoring if desired.")

    return DiagnosticReport(
        tool_version=__version__,
        instance_id=instance.instance_id,
        pid=instance.pid,
        name=instance.name,
        exe=instance.exe,
        cmdline=instance.cmdline,
        status=instance.status.value,
        platform=instance.platform,
        handle_kind=instance.handle_kind,
        sample_count=len(samples),
        monitoring_duration_sec=round(duration_sec, 2),
        overall_severity=overall,
        metrics=metric_summaries,
        anomalies=anomaly_dicts,
        analysis_lines=analysis_lines,
        recommendations=recommendations,
    )


def export_report_json(report: DiagnosticReport, output_path: Path | str) -> Path:
    """Write DiagnosticReport to a JSON file and return its Path."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    return path


def _fmt_duration(seconds: float) -> str:
    if seconds < 60:
        return f"{seconds:.1f}s"
    if seconds < 3600:
        return f"{seconds / 60:.1f}m"
    return f"{seconds / 3600:.2f}h"


def render_report_rich(report: DiagnosticReport, console: Console) -> None:
    """Render a DiagnosticReport cleanly to the terminal."""
    sev_color = {
        "NORMAL": "green",
        "WATCH": "yellow",
        "WARNING": "dark_orange",
        "CRITICAL": "red",
    }.get(report.overall_severity, "white")

    header = (
        f"[bold]ProcessSentry v{report.tool_version}[/bold]\n"
        f"Process: [cyan]{report.name}[/cyan]   PID: [bold]{report.pid}[/bold]   "
        f"Instance: [dim]{report.instance_id}[/dim]\n"
        f"Status: {report.status}   Samples: {report.sample_count}   "
        f"Duration: {_fmt_duration(report.monitoring_duration_sec)}   "
        f"Overall: [{sev_color}]{report.overall_severity}[/{sev_color}]"
    )
    console.print(Panel(header, title="Process Diagnostic Report", border_style=sev_color))

    table = Table(title="RESOURCE ANALYSIS")
    table.add_column("Metric", style="bold")
    table.add_column("Initial", justify="right")
    table.add_column("Current", justify="right")
    table.add_column("Peak", justify="right")
    table.add_column("Growth", justify="right")

    display_order = [
        (MetricName.RSS_MB.value, "Memory (RSS)"),
        (
            MetricName.HANDLES.value,
            "File Descriptors" if report.handle_kind == "fd" else "Handles",
        ),
        (MetricName.THREADS.value, "Threads"),
        (MetricName.CHILD_COUNT.value, "Children"),
        (MetricName.CPU_PCT.value, "CPU %"),
        (MetricName.IO_WRITE_KBPS.value, "Disk Write"),
    ]
    for key, label in display_order:
        m = report.metrics.get(key)
        if m is None or m.current is None:
            continue
        fmt = ".1f" if m.unit in ("MB", "%", "KB/s") else ".0f"
        init_str = f"{m.initial:{fmt}} {m.unit}" if m.initial is not None else "-"
        curr_str = f"{m.current:{fmt}} {m.unit}"
        peak_str = f"{m.peak:{fmt}} {m.unit}" if m.peak is not None else "-"
        growth_str = f"{m.growth_pct:+.1f}%" if m.growth_pct is not None else "-"
        table.add_row(label, init_str, curr_str, peak_str, growth_str)

    console.print(table)

    analysis_body = "\n".join(report.analysis_lines)
    rec_body = "\n".join(f"- {r}" for r in report.recommendations)
    console.print(
        Panel(
            f"{analysis_body}\n\n[bold]Recommendations:[/bold]\n{rec_body}",
            title="ANALYSIS",
            border_style=sev_color,
        )
    )


def render_live_tick(tick: TickResult, elapsed_sec: float) -> Table:
    """Build a Rich Table snapshot for live `monitor` rendering."""
    table = Table(
        title=f"ProcessSentry Live Monitor (elapsed {_fmt_duration(elapsed_sec)})",
        expand=True,
    )
    table.add_column("PID", justify="right", style="cyan")
    table.add_column("Name", style="bold")
    table.add_column("RSS (MB)", justify="right")
    table.add_column("Handles/FDs", justify="right")
    table.add_column("Threads", justify="right")
    table.add_column("CPU %", justify="right")
    table.add_column("Status")

    sample_by_id = {s.instance_id: s for s in tick.samples}
    for inst in tick.instances:
        sample = sample_by_id.get(inst.instance_id)
        evals = tick.evaluations.get(inst.instance_id, [])
        worst_sev = Severity.NORMAL
        worst_metric: Optional[MetricName] = None
        for ev in evals:
            if _SEVERITY_RANK[ev.severity.value] > _SEVERITY_RANK[worst_sev.value]:
                worst_sev = ev.severity
                worst_metric = ev.metric

        rss = f"{sample.rss_bytes / (1024 * 1024):.1f}" if sample and sample.rss_bytes is not None else "-"
        handles = str(sample.handles) if sample and sample.handles is not None else "-"
        threads = str(sample.threads) if sample and sample.threads is not None else "-"
        cpu = f"{sample.cpu_pct:.1f}" if sample and sample.cpu_pct is not None else "-"

        sev_style = {
            Severity.NORMAL: "[green]NORMAL[/green]",
            Severity.WATCH: f"[yellow]WATCH ({worst_metric.value if worst_metric else ''})[/yellow]",
            Severity.WARNING: f"[dark_orange]WARNING ({worst_metric.value if worst_metric else ''})[/dark_orange]",
            Severity.CRITICAL: f"[red]CRITICAL ({worst_metric.value if worst_metric else ''})[/red]",
        }[worst_sev]
        table.add_row(str(inst.pid), inst.name, rss, handles, threads, cpu, sev_style)

    return table


def format_alert_line(alert: AlertEvent) -> str:
    """Format an AlertEvent into a concise single-line log string."""
    a = alert.anomaly
    if alert.is_resolution:
        return (
            f"[RESOLVED] {alert.instance.name} (pid={alert.instance.pid}) "
            f"{a.metric.value} returned near baseline ({a.current_value:.1f})."
        )
    return (
        f"[{a.severity.value}] {alert.instance.name} (pid={alert.instance.pid}) "
        f"{a.metric.value}: {a.initial_value:.1f} -> {a.current_value:.1f} "
        f"(slope={a.slope_per_min:+.2f}/min, score={a.score:.0f}) | {a.diagnosis}"
    )
