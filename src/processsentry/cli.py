"""Typer CLI entrypoint for ProcessSentry (`monitor`, `report`, `test`)."""

from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path
import time
from typing import Optional

from rich.console import Console
from rich.live import Live
from rich.table import Table
import typer

from processsentry import __version__
from processsentry.config import SentryConfig, default_db_path
from processsentry.monitor import ResourceMonitor, TickResult
from processsentry.reporter import (
    build_diagnostic_report,
    export_report_json,
    format_alert_line,
    render_live_tick,
    render_report_rich,
)
from processsentry.scenarios import (
    available_scenarios,
    run_benchmark_suite,
)
from processsentry.storage import SQLiteStorage

app = typer.Typer(
    name="processsentry",
    help="ProcessSentry — Local-first process resource leak and anomaly detector.",
    no_args_is_help=True,
)
console = Console()


@app.command()
def monitor(
    pid: Optional[list[int]] = typer.Option(
        None, "--pid", "-p", help="Target process ID(s) to monitor."
    ),
    name: Optional[str] = typer.Option(
        None, "--name", "-n", help="Monitor processes whose name contains this substring."
    ),
    all_procs: bool = typer.Option(
        False, "--all", help="Monitor all accessible running processes."
    ),
    interval: float = typer.Option(
        2.0, "--interval", "-i", min=0.2, help="Sampling interval in seconds."
    ),
    duration: Optional[float] = typer.Option(
        None, "--duration", "-d", min=0.5, help="Optional monitoring duration in seconds."
    ),
    include_children: bool = typer.Option(
        False, "--include-children", help="Also monitor child processes of targets."
    ),
    db: Path = typer.Option(
        default_db_path(), "--db", help="Path to SQLite history database."
    ),
    no_ui: bool = typer.Option(
        False, "--no-ui", help="Print plain log lines instead of live Rich table."
    ),
) -> None:
    """Monitor running processes and detect sustained resource leaks."""
    if not pid and not name and not all_procs:
        console.print("[red]Specify --pid, --name, or --all.[/red]")
        raise typer.Exit(code=2)

    config = SentryConfig(
        sample_interval_sec=interval,
        db_path=db,
        include_children=include_children,
    )
    mon = ResourceMonitor(config=config)

    console.print(
        f"[bold]ProcessSentry v{__version__}[/bold] | DB: [dim]{db}[/dim] | Interval: {interval}s"
    )

    try:
        if no_ui:
            def _on_tick_plain(tick: TickResult) -> None:
                for alert in tick.alerts:
                    console.print(format_alert_line(alert))
                for term in tick.terminated:
                    console.print(f"[dim][TERMINATED] {term.name} (pid={term.pid})[/dim]")

            mon.run_sync(
                pids=pid,
                name_filter=name,
                collect_all=all_procs,
                duration_sec=duration,
                stop_when_empty=bool(pid and not name and not all_procs),
                on_tick=_on_tick_plain,
            )
        else:
            t0 = time.monotonic()
            with Live(console=console, refresh_per_second=4) as live:
                def _on_tick_live(tick: TickResult) -> None:
                    live.update(render_live_tick(tick, time.monotonic() - t0))
                    for alert in tick.alerts:
                        live.console.print(format_alert_line(alert))
                    for term in tick.terminated:
                        live.console.print(
                            f"[dim][TERMINATED] {term.name} (pid={term.pid})[/dim]"
                        )

                mon.run_sync(
                    pids=pid,
                    name_filter=name,
                    collect_all=all_procs,
                    duration_sec=duration,
                    stop_when_empty=bool(pid and not name and not all_procs),
                    on_tick=_on_tick_live,
                )
    except KeyboardInterrupt:
        console.print("\n[yellow]Monitoring stopped by user.[/yellow]")
    finally:
        mon.close()


@app.command()
def report(
    pid: Optional[int] = typer.Option(
        None, "--pid", "-p", help="Filter recorded instances by PID."
    ),
    instance_id: Optional[str] = typer.Option(
        None, "--instance", help="Exact ProcessSentry instance_id."
    ),
    name: Optional[str] = typer.Option(
        None, "--name", "-n", help="Filter recorded instances by process name."
    ),
    db: Path = typer.Option(
        default_db_path(), "--db", help="Path to SQLite history database."
    ),
    json_out: Optional[Path] = typer.Option(
        None, "--json", "-o", help="Optional path to save diagnostic JSON report."
    ),
) -> None:
    """Generate a diagnostic report from stored process history."""
    if not db.exists():
        console.print(f"[red]Database not found: {db}[/red]")
        raise typer.Exit(code=1)

    with SQLiteStorage(db) as storage:
        target = None
        if instance_id:
            target = storage.get_instance(instance_id)
        else:
            matches = storage.find_instances(pid=pid, name=name)
            if matches:
                target = matches[0]

        if target is None:
            console.print("[red]No matching process instance found in database.[/red]")
            raise typer.Exit(code=1)

        diag = build_diagnostic_report(storage, target)
        render_report_rich(diag, console)

        if json_out is not None:
            saved = export_report_json(diag, json_out)
            console.print(f"\nReport saved: [cyan]{saved}[/cyan]")


@app.command()
def test(
    scenario: str = typer.Option(
        "all",
        "--scenario",
        "-s",
        help=f"Scenario to run: {', '.join(available_scenarios())}, or all.",
    ),
    interval: float = typer.Option(
        0.5, "--interval", "-i", min=0.2, help="Sampling interval during simulation."
    ),
    duration: float = typer.Option(
        14.0, "--duration", "-d", min=6.0, help="Duration per scenario in seconds."
    ),
    json_out: Optional[Path] = typer.Option(
        None, "--json", "-o", help="Optional path to export benchmark JSON."
    ),
) -> None:
    """Run controlled leak/spike scenarios and evaluate detection accuracy."""
    valid = set(available_scenarios())
    if scenario == "all":
        chosen = available_scenarios()
    elif scenario in valid:
        chosen = [scenario]
    else:
        console.print(
            f"[red]Unknown scenario '{scenario}'. Choose from: {', '.join(sorted(valid))}, all[/red]"
        )
        raise typer.Exit(code=2)

    console.print(
        f"[bold]Running ProcessSentry controlled test suite[/bold] ({', '.join(chosen)})..."
    )
    summary = run_benchmark_suite(
        scenarios=chosen,
        interval_sec=interval,
        duration_sec=duration,
    )

    table = Table(title="Controlled Scenario Verification")
    table.add_column("Scenario", style="bold")
    table.add_column("Expected")
    table.add_column("Detected")
    table.add_column("Latency (s)", justify="right")
    table.add_column("Samples", justify="right")
    table.add_column("Result")

    all_passed = True
    for r in summary.results:
        if not r.passed:
            all_passed = False
        exp_str = r.expected_metric or "none"
        det_str = ", ".join(r.detected_metrics) if r.detected_metrics else "none"
        lat_str = f"{r.detection_latency_sec:.2f}" if r.detection_latency_sec is not None else "-"
        status_str = "[green]PASS[/green]" if r.passed else "[red]FAIL[/red]"
        table.add_row(r.scenario, exp_str, det_str, lat_str, str(r.sample_count), status_str)

    console.print(table)
    lat_avg = (
        f"{summary.avg_detection_latency_sec:.2f}s"
        if summary.avg_detection_latency_sec is not None
        else "n/a"
    )
    console.print(
        f"Precision: [bold]{summary.precision:.2f}[/bold] | "
        f"Recall: [bold]{summary.recall:.2f}[/bold] | "
        f"False Alerts/hr: [bold]{summary.false_alerts_per_hour:.2f}[/bold] | "
        f"Avg Latency: [bold]{lat_avg}[/bold] | "
        f"Self RSS: [bold]{summary.monitor_rss_mb:.1f} MB[/bold]"
    )

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(asdict(summary), indent=2), encoding="utf-8")
        console.print(f"Benchmark saved: [cyan]{json_out}[/cyan]")

    if not all_passed:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
