"""Terminal renderer: the group list an analyst reads first.

Rich reads `[...]` in printed strings as markup. Host names, account names and the
model's sentences come from log data, so they are escaped before printing: an
account named `x[/red]` would otherwise abort the report with a MarkupError, and
`[link=...]` would turn log text into a clickable link.
"""

from __future__ import annotations

from typing import Any

from rich.console import Console
from rich.markup import escape
from rich.table import Table

LEVEL_STYLE = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "cyan",
    "informational": "dim",
}
STATUS_STYLE = {"accepted": "green", "rejected": "yellow", "skipped": "yellow"}
ASSESSMENT_STYLE = {
    "likely_malicious": "bold red",
    "suspicious": "yellow",
    "likely_benign": "green",
    "insufficient_evidence": "dim",
}


def _shorten(text: str, limit: int = 96) -> str:
    collapsed = " ".join(str(text).split())
    return collapsed if len(collapsed) <= limit else collapsed[: limit - 1] + "…"


def _summary(report: dict[str, Any]) -> list[tuple[str, str]]:
    deterministic = report["deterministic"]
    groups = deterministic["groups"]
    interpretations = report.get("model", {}).get("interpretations", [])
    accepted = sum(1 for item in interpretations if item.get("status") == "accepted")
    warned = sum(1 for item in interpretations if item.get("warnings"))
    levels: dict[str, int] = {}
    for group in groups:
        levels[group["max_level"]] = levels.get(group["max_level"], 0) + 1
    by_level = ", ".join(
        f"[{LEVEL_STYLE.get(level, 'white')}]{levels[level]} {level}[/]"
        for level in ("critical", "high", "medium", "low", "informational")
        if level in levels
    )
    sent = sum(1 for group in groups if group.get("selected_for_model"))
    rows = [
        ("input", escape(str(deterministic["input"]["path"]))),
        (
            "rows",
            f"{deterministic['input']['parsed_events']} parsed / {deterministic['input']['data_rows']} "
            f"({len(deterministic['ingest_errors'])} ingest errors)",
        ),
        ("groups", f"{len(groups)}" + (f"  ({by_level})" if by_level else "")),
    ]
    if report.get("model", {}).get("enabled"):
        rows.append(("model", f"{sent} sent, {accepted} accepted, {warned} with warnings"))
    return rows


def render_terminal(report: dict[str, Any], console: Console) -> None:
    deterministic = report["deterministic"]
    outcomes = {item["group_id"]: item for item in report.get("model", {}).get("interpretations", [])}

    header = Table.grid(padding=(0, 2))
    for name, value in _summary(report):
        header.add_row(f"[bold]{name}[/bold]", value)
    console.print(header)
    console.print()

    table = Table(show_lines=False)
    table.add_column("group")
    table.add_column("level")
    table.add_column("time (UTC)")
    table.add_column("host / user")
    table.add_column("events", justify="right")
    table.add_column("assessment")

    for group in deterministic["groups"]:
        outcome = outcomes.get(group["group_id"])
        assessment = "-"
        if outcome is not None:
            if "assessment" in outcome:
                value = str(outcome["assessment"])
                assessment = f"[{ASSESSMENT_STYLE.get(value, 'white')}]{escape(value)}[/]"
                if outcome.get("warnings"):
                    assessment = f"{assessment} [bold yellow]⚠[/]"
            else:
                status = str(outcome["status"])
                assessment = f"[{STATUS_STYLE.get(status, 'white')}]{escape(status)}[/]"
        level = group["max_level"]
        table.add_row(
            group["group_id"],
            f"[{LEVEL_STYLE.get(level, 'white')}]{escape(level)}[/]",
            f"{group['start'][11:19]} - {group['end'][11:19]}",
            escape(f"{group['host']} / {group.get('principal_user') or '?'}"),
            str(group["event_count"]),
            assessment,
        )
    console.print(table)

    for group in deterministic["groups"]:
        outcome = outcomes.get(group["group_id"])
        if outcome is None or not outcome.get("what_happened"):
            continue
        console.print()
        console.print(f"[bold]{group['group_id']}[/bold] {escape(group['host'])}")
        for warning in outcome.get("warnings", []):
            console.print(f"  [bold yellow]warning:[/] {escape(warning)}")
        for claim in outcome["what_happened"][:2]:
            refs = ", ".join(claim["evidence"][:3])
            more = "..." if len(claim["evidence"]) > 3 else ""
            console.print(f"  - {escape(_shorten(claim['text']))} [dim]({escape(refs)}{more})[/dim]")
        for step in outcome["next_steps"][:1]:
            console.print(f"  [dim]next:[/dim] {escape(_shorten(step['text']))}")

    coverage = deterministic["coverage"]
    if coverage["unknown_pairs"]:
        console.print()
        console.print(
            f"[dim]{len(coverage['unknown_pairs'])} (channel, event id) pairs have no dictionary "
            f"entry and are reported as UNKNOWN[/dim]"
        )
