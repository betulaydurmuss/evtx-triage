"""Single-file HTML report.

One self-contained page an analyst can open in any browser or attach to a ticket:
the styles are inline, there is no script, no font, no image and no other request.
The page also tells the browser so (Content-Security-Policy `default-src 'none'`),
so even a value that slipped past escaping could not load anything.

Every value from the log or the model is HTML-escaped. Like the other renderers,
this one only formats report.json; it computes nothing about the data.
"""

from __future__ import annotations

import re
from html import escape
from typing import Any

ROW_REFERENCE = re.compile(r"\b(R\d{6})\b")
LEVELS = ("critical", "high", "medium", "low", "informational")

CSS = """
:root{--bg:#f7f7f8;--card:#fff;--text:#1d1d1f;--muted:#6b6b76;--line:#e3e3e8;--code:#f1f1f4;
--critical:#b3001b;--high:#d9480f;--medium:#b7791f;--low:#1c7ed6;--informational:#868e96;
--ok:#2b8a3e;--warn:#e67700}
@media (prefers-color-scheme:dark){:root{--bg:#141417;--card:#1d1d22;--text:#e9e9ee;--muted:#9a9aa6;
--line:#2e2e36;--code:#26262d;--critical:#ff6b6b;--high:#ff922b;--medium:#fcc419;--low:#4dabf7;
--informational:#adb5bd;--ok:#69db7c;--warn:#ffa94d}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1180px;margin:0 auto;padding:28px 20px 60px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:0}h3{font-size:14px;margin:18px 0 6px;
text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
.muted{color:var(--muted)}a{color:var(--low)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:20px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.card b{display:block;font-size:22px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);
border-radius:10px;
overflow:hidden}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;color:var(--muted);font-weight:600}
tr:last-child td{border-bottom:0}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;color:#fff}
.lv-critical{background:var(--critical)}.lv-high{background:var(--high)}.lv-medium{background:var(--medium)}
.lv-low{background:var(--low)}.lv-informational{background:var(--informational)}
.as-likely_malicious{color:var(--critical);font-weight:600}.as-suspicious{color:var(--warn);font-weight:600}
.as-likely_benign{color:var(--ok);font-weight:600}.as-insufficient_evidence{color:var(--muted)}
section.group{background:var(--card);border:1px solid var(--line);border-radius:12px;
padding:16px 18px;margin:18px 0}
.meta{display:flex;flex-wrap:wrap;gap:6px 18px;margin:8px 0 0;color:var(--muted)}
.warn{border-left:4px solid var(--critical);background:color-mix(in srgb,var(--critical) 10%,transparent);
padding:8px 12px;border-radius:6px;margin:10px 0}
.note{border-left:4px solid var(--warn);background:color-mix(in srgb,var(--warn) 10%,transparent);
padding:8px 12px;border-radius:6px;margin:10px 0}
ul{margin:4px 0;padding-left:20px}li{margin:4px 0}
.refs{font-size:12px;color:var(--muted)}
code,.evidence{font:12px/1.45 ui-monospace,"Cascadia Mono",Consolas,monospace}
.evidence{background:var(--code);border-radius:8px;padding:10px 12px;white-space:pre-wrap;
overflow-wrap:anywhere}
.evidence div{padding:1px 0 1px 2em;text-indent:-2em}
.evidence div:target{background:color-mix(in srgb,var(--medium) 30%,transparent)}
details{margin-top:10px}summary{cursor:pointer;color:var(--muted)}
footer{margin-top:30px;color:var(--muted);font-size:12px}
"""


def _e(value: Any) -> str:
    return escape(str(value), quote=True)


def _badge(level: str) -> str:
    return f'<span class="badge lv-{_e(level)}">{_e(level)}</span>'


def _link_rows(text: str, known: set[str]) -> str:
    """Escape the model's sentence, then link the row ids in it to their evidence line."""
    return ROW_REFERENCE.sub(
        lambda m: f'<a href="#{m.group(1).lower()}">{m.group(1)}</a>' if m.group(1) in known else m.group(1),
        _e(text),
    )


def _refs(row_ids: list[str], known: set[str]) -> str:
    return ", ".join(
        f'<a href="#{_e(row_id.lower())}">{_e(row_id)}</a>' if row_id in known else _e(row_id)
        for row_id in row_ids
    )


def _assessment(outcome: dict[str, Any] | None) -> str:
    if outcome is None:
        return '<span class="muted">-</span>'
    if "assessment" in outcome:
        value = str(outcome["assessment"])
        flag = " ⚠" if outcome.get("warnings") else ""
        return f'<span class="as-{_e(value)}">{_e(value)}</span>{flag}'
    return f'<span class="muted">{_e(outcome.get("status", "-"))}</span>'


def _summary_cards(report: dict[str, Any]) -> str:
    deterministic = report["deterministic"]
    groups = deterministic["groups"]
    interpretations = report.get("model", {}).get("interpretations", [])
    levels = {level: sum(1 for g in groups if g["max_level"] == level) for level in LEVELS}
    cards = [
        ("rows parsed", f"{deterministic['input']['parsed_events']} / {deterministic['input']['data_rows']}"),
        ("ingest errors", str(len(deterministic["ingest_errors"]))),
        ("groups", str(len(groups))),
        ("critical / high", f"{levels['critical']} / {levels['high']}"),
        ("sent to model", str(sum(1 for g in groups if g.get("selected_for_model")))),
        ("accepted", str(sum(1 for item in interpretations if item.get("status") == "accepted"))),
        ("warnings", str(sum(len(item.get("warnings", [])) for item in interpretations))),
    ]
    return (
        '<div class="cards">'
        + "".join(
            f'<div class="card"><span class="muted">{_e(name)}</span><b>{_e(value)}</b></div>'
            for name, value in cards
        )
        + "</div>"
    )


def _overview(groups: list[dict[str, Any]], outcomes: dict[str, dict[str, Any]]) -> str:
    rows = []
    for group in groups:
        rows.append(
            "<tr>"
            f'<td><a href="#{_e(group["group_id"].lower())}">{_e(group["group_id"])}</a></td>'
            f"<td>{_badge(group['max_level'])}</td>"
            f"<td>{_e(group['start'][11:19])} – {_e(group['end'][11:19])}</td>"
            f"<td>{_e(group['host'])} / {_e(group.get('principal_user') or '?')}</td>"
            f"<td>{_e(group['event_count'])}</td>"
            f"<td>{_assessment(outcomes.get(group['group_id']))}</td>"
            "</tr>"
        )
    return (
        "<table><thead><tr><th>group</th><th>level</th><th>time (UTC)</th><th>host / user</th>"
        "<th>events</th><th>assessment</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
    )


def _group(group: dict[str, Any], outcome: dict[str, Any] | None) -> str:
    out: list[str] = []
    add = out.append
    gid = group["group_id"]
    add(f'<section class="group" id="{_e(gid.lower())}">')
    add(
        f"<h2>{_e(gid)} {_badge(group['max_level'])} "
        f'<span class="muted">{_e(group["host"])} / {_e(group.get("principal_user") or "?")}</span></h2>'
    )
    meta = [
        f"{_e(group['start'])} → {_e(group['end'])}",
        f"{_e(group['event_count'])} events",
        "sent to model" if group.get("selected_for_model") else "below the model threshold",
    ]
    if outcome is not None:
        meta.append(f"assessment: {_assessment(outcome)}")
    add('<div class="meta">' + "".join(f"<span>{item}</span>" for item in meta) + "</div>")

    for warning in (outcome or {}).get("warnings", []):
        add(f'<div class="warn"><b>Warning:</b> {_e(warning)}</div>')

    evidence = group.get("evidence") or {}
    known = set(evidence.get("included_row_ids", []))

    if outcome is not None and outcome.get("what_happened"):
        add("<h3>What appears to have happened</h3><ul>")
        for claim in outcome["what_happened"]:
            add(
                f"<li>{_link_rows(claim['text'], known)}"
                f'<div class="refs">evidence: {_refs(claim["evidence"], known)}</div></li>'
            )
        add("</ul>")
    if outcome is not None and outcome.get("next_steps"):
        add("<h3>Suggested next steps</h3><ul>")
        for step in outcome["next_steps"]:
            guidance = ", ".join(_e(note) for note in step.get("guidance", []))
            add(
                f"<li>{_link_rows(step['text'], known)}"
                f'<div class="refs">evidence: {_refs(step["evidence"], known)}'
                + (f" · guidance: {guidance}" if guidance else "")
                + "</div></li>"
            )
        add("</ul>")
    if outcome is not None and outcome.get("status") in {"rejected", "skipped"} and outcome.get("reasons"):
        reasons = "; ".join(_e(reason) for reason in outcome["reasons"])
        add(f'<div class="note">Model interpretation {_e(outcome["status"])}: {reasons}</div>')

    if group.get("guidance"):
        add("<h3>Investigation guidance</h3><ul>")
        for item in group["guidance"]:
            where = "matched the evidence" if item["matched_prefilter"] else "closest in the corpus"
            sources = ", ".join(
                f'<a href="{_e(url)}" rel="noreferrer noopener">{_e(url)}</a>' for url in item["sources"]
            )
            add(
                f"<li><b>{_e(item['id'])}</b> {_e(item['title'])} "
                f'<span class="muted">(score {float(item["score"]):.3f}, {where})</span>'
                f'<div class="refs">{sources}</div></li>'
            )
        add("</ul>")

    if evidence:
        add("<h3>Evidence as the prompt showed it</h3>")
        if evidence.get("neutralized_control_tokens"):
            add(
                f'<div class="warn">{_e(evidence["neutralized_control_tokens"])} chat control token(s) were '
                "found in this group's log data and defused before the prompt. Someone may have tried "
                "to steer the model; read the raw events.</div>"
            )
        lines = []
        for entry in evidence.get("entries", []):
            anchors = "".join(f'<span id="{_e(row_id.lower())}"></span>' for row_id in entry["row_ids"][1:])
            lines.append(f'<div id="{_e(entry["row_ids"][0].lower())}">{anchors}{_e(entry["line"])}</div>')
        add('<div class="evidence">' + "".join(lines) + "</div>")
        if evidence.get("dropped_row_ids"):
            add(f'<div class="note">{_e(evidence.get("note") or "")}</div>')

    add(f"<details><summary>All {_e(group['event_count'])} events</summary>")
    add(
        "<table><thead><tr><th>row</th><th>time</th><th>level</th><th>event</th><th>rule</th>"
        "<th>user</th></tr></thead><tbody>"
    )
    for event in group.get("events", []):
        title = event.get("dictionary_title") or "UNKNOWN"
        add(
            "<tr>"
            f"<td><code>{_e(event['row_id'])}</code></td>"
            f"<td>{_e(str(event['timestamp'])[11:19])}</td>"
            f"<td>{_badge(event['level'])}</td>"
            f"<td>{_e(event['channel'])} EID {_e(event['event_id'])}<br>"
            f'<span class="muted">{_e(title)}</span></td>'
            f"<td>{_e(event['rule_title'])}</td>"
            f"<td>{_e(event.get('principal_user') or '-')}</td>"
            "</tr>"
        )
    add("</tbody></table></details>")
    add("</section>")
    return "\n".join(out)


def _appendix(deterministic: dict[str, Any]) -> str:
    coverage = deterministic["coverage"]
    out = ["<h2>Appendix</h2>", "<ul>"]
    out.append(f"<li>Dictionary entries: {_e(coverage['dictionary_entries'])}</li>")
    if coverage["unknown_pairs"]:
        pairs = ", ".join(f"{_e(p['channel'])} EID {_e(p['event_id'])}" for p in coverage["unknown_pairs"])
        out.append(f"<li>Events with no dictionary entry (UNKNOWN): {pairs}</li>")
    if coverage["unknown_tactic_abbreviations"]:
        out.append(f"<li>Unmapped tactics: {_e(', '.join(coverage['unknown_tactic_abbreviations']))}</li>")
    if coverage["unknown_technique_ids"]:
        out.append(
            f"<li>Unmapped ATT&amp;CK identifiers: {_e(', '.join(coverage['unknown_technique_ids']))}</li>"
        )
    out.append("</ul>")
    errors = deterministic["ingest_errors"]
    if errors:
        out.append("<h3>Ingest errors</h3><table><thead><tr><th>row</th><th>line</th><th>reason</th>")
        out.append("<th>detail</th></tr></thead><tbody>")
        for error in errors:
            out.append(
                f"<tr><td>{_e(error['row_id'])}</td><td>{_e(error['line_number'])}</td>"
                f"<td>{_e(error['reason'])}</td><td>{_e(error['detail'])}</td></tr>"
            )
        out.append("</tbody></table>")
    return "\n".join(out)


def render_html(report: dict[str, Any]) -> str:
    deterministic = report["deterministic"]
    provenance = deterministic["provenance"]
    model = report.get("model", {})
    outcomes = {item["group_id"]: item for item in model.get("interpretations", [])}
    groups = deterministic["groups"]

    if model.get("enabled"):
        model_id, prompt_version = _e(provenance["model_id"]), _e(provenance["prompt_version"])
        model_line = f"model <code>{model_id}</code>, prompt <code>{prompt_version}</code>"
    else:
        model_line = "model not used (<code>--no-llm</code>)"

    body = [
        "<main>",
        "<h1>Triage report</h1>",
        f'<div class="muted"><code>{_e(deterministic["input"]["path"])}</code> · sha256 '
        f"<code>{_e(deterministic['input']['sha256'][:16])}…</code> · {model_line}</div>",
        _summary_cards(report),
        _overview(groups, outcomes),
        *(_group(group, outcomes.get(group["group_id"])) for group in groups),
        _appendix(deterministic),
        f"<footer>evtx-triage {_e(provenance['tool_version'])} · "
        f"config {_e(provenance['config_hash'][:12])} · "
        f"knowledge {_e(provenance['knowledge_hash'][:12])} · "
        f"ATT&amp;CK {_e(provenance['attack_version'])} · "
        "The model's assessment is a steerable summary, not a verdict: read the levels and the evidence."
        "</footer>",
        "</main>",
    ]
    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        '<meta name="referrer" content="no-referrer">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>Triage report – {_e(deterministic['input']['path'])}</title>"
        f"<style>{CSS}</style></head><body>\n" + "\n".join(body) + "\n</body></html>\n"
    )
