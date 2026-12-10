"""Report delivery: one seam, three renderers.

Public surface: FORMATS, Report, render_report, deliver, plus the three
renderers as public aliases of the internal adapters.  Callers supply a
Report and a format; everything else (adapter selection, layout, JSON
document assembly, file/stdout sink, strict exit code) lives behind the
seam in this module so it cannot drift across the CLI branches.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

from inject_scout.engine import ScanResult

FORMATS = ("text", "markdown", "json")


SEV = {"error": "ERROR", "warn": "WARN", "info": "info"}


@dataclass
class Report:
    """Plain value object carrying everything a report can carry.

    * entries: (label, result) pairs.  The label is "" for `check` (a
               single text run) and the file path for `scan`.
    * notes:   per-path read errors / missed corpus ids.
    * summary: demo summary line.
    * extra:   demo payload fields.
    * missed:  demo violations; `deliver` exits 1 under strict when set.
    """

    entries: list[tuple[str, ScanResult]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    summary: str | None = None
    extra: dict = field(default_factory=dict)
    missed: int = 0


# ---------------------------------------------------------------- adapters

def _render_text(result: ScanResult) -> str:
    lines = [
        f"inject-scout · {len(result.text)} chars",
        f"Score: {result.score:.0f}/100 — band {result.band}",
        "",
    ]
    if not result.findings:
        lines.append("No injection patterns found.")
        return "\n".join(lines)
    for f in result.findings:
        lines.append(f"[{SEV[f.severity]}] {f.id} ({f.category})")
        lines.append(f"    matched: {f.matched!r}")
        lines.append(f"    {f.rule.explanation}")
        lines.append(f"    fix: {f.rule.suggestion}")
        lines.append("")
    lines.append(result.summary())
    return "\n".join(lines)


def _render_markdown(result: ScanResult) -> str:
    lines = [
        "# inject-scout report",
        "",
        f"- **Input:** {len(result.text)} chars",
        f"- **Score:** {result.score:.0f}/100 — band **{result.band}**",
        f"- **Findings:** {result.errors} error(s), {result.warnings} warning(s), {result.infos} info",
        "",
        "| Severity | Rule | Category | Match | Explanation | Suggestion |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for f in result.findings:
        esc = f.matched.replace("|", "\\|")
        lines.append(
            f"| {f.severity} | `{f.id}` | {f.category} | `{esc}` | {f.rule.explanation} | {f.rule.suggestion} |"
        )
    return "\n".join(lines)


def _render_json_obj(result: ScanResult) -> dict:
    """JSON body of a single result, independent of document assembly."""
    return {
        "chars": len(result.text),
        "score": result.score,
        "band": result.band,
        "counts": {"errors": result.errors, "warnings": result.warnings, "infos": result.infos},
        "categories": result.categories_hit(),
        "findings": [
            {
                "id": f.id,
                "severity": f.severity,
                "category": f.category,
                "matched": f.matched,
                "explanation": f.rule.explanation,
                "suggestion": f.rule.suggestion,
            }
            for f in result.findings
        ],
    }


def _render_text_report(report: Report) -> str:
    lines: list[str] = []
    if report.entries:
        for idx, (label, result) in enumerate(report.entries):
            if len(report.entries) > 1:
                lines.append(f"== {label}")
            lines.append(_render_text(result))
    for note in report.notes:
        lines.append(f"error: {note}")
    if report.summary:
        lines.append(report.summary)
    return "\n".join(lines)


def _render_markdown_report(report: Report) -> str:
    lines = ["# inject-scout report", ""]
    if report.entries:
        if len(report.entries) == 1:
            lines.append(f"- **Input:** {report.entries[0][1].text} chars")
        else:
            for label, result in report.entries:
                lines.append(f"- **{label}:** {len(result.text)} chars")
    total_errors = sum(r.errors for _, r in report.entries)
    total_warnings = sum(r.warnings for _, r in report.entries)
    total_infos = sum(r.infos for _, r in report.entries)
    lines.append(
        f"- **Findings:** {total_errors} error(s), {total_warnings} warning(s), {total_infos} info"
    )
    lines.append("")
    lines.append("| Severity | Rule | Category | Match | Explanation | Suggestion |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for _, result in report.entries:
        for f in result.findings:
            esc = f.matched.replace("|", "\\|")
            lines.append(
                f"| {f.severity} | `{f.id}` | {f.category} | `{esc}` | {f.rule.explanation} | {f.rule.suggestion} |"
            )
    for note in report.notes:
        lines.append(f"- error: {note}")
    if report.summary:
        lines.append(report.summary)
    return "\n".join(lines)


def _render_json_report(report: Report) -> str:
    entries = report.entries
    if len(entries) == 1:
        doc = _render_json_obj(entries[0][1])
    else:
        doc = {
            "files": [{"path": label, **_render_json_obj(res)} for label, res in entries],
            "notes": list(report.notes),
            "summary": report.summary,
        }
        doc.update(report.extra)
    return json.dumps(doc, indent=2)


# ------------------------------------------------------------ public API

def render_report(report: Report, fmt: str) -> str:
    """Depth-2 entry point: pick the adapter and render one document."""
    if fmt == "text":
        return _render_text_report(report)
    if fmt == "markdown":
        return _render_markdown_report(report)
    if fmt == "json":
        return _render_json_report(report)
    raise ValueError(f"unknown format {fmt!r}; expected one of {FORMATS}")


def deliver(report: Report, fmt: str, out: str | None = None, strict: bool = False) -> int:
    """Render a report and send it to a file or stdout.

    Depth-3 seam: format selection, document layout, file writing
    (mkdir parents, trailing newline), stdout writing and the strict exit
    code (1 iff strict and any entry has result.errors or `missed` is set,
    else 0) all live here.  Callers only choose a format and a sink; they
    never touch a renderer or print themselves.
    """
    rendered = render_report(report, fmt)
    if out:
        path = Path(out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(rendered + "\n", encoding="utf-8")
        print(f"report written to {path}")
    else:
        sys.stdout.write(rendered.rstrip() + "\n")
    failed = any(entry[1].errors for entry in report.entries) or report.missed
    return 1 if (strict and failed) else 0


# Keep the three renderers public for one release (tests import them).
render_text = _render_text
render_markdown = _render_markdown
render_json = lambda result: json.dumps(_render_json_obj(result), indent=2)
