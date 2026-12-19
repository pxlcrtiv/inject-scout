"""Report delivery: one seam, three adapters.

Public surface: FORMATS, Report, Document, assemble, render_report, deliver,
plus the three single-result renderers as public aliases.  Callers supply a
Report and a format; `assemble` builds the Document once (entries -> notes ->
summary, with extras and the missed count) and the adapters only decide
typography.  Every adapter sees the same Document, so no format can drop a
note or summary by branching on the entry count; the file/stdout sink and
strict exit code live in `deliver`.
"""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

from inject_scout.engine import ScanResult
from inject_scout.rules import Finding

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


Entry = tuple[str, ScanResult]


@dataclass(frozen=True)
class Document:
    """The assembled report, independent of format.

    Built once per command by `assemble` and handed to every adapter.  The
    fields are the whole payload: entries, notes, summary, extras and the
    missed count, so an adapter cannot silently drop one.
    """

    entries: tuple[Entry, ...]
    notes: tuple[str, ...]
    summary: str | None
    extra: dict
    missed: int


def assemble(report: Report) -> Document:
    """The one assembly seam: entries -> notes -> summary, decided once."""
    return Document(
        entries=tuple(report.entries),
        notes=tuple(report.notes),
        summary=report.summary,
        extra=dict(report.extra),
        missed=report.missed,
    )


def _ordered(doc: Document) -> list[tuple[str, object]]:
    """The canonical entries -> notes -> summary order, shared by text/markdown."""
    ordered: list[tuple[str, object]] = [("entry", entry) for entry in doc.entries]
    ordered.extend(("note", note) for note in doc.notes)
    if doc.summary:
        ordered.append(("summary", doc.summary))
    return ordered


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


def _render_text_report(doc: Document) -> str:
    lines: list[str] = []
    for kind, payload in _ordered(doc):
        if kind == "entry":
            label, result = cast(Entry, payload)
            if len(doc.entries) > 1:
                lines.append(f"== {label}")
            lines.append(_render_text(result))
        elif kind == "note":
            lines.append(f"error: {payload}")
        else:
            lines.append(str(payload))
    return "\n".join(lines)


def _markdown_prelude(doc: Document) -> list[str]:
    lines = ["# inject-scout report", ""]
    if doc.entries:
        if len(doc.entries) == 1:
            lines.append(f"- **Input:** {len(doc.entries[0][1].text)} chars")
        else:
            for label, result in doc.entries:
                lines.append(f"- **{label}:** {len(result.text)} chars")
    total_errors = sum(result.errors for _, result in doc.entries)
    total_warnings = sum(result.warnings for _, result in doc.entries)
    total_infos = sum(result.infos for _, result in doc.entries)
    lines.append(
        f"- **Findings:** {total_errors} error(s), {total_warnings} warning(s), {total_infos} info"
    )
    lines.append("")
    lines.append("| Severity | Rule | Category | Match | Explanation | Suggestion |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    return lines


def _markdown_row(finding: Finding) -> str:
    esc = finding.matched.replace("|", "\\|")
    return (
        f"| {finding.severity} | `{finding.id}` | {finding.category} | `{esc}` "
        f"| {finding.rule.explanation} | {finding.rule.suggestion} |"
    )


def _render_markdown_report(doc: Document) -> str:
    lines = _markdown_prelude(doc)
    for kind, payload in _ordered(doc):
        if kind == "entry":
            entry = cast(Entry, payload)
            for finding in entry[1].findings:
                lines.append(_markdown_row(finding))
        elif kind == "note":
            lines.append(f"- error: {payload}")
        else:
            lines.append(str(payload))
    return "\n".join(lines)


def _json_document(doc: Document) -> dict:
    """One JSON document for every entry count; metadata is never dropped.

    Structured keys (notes/summary/extra/missed) are laid down first, then
    caller-supplied extras are applied last so they stay authoritative at
    the top level -- matching the pre-refactor `doc.update(report.extra)`
    ordering (e.g. demo's top-level `missed` id list beats the int count).
    """
    body: dict = {}
    if len(doc.entries) == 1:
        body.update(_render_json_obj(doc.entries[0][1]))
    else:
        body["files"] = [
            {"path": label, **_render_json_obj(result)} for label, result in doc.entries
        ]
    body["notes"] = list(doc.notes)
    body["summary"] = doc.summary
    body["extra"] = dict(doc.extra)
    body["missed"] = doc.missed
    body.update(doc.extra)  # caller extras win (e.g. demo's missed id list beats this int)
    return body


def _render_json_report(doc: Document) -> str:
    return json.dumps(_json_document(doc), indent=2)


# ------------------------------------------------------------ public API

def render_report(report: Report, fmt: str) -> str:
    """Depth-2 entry point: assemble once, then let the adapter choose typography."""
    doc = assemble(report)
    if fmt == "text":
        return _render_text_report(doc)
    if fmt == "markdown":
        return _render_markdown_report(doc)
    if fmt == "json":
        return _render_json_report(doc)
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
