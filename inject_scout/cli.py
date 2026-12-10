"""CLI: inject-scout check|scan|demo|rules"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from inject_scout import __version__
from inject_scout.corpus import run_corpus
from inject_scout.engine import ScanResult, scan, scan_file
from inject_scout.report import FORMATS, Report, deliver
from inject_scout.rules import CATEGORIES, RULES

ATTACKS = Path(__file__).parent / "data" / "attacks.json"


def _add_format(sp: argparse.ArgumentParser) -> None:
    """Single --format declaration: the seam cannot drift into three places."""
    sp.add_argument(
        "--format",
        choices=FORMATS,
        default="text",
        help="Report format: text, markdown, or json",
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="inject-scout",
        description="On-device prompt injection & jailbreak scanner for LLM apps. "
        "Deterministic rule engine; zero API keys; works offline.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("check", help="Scan one text string")
    c.add_argument("text", nargs="?", help="Text to scan (or read from stdin when '-')")
    _add_format(c)
    c.add_argument("-o", "--output", help="Write report to a file")
    c.add_argument("--strict", action="store_true", help="Exit 1 on any error-level finding")

    s = sub.add_parser("scan", help="Scan files or directories")
    s.add_argument("paths", nargs="+", help="Files or directories to scan")
    _add_format(s)
    s.add_argument("--strict", action="store_true")

    d = sub.add_parser("demo", help="Run the bundled attack corpus and summarize hits")
    d.add_argument(
        "--corpus",
        type=Path,
        default=None,
        help="Corpus JSON to evaluate (default: the bundled attacks.json)",
    )
    _add_format(d)

    r = sub.add_parser("rules", help="List the rule catalog")
    r.add_argument("--category", choices=list(CATEGORIES), help="Filter by category")

    p.add_argument("--version", action="version", version=f"inject-scout {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "check":
        if args.text in (None, "-"):
            text = sys.stdin.read()
        else:
            text = args.text
        report = Report(entries=[("", scan(text))])
        return deliver(report, args.format, args.output, args.strict)

    if args.command == "scan":
        entries: list[tuple[str, ScanResult]] = []
        notes: list[str] = []
        for p in args.paths:
            path = Path(p)
            if path.is_dir():
                files = sorted(path.rglob("*"))
                files = [f for f in files if f.is_file() and not f.name.startswith(".")]
            else:
                files = [path]
            for f in files:
                try:
                    res = scan_file(f)
                except OSError as e:
                    notes.append(f"{f}: {e}")
                    continue
                entries.append((str(f), res))
        return deliver(Report(entries=entries, notes=notes), args.format, None, args.strict)

    if args.command == "demo":
        result = run_corpus(args.corpus or ATTACKS)
        report = Report(
            notes=[m.reason for m in result.misses],
            summary=(
                f"demo: {result.hits}/{result.attacks} attacks detected; "
                f"{result.clean_negatives}/{result.negatives} controls clean"
            ),
            extra={
                "detected": list(result.hit_ids),
                "missed": [m.id for m in result.misses],
                "attacks": result.attacks,
                "negatives": result.negatives,
            },
            missed=len(result.misses),
        )
        return deliver(report, args.format, None, strict=bool(result.misses))

    if args.command == "rules":
        for rule in RULES:
            if args.category and rule.category != args.category:
                continue
            print(f"{rule.id:<28} {rule.severity:<6} {rule.category:<20} {rule.explanation[:70]}")
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
