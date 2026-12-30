# Changelog

All notable changes to inject-scout are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed
- Retired the legacy `render_text` / `render_markdown` / `render_json` aliases and
  the duplicate single-result markdown renderer. All formats now render through
  `render_report` from one assembled `Document`, so a single result and a scan
  share one adapter per format and cannot diverge on notes, summary or input text.
- Demo reports carry a frozen `CorpusSummary` (built by `report_for_corpus`)
  instead of the untyped `Report.extra` dict; JSON emits the typed ids and
  counts directly, and the `body.update(extra)` override rule is gone.

## [0.1.0] — 2026-08-24

### Added
- Initial release: `inject-scout` CLI with 22 deterministic detection rules
  across 8 attack categories (role escape, system-prompt leak, delimiter
  confusion, exfiltration, encoded tricks, indirect injection, tool abuse,
  jailbreak prompts).
- `check` (inline text), `scan` (files/dirs), `demo` (bundled attack corpus),
  `--list-rules` commands; text/markdown/JSON reports; `--strict` CI gate.
- 24-item attack fixture corpus (`data/attacks.json`) with golden tests;
  22-offline-test suite; Daily Green automation (24-tip pool).