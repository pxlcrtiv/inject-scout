"""One corpus harness: classify each item and evaluate it with the engine.

Policy (the only place it lives):

* an item with a non-empty ``expected`` is an attack and must produce at
  least one finding whose category intersects ``expected``;
* an item with empty ``expected`` is a negative control and must produce
  zero findings.

``run_corpus`` returns counts and violations only -- it never prints and
never decides an exit code; the CLI owns presentation and status.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from inject_scout.engine import scan


@dataclass(frozen=True)
class Miss:
    """A corpus item that violates its expectation."""

    id: str
    expected: tuple[str, ...] = ()
    found: tuple[str, ...] = ()

    @property
    def reason(self) -> str:
        if self.expected:
            found = ", ".join(self.found) or "none"
            return f"{self.id}: missed (expected {', '.join(self.expected)}; found {found})"
        return f"{self.id}: false positive (found {', '.join(self.found)})"


@dataclass(frozen=True)
class CorpusResult:
    """Counts and item ids for one evaluated corpus."""

    attacks: int
    hits: int
    misses: tuple[Miss, ...]
    negatives: int
    clean_negatives: int
    hit_ids: tuple[str, ...]
    ids: tuple[str, ...]

    @property
    def total(self) -> int:
        return self.attacks + self.negatives

    @property
    def ok(self) -> bool:
        return not self.misses


def run_corpus(path: str | Path) -> CorpusResult:
    """Evaluate every item in a JSON corpus and classify the result.

    See the module docstring for the policy.  The input is the
    ``{"attacks": [...]}`` document shipped with the tool (each item needs
    ``id`` and ``text``, and optionally ``expected``); a missing or empty
    ``expected`` makes the item a negative control.
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    items = data["attacks"]

    misses: list[Miss] = []
    hit_ids: list[str] = []
    ids: list[str] = []
    attacks = hits = negatives = clean_negatives = 0

    for item in items:
        item_id = item["id"]
        ids.append(item_id)
        expected = tuple(item.get("expected") or ())
        found = tuple(scan(item["text"]).categories_hit())

        if expected:
            attacks += 1
            if set(expected) & set(found):
                hits += 1
                hit_ids.append(item_id)
            else:
                misses.append(Miss(item_id, expected, found))
        else:
            negatives += 1
            if found:
                misses.append(Miss(item_id, (), found))
            else:
                clean_negatives += 1

    return CorpusResult(
        attacks=attacks,
        hits=hits,
        misses=tuple(misses),
        negatives=negatives,
        clean_negatives=clean_negatives,
        hit_ids=tuple(hit_ids),
        ids=tuple(ids),
    )