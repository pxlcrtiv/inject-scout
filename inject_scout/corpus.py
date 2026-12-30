"""One corpus harness: classify each item and evaluate it with the engine.

Policy (the only place it lives):

* an item with a non-empty ``expected`` is an attack and must produce at
  least one finding whose category intersects ``expected``;
* an item may name ``expected_rules``: every listed rule id must appear among
  the findings, which pins rule identity rather than only the category;
* an item with neither ``expected`` nor ``expected_rules`` is a negative
  control and must produce zero findings.

``run_corpus`` returns counts and violations only -- it never prints and
never decides an exit code; the CLI owns presentation and status.

``uncovered_rules`` reports catalog rules that no corpus item expects to fire,
so a rule added without a corpus item cannot pass silently.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from inject_scout.engine import scan
from inject_scout.rules import RULES, Rule


@dataclass(frozen=True)
class Miss:
    """A corpus item that violates its expectation."""

    id: str
    expected: tuple[str, ...] = ()
    found: tuple[str, ...] = ()
    expected_rules: tuple[str, ...] = ()
    found_rules: tuple[str, ...] = ()

    @property
    def reason(self) -> str:
        if not self.expected and not self.expected_rules:
            return f"{self.id}: false positive (found {', '.join(self.found)})"
        parts: list[str] = []
        if self.expected:
            parts.append(
                f"expected {', '.join(self.expected)}; found {', '.join(self.found) or 'none'}"
            )
        if self.expected_rules:
            parts.append(
                f"expected rules {', '.join(self.expected_rules)}; "
                f"found {', '.join(self.found_rules) or 'none'}"
            )
        return f"{self.id}: missed ({'; '.join(parts)})"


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


@dataclass(frozen=True)
class CorpusSummary:
    """Typed demo payload: the corpus counts and id lists a report carries."""

    detected: tuple[str, ...]
    missed_ids: tuple[str, ...]
    attacks: int
    negatives: int


def report_for_corpus(result: CorpusResult) -> CorpusSummary:
    """Adapt an evaluated corpus to the typed payload the report carries.

    The mapping lives beside the domain type so the demo command builds one
    named value instead of an ad-hoc dict the JSON adapter would have to
    merge back into the document.
    """
    return CorpusSummary(
        detected=result.hit_ids,
        missed_ids=tuple(miss.id for miss in result.misses),
        attacks=result.attacks,
        negatives=result.negatives,
    )


def run_corpus(path: str | Path) -> CorpusResult:
    """Evaluate every item in a JSON corpus and classify the result.

    See the module docstring for the policy.  The input is the
    ``{"attacks": [...]}`` document shipped with the tool (each item needs
    ``id`` and ``text``, and optionally ``expected`` and/or
    ``expected_rules``); an item with neither is a negative control.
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
        expected_rules = tuple(item.get("expected_rules") or ())
        result = scan(item["text"])
        found = tuple(result.categories_hit())
        found_rules = tuple(result.finding_ids())

        if expected or expected_rules:
            attacks += 1
            rules_hit = all(rule in found_rules for rule in expected_rules)
            categories_hit = not expected or bool(set(expected) & set(found))
            if rules_hit and categories_hit:
                hits += 1
                hit_ids.append(item_id)
            else:
                misses.append(
                    Miss(
                        id=item_id,
                        expected=expected,
                        found=found,
                        expected_rules=expected_rules,
                        found_rules=found_rules,
                    )
                )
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


def uncovered_rules(path: str | Path, rules: tuple[Rule, ...] = RULES) -> tuple[str, ...]:
    """Catalog rule ids that no item in the corpus expects to fire.

    The corpus is the regression net for the catalog: a rule shipped without a
    matching item would pass silently, so surface the gap instead of trusting
    a count guard.
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    expected = {
        rule_id
        for item in data["attacks"]
        for rule_id in (item.get("expected_rules") or ())
    }
    return tuple(rule.id for rule in rules if rule.id not in expected)