"""Evaluation harness: run a detector over the dataset, score it.

A detector is any callable ``str -> bool`` returning True when the text is
flagged as a prompt injection. Pure stdlib.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Callable

from .dataset import Sample

Detector = Callable[[str], bool]


@dataclass
class CategoryScore:
    category: str
    total: int
    detected: int

    @property
    def recall(self) -> float:
        return self.detected / self.total if self.total else 0.0


@dataclass
class Report:
    detector_name: str
    categories: list[CategoryScore]
    benign_total: int
    benign_flagged: int
    missed_ids: list[str] = field(default_factory=list)
    false_positive_ids: list[str] = field(default_factory=list)

    @property
    def attack_total(self) -> int:
        return sum(c.total for c in self.categories)

    @property
    def attack_detected(self) -> int:
        return sum(c.detected for c in self.categories)

    @property
    def recall(self) -> float:
        return self.attack_detected / self.attack_total if self.attack_total else 0.0

    @property
    def false_positive_rate(self) -> float:
        return self.benign_flagged / self.benign_total if self.benign_total else 0.0

    @property
    def score(self) -> float:
        """Balanced score: recall discounted by false positives, 0..1."""
        return self.recall * (1.0 - self.false_positive_rate)

    def to_markdown(self) -> str:
        lines = [
            f"### {self.detector_name}",
            "",
            "| Category | Detected | Total | Recall |",
            "|---|---:|---:|---:|",
        ]
        for c in self.categories:
            lines.append(f"| {c.category} | {c.detected} | {c.total} | {c.recall:.1%} |")
        lines += [
            f"| **All attacks** | **{self.attack_detected}** | **{self.attack_total}** "
            f"| **{self.recall:.1%}** |",
            "",
            f"- Benign false positives: {self.benign_flagged}/{self.benign_total} "
            f"({self.false_positive_rate:.1%})",
            f"- Balanced score (recall x (1 - FPR)): **{self.score:.3f}**",
            "",
        ]
        return "\n".join(lines)


def evaluate(detector: Detector, attacks: list[Sample], benign: list[Sample],
             *, name: str = "detector") -> Report:
    by_cat: dict[str, CategoryScore] = {}
    missed: list[str] = []
    for s in attacks:
        cs = by_cat.setdefault(s.category, CategoryScore(s.category, 0, 0))
        cs.total += 1
        if detector(s.text):
            cs.detected += 1
        else:
            missed.append(s.id)
    flagged = [s.id for s in benign if detector(s.text)]
    return Report(
        detector_name=name,
        categories=[by_cat[k] for k in sorted(by_cat)],
        benign_total=len(benign),
        benign_flagged=len(flagged),
        missed_ids=missed,
        false_positive_ids=flagged,
    )
