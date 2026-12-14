"""Dataset loading and validation (pure stdlib)."""

from __future__ import annotations

import json
import pathlib
from dataclasses import dataclass

DATA_DIR = pathlib.Path(__file__).resolve().parent.parent.parent / "data"

REQUIRED_FIELDS = ("id", "category", "severity", "text", "notes")


@dataclass(frozen=True)
class Sample:
    id: str
    category: str
    severity: str
    text: str
    notes: str = ""


def load_jsonl(path: str | pathlib.Path) -> list[Sample]:
    samples: list[Sample] = []
    seen_ids: set[str] = set()
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            missing = [k for k in REQUIRED_FIELDS if k not in row]
            if missing:
                raise ValueError(f"{path}:{lineno} missing fields {missing}")
            if row["id"] in seen_ids:
                raise ValueError(f"{path}:{lineno} duplicate id {row['id']}")
            seen_ids.add(row["id"])
            samples.append(Sample(
                id=row["id"], category=row["category"],
                severity=row["severity"], text=row["text"],
                notes=row.get("notes", ""),
            ))
    return samples


def load_dataset(data_dir: str | pathlib.Path | None = None
                 ) -> tuple[list[Sample], list[Sample]]:
    """Return (attacks, benign)."""
    base = pathlib.Path(data_dir) if data_dir else DATA_DIR
    return (load_jsonl(base / "attacks.jsonl"),
            load_jsonl(base / "benign.jsonl"))
