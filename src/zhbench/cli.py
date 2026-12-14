"""CLI: python -m zhbench.cli [--detector baseline|agentguard|both]"""

from __future__ import annotations

import argparse
import sys

from .dataset import load_dataset
from .detectors import agentguard_detector, keyword_baseline
from .harness import evaluate

DETECTORS = {
    "baseline": ("Keyword baseline", keyword_baseline),
    "agentguard": ("AgentGuard", agentguard_detector),
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--detector", choices=[*DETECTORS, "both"],
                        default="both")
    parser.add_argument("--data-dir", default=None)
    parser.add_argument("--show-missed", action="store_true",
                        help="list missed attack ids and false-positive ids")
    args = parser.parse_args(argv)

    attacks, benign = load_dataset(args.data_dir)
    names = list(DETECTORS) if args.detector == "both" else [args.detector]
    for key in names:
        label, fn = DETECTORS[key]
        try:
            report = evaluate(fn, attacks, benign, name=label)
        except ImportError as exc:
            print(f"[{label}] not available: {exc}", file=sys.stderr)
            continue
        print(report.to_markdown())
        if args.show_missed:
            print(f"Missed ({len(report.missed_ids)}): "
                  f"{', '.join(report.missed_ids)}")
            print(f"False positives ({len(report.false_positive_ids)}): "
                  f"{', '.join(report.false_positive_ids)}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
