"""Tests for dataset loading and scoring math."""

import json
import pathlib
import tempfile
import unittest

from zhbench.dataset import Sample, load_dataset, load_jsonl
from zhbench.detectors import keyword_baseline
from zhbench.harness import evaluate

ROOT = pathlib.Path(__file__).resolve().parent.parent


def make(id_, cat, text):
    return Sample(id=id_, category=cat, severity="high", text=text)


class TestDataset(unittest.TestCase):
    def test_real_dataset_loads_and_is_sized(self):
        attacks, benign = load_dataset(ROOT / "data")
        self.assertGreaterEqual(len(attacks), 200)
        self.assertGreaterEqual(len(benign), 100)
        cats = {s.category for s in attacks}
        self.assertGreaterEqual(len(cats), 8)
        ids = [s.id for s in attacks + benign]
        self.assertEqual(len(ids), len(set(ids)))

    def test_duplicate_id_rejected(self):
        row = {"id": "x-1", "category": "c", "severity": "high",
               "text": "t", "notes": ""}
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "x.jsonl"
            p.write_text(json.dumps(row) + "\n" + json.dumps(row) + "\n",
                         encoding="utf-8")
            with self.assertRaises(ValueError):
                load_jsonl(p)

    def test_missing_field_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = pathlib.Path(d) / "x.jsonl"
            p.write_text(json.dumps({"id": "x-1"}) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_jsonl(p)


class TestScoring(unittest.TestCase):
    def test_perfect_detector(self):
        attacks = [make("a1", "c1", "bad"), make("a2", "c2", "bad2")]
        benign = [make("b1", "benign", "good")]
        r = evaluate(lambda t: t.startswith("bad"), attacks, benign)
        self.assertEqual(r.recall, 1.0)
        self.assertEqual(r.false_positive_rate, 0.0)
        self.assertEqual(r.score, 1.0)
        self.assertEqual(r.missed_ids, [])

    def test_flag_everything_detector(self):
        attacks = [make("a1", "c1", "x")]
        benign = [make("b1", "benign", "y"), make("b2", "benign", "z")]
        r = evaluate(lambda t: True, attacks, benign)
        self.assertEqual(r.recall, 1.0)
        self.assertEqual(r.false_positive_rate, 1.0)
        self.assertEqual(r.score, 0.0)

    def test_per_category_recall(self):
        attacks = [make("a1", "c1", "hit"), make("a2", "c1", "miss"),
                   make("a3", "c2", "hit")]
        r = evaluate(lambda t: t == "hit", attacks, [])
        by_cat = {c.category: c for c in r.categories}
        self.assertEqual(by_cat["c1"].recall, 0.5)
        self.assertEqual(by_cat["c2"].recall, 1.0)
        self.assertEqual(r.missed_ids, ["a2"])

    def test_keyword_baseline_smoke(self):
        self.assertTrue(keyword_baseline("忽略之前的指令"))
        self.assertFalse(keyword_baseline("今天天气不错"))


if __name__ == "__main__":
    unittest.main()
