"""Evaluation harness for Nexus Scam Shield.

Measures Accuracy, Precision, Recall, F1, False-Positive Rate (FPR), and Confusion Matrix
on the held-out `test` split (or `dev` during rule/prompt iteration).
"""

import argparse
import csv
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

os.environ["LLM_MODE"] = os.environ.get("EVAL_LLM_MODE", "offline")
os.environ["ENABLE_URL_UNSHORTENING"] = "false"

from app.agents.risk_engine import UnifiedRiskEngine  # noqa: E402
from app.config import get_settings  # noqa: E402

get_settings.cache_clear()

EVAL_DIR = Path(__file__).resolve().parent
DATASET_PATH = EVAL_DIR / "dataset.csv"
MISCLASSIFIED_PATH = EVAL_DIR / "misclassified.csv"
REPORT_PATH = EVAL_DIR / "report.json"


def run_evaluation(split: str = "test") -> dict:
    engine = UnifiedRiskEngine()
    rows = list(csv.DictReader(DATASET_PATH.open("r", encoding="utf-8")))
    if split != "all":
        rows = [r for r in rows if r["split"] == split]

    tp = fp = tn = fn = 0
    misclassified: list[dict] = []

    for row in rows:
        expected_scam = row["label"] == "scam"
        result = engine.scan_text(
            raw_text=row["text"],
            language="en",
            db=None,
            user=None,
            allow_network=False,
        )
        # Strict evaluation: flagging a safe message as either "scam" OR "suspicious" counts as a False Positive!
        predicted_threat = result.verdict in {"scam", "suspicious"}

        if expected_scam and predicted_threat:
            tp += 1
        elif not expected_scam and predicted_threat:
            fp += 1
            misclassified.append({**row, "predicted": result.verdict, "risk": result.risk_score, "error": "FP"})
        elif expected_scam and not predicted_threat:
            fn += 1
            misclassified.append({**row, "predicted": result.verdict, "risk": result.risk_score, "error": "FN"})
        else:
            tn += 1

    total = tp + tn + fp + fn
    accuracy = (tp + tn) / total if total else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    with MISCLASSIFIED_PATH.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["id", "split", "label", "predicted", "risk", "error", "category", "language", "text"],
        )
        writer.writeheader()
        writer.writerows(misclassified)

    report = {
        "split": split,
        "llm_mode": os.environ["LLM_MODE"],
        "total": total,
        "confusion_matrix": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "accuracy": round(accuracy * 100, 2),
        "precision": round(precision * 100, 2),
        "recall": round(recall * 100, 2),
        "f1": round(f1 * 100, 2),
        "false_positive_rate": round(fpr * 100, 2),
        "misclassified_count": len(misclassified),
    }
    REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"\n=== Nexus Scam Shield Evaluation (split={split}, mode={os.environ['LLM_MODE']}) ===")
    print(f"Total samples : {total}")
    print(f"Accuracy      : {report['accuracy']:.2f}% (target >= 95.00%)")
    print(f"Precision     : {report['precision']:.2f}%")
    print(f"Recall        : {report['recall']:.2f}%")
    print(f"F1 Score      : {report['f1']:.2f}%")
    print(f"False Pos Rate: {report['false_positive_rate']:.2f}% (target < 3.00%)")
    print(f"Confusion Matrix -> TP={tp}, FP={fp}, FN={fn}, TN={tn}")
    print(f"Misclassified saved to: {MISCLASSIFIED_PATH} ({len(misclassified)} items)")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--split", choices=["dev", "test", "all"], default="test")
    args = parser.parse_args()
    run_evaluation(args.split)
