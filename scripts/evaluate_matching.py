from __future__ import annotations

import argparse
import sqlite3
from dataclasses import dataclass
from typing import Optional, Dict


def shorten_cpe_uri(raw: Optional[str]) -> Optional[str]:
    if raw is None:
        return None
    s = str(raw).strip()
    if not s or s.lower() == "null":
        return None
    if s.startswith("cpe:2.3:"):
        parts = s.split(":")
        if len(parts) >= 5:
            return ":".join(parts[:5])
        return s
    if s.startswith("cpe:/"):
        parts = s.split(":")
        if len(parts) >= 4:
            return ":".join(parts[:4])
        return s
    return s


@dataclass
class Scores:
    tp: int
    fp: int
    fn: int
    # For apps without ground-truth CPE (negatives)
    neg_total: int = 0
    neg_assigned: int = 0  # assigned some CPE where truth is None

    @property
    def precision(self) -> Optional[float]:
        denom = self.tp + self.fp
        return self.tp / denom if denom else None

    @property
    def recall(self) -> Optional[float]:
        denom = self.tp + self.fn
        return self.tp / denom if denom else None

    @property
    def accuracy(self) -> Optional[float]:
        # Accuracy without TN (not defined here): TP / (TP+FP+FN)
        denom = self.tp + self.fp + self.fn
        return self.tp / denom if denom else None

    @property
    def far(self) -> Optional[float]:
        # False Assignment Rate among apps with no ground-truth CPE
        # FAR = (assigned on negatives) / (total negatives)
        return (self.neg_assigned / self.neg_total) if self.neg_total else None


def fetch_truth(con: sqlite3.Connection) -> Dict[str, Optional[str]]:
    truth: Dict[str, Optional[str]] = {}
    for product_code, cpe_uri in con.execute(
        "SELECT product_code, cpe_uri FROM msi_truth_expected"
    ):
        truth[product_code] = None if cpe_uri is None else str(cpe_uri)
    return truth


def fetch_predictions(con: sqlite3.Connection) -> Dict[str, Optional[str]]:
    preds: Dict[str, Optional[str]] = {}
    sql = (
        "SELECT mpc.product_code,"
        " COALESCE(mpc.cpe_uri, 'cpe:2.3:' || c.part || ':' || c.vendor || ':' || c.product) AS pred_uri "
        "FROM msi_product_cpe mpc "
        "LEFT JOIN cpe c ON c.cpe_name_id = mpc.cpe_name_id "
        "WHERE mpc.is_best = 1"
    )
    for product_code, pred_uri in con.execute(sql):
        preds[product_code] = pred_uri
    return preds


def evaluate(db_path: str) -> Scores:
    con = sqlite3.connect(db_path)
    try:
        truth = fetch_truth(con)
        preds = fetch_predictions(con)

        tp = fp = fn = 0
        neg_total = 0
        neg_assigned = 0

        for product_code, truth_uri in truth.items():
            pred_uri = preds.get(product_code)

            # Ground-truth positive (has a CPE)
            if truth_uri is not None:
                if pred_uri is None:
                    fn += 1
                    continue
                t = shorten_cpe_uri(truth_uri)
                p = shorten_cpe_uri(pred_uri)
                if p is None:
                    fn += 1
                elif p == t:
                    tp += 1
                else:
                    fp += 1
            else:
                # Ground-truth negative (no CPE exists)
                neg_total += 1
                p = shorten_cpe_uri(pred_uri) if pred_uri is not None else None
                if p is not None:
                    neg_assigned += 1

        return Scores(tp=tp, fp=fp, fn=fn, neg_total=neg_total, neg_assigned=neg_assigned)
    finally:
        con.close()


def main() -> None:
    ap = argparse.ArgumentParser(description="Evaluate CPE matching accuracy using ground truth table.")
    ap.add_argument("--db", default="app-scanner.db", help="Path to SQLite DB (default: app-scanner.db)")
    args = ap.parse_args()

    s = evaluate(args.db)
    def fmt(x: Optional[float]) -> str:
        return f"{x:.4f}" if x is not None else "NA"

    print("Evaluation (including FAR for apps without ground-truth CPE):")
    print(f"  TP: {s.tp}  FP: {s.fp}  FN: {s.fn}")
    print(f"  正解率(accuracy): {fmt(s.accuracy)}  適合率(precision): {fmt(s.precision)}  再現率(recall): {fmt(s.recall)}")
    print(f"  FAR (no-truth apps): {fmt(s.far)}  [neg_total={s.neg_total}, neg_assigned={s.neg_assigned}]")


if __name__ == "__main__":
    main()
