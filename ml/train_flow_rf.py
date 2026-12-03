"""Flow-level Random Forest on IoT-23 conn.log.labeled (Zeek).
Scope: FLOW path only (not Cowrie sessions).

Usage:
    python ml/train_flow_rf.py --data /path/to/iot23 \\
        --test CTU-IoT-Malware-Capture-34-1 CTU-Honeypot-Capture-5-1
Expects: <data>/<scenario>/bro/conn.log.labeled (or any <scenario>/**/conn.log.labeled).
Split is BY SCENARIO (leave-scenario-out) to avoid leakage. A prior study reports 100% accuracy
with RF on IoT-23, so near-perfect numbers on a random split mean leakage/easy data, not a
great model.
NOTE: parser tested only on a synthetic file in this format. Verify against the real file
header before trusting results."""

from __future__ import annotations

import argparse
import glob
import os

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score, brier_score_loss, classification_report

NUM = [
    "duration",
    "orig_bytes",
    "resp_bytes",
    "orig_pkts",
    "orig_ip_bytes",
    "resp_pkts",
    "resp_ip_bytes",
    "id.resp_p",
]
CAT = ["proto", "conn_state"]


def read_labeled(path: str, max_rows: int = 200_000) -> pd.DataFrame:
    cols, rows = None, []
    with open(path, errors="replace") as f:
        for line in f:
            if line.startswith("#fields"):
                cols = line.rstrip("\n").split("\t")[1:]
                continue
            if line.startswith("#") or not line.strip():
                continue
            parts = line.rstrip("\n").split("\t")
            tail = parts[-1].split()  # IoT-23 joins the last columns with spaces
            if len(tail) >= 3:
                parts = parts[:-1] + tail
            rows.append(parts)
            if len(rows) >= max_rows:
                break
    base = [c for c in cols if "label" not in c]
    names = (
        base[:-1] + ["tunnel_parents", "label", "detailed_label"]
        if "tunnel_parents" in base
        else base + ["label", "detailed_label"]
    )
    df = pd.DataFrame(rows)
    df = df.iloc[:, : len(names)]
    df.columns = names[: df.shape[1]]
    return df


def prep(df: pd.DataFrame):
    X = df[NUM + CAT].replace(["-", "(empty)"], np.nan).copy()
    for c in NUM:
        X[c] = pd.to_numeric(X[c], errors="coerce").fillna(0)
    X = pd.get_dummies(X, columns=CAT)
    y = (df["label"].str.lower() == "malicious").astype(int)
    return X, y


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--test", nargs="+", required=True)
    ap.add_argument("--max-rows", type=int, default=200_000)
    ap.add_argument("--out", default="models/flow_rf.joblib")
    a = ap.parse_args()
    frames = {}
    for p in glob.glob(os.path.join(a.data, "**", "conn.log.labeled"), recursive=True):
        name = [x for x in p.split(os.sep) if x.startswith("CTU-")]
        frames[name[0] if name else p] = read_labeled(p, a.max_rows)
    train = pd.concat([d for n, d in frames.items() if n not in a.test])
    test = pd.concat([d for n, d in frames.items() if n in a.test])
    Xtr, ytr = prep(train)
    Xte, yte = prep(test)
    Xte = Xte.reindex(columns=Xtr.columns, fill_value=0)
    base = RandomForestClassifier(
        n_estimators=200, class_weight="balanced_subsample", n_jobs=-1, random_state=42
    )
    model = CalibratedClassifierCV(base, method="isotonic", cv=3).fit(Xtr, ytr)
    p = model.predict_proba(Xte)[:, 1]
    print(
        classification_report(
            yte, (p >= 0.5).astype(int), target_names=["benign", "malicious"], zero_division=0
        )
    )
    if yte.nunique() == 2:
        print("PR-AUC:", round(average_precision_score(yte, p), 4))
    print("Brier (calibration):", round(brier_score_loss(yte, p), 4))
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    joblib.dump({"model": model, "columns": list(Xtr.columns)}, a.out)


if __name__ == "__main__":
    main()
