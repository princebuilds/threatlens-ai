"""Statistical helpers for ThreatLens evaluation (Wilson 95% CI, Cohen's kappa, metrics)."""

from __future__ import annotations

import math
from collections import Counter

BEHAVIOUR_CLASSES = ("scan_only", "brute_force", "recon", "payload_drop", "other")
_Z_95 = 1.959963984540054


def wilson_ci(successes: int, total: int) -> dict[str, float]:
    """Return rate and 95% Wilson score confidence interval."""
    if total <= 0:
        return {"rate": 0.0, "ci_low": 0.0, "ci_high": 0.0, "n": 0, "k": 0}
    p = successes / total
    z2 = _Z_95 * _Z_95
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    half = (_Z_95 * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)) / denom
    return {
        "rate": round(p, 4),
        "ci_low": round(max(0.0, center - half), 4),
        "ci_high": round(min(1.0, center + half), 4),
        "n": total,
        "k": successes,
    }


def cohen_kappa(
    labels_a: dict[str, str],
    labels_b: dict[str, str],
    classes: tuple[str, ...] = BEHAVIOUR_CLASSES,
) -> dict[str, float | int]:
    """Compute raw agreement and Cohen's kappa over overlapping labeled session IDs."""
    shared_ids = sorted(set(labels_a) & set(labels_b))
    n = len(shared_ids)
    if n == 0:
        return {"n": 0, "raw_agreement": 0.0, "cohen_kappa": 0.0}

    seq_a = [labels_a[sid] for sid in shared_ids]
    seq_b = [labels_b[sid] for sid in shared_ids]
    agree = sum(1 for a, b in zip(seq_a, seq_b) if a == b)
    po = agree / n

    ca = Counter(seq_a)
    cb = Counter(seq_b)
    all_classes = sorted(set(classes) | set(ca) | set(cb))
    pe = sum((ca[c] / n) * (cb[c] / n) for c in all_classes)
    if abs(1.0 - pe) < 1e-12:
        kappa = 1.0 if abs(po - 1.0) < 1e-12 else 0.0
    else:
        kappa = (po - pe) / (1.0 - pe)

    return {
        "n": n,
        "raw_agreement": round(po, 4),
        "cohen_kappa": round(kappa, 4),
    }


def confusion_matrix(
    y_true: list[str],
    y_pred: list[str],
    classes: tuple[str, ...] = BEHAVIOUR_CLASSES,
) -> dict[str, dict[str, int]]:
    """Build nested dict confusion matrix: matrix[true_label][pred_label] = count."""
    matrix = {t: {p: 0 for p in classes} for t in classes}
    for t, p in zip(y_true, y_pred):
        t_key = t if t in matrix else "other"
        p_key = p if p in matrix[t_key] else "other"
        matrix[t_key][p_key] += 1
    return matrix


def classification_metrics(
    y_true: list[str],
    y_pred: list[str],
    classes: tuple[str, ...] = BEHAVIOUR_CLASSES,
) -> dict[str, object]:
    """Compute overall accuracy (with Wilson CI), macro F1, and per-class precision/recall/F1."""
    n = len(y_true)
    correct = sum(1 for t, p in zip(y_true, y_pred) if t == p)
    cm = confusion_matrix(y_true, y_pred, classes)

    per_class: dict[str, dict[str, object]] = {}
    f1_values: list[float] = []
    for cls in classes:
        tp = cm[cls][cls]
        fp = sum(cm[other][cls] for other in classes if other != cls)
        fn = sum(cm[cls][other] for other in classes if other != cls)
        support = tp + fn
        prec = wilson_ci(tp, tp + fp)
        rec = wilson_ci(tp, support)
        p_val = prec["rate"]
        r_val = rec["rate"]
        f1 = round((2.0 * p_val * r_val) / (p_val + r_val), 4) if (p_val + r_val) > 0 else 0.0
        if support > 0:
            f1_values.append(f1)
        per_class[cls] = {
            "support": support,
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": prec,
            "recall": rec,
            "f1": f1,
        }

    macro_f1 = round(sum(f1_values) / len(f1_values), 4) if f1_values else 0.0
    return {
        "n": n,
        "accuracy": wilson_ci(correct, n),
        "macro_f1": macro_f1,
        "per_class": per_class,
        "confusion_matrix": cm,
    }
