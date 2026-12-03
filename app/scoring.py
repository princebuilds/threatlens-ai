"""Deterministic risk priority. The LLM NEVER sets or changes this value.
Not a probability: a transparent weighted score. Weights are initial values; tune and report."""

SEV = {"low": 1, "medium": 2, "high": 3}


def risk(rule_hits, n_sessions: int, abuse_score: int | None, ml_prob: float | None = None) -> dict:
    parts = [
        (
            max([SEV[h.severity] for h in rule_hits], default=0) / 3 * 40,
            40,
        ),  # strongest rule severity
        (min(n_sessions, 10) / 10 * 25, 25),  # campaign size
    ]
    if abuse_score is not None:  # only count what we actually have
        parts.append((abuse_score / 100 * 20, 20))
    if ml_prob is not None:
        parts.append((ml_prob * 15, 15))
    score = round(sum(v for v, _ in parts) / sum(m for _, m in parts) * 100)
    label = "High" if score >= 70 else "Medium" if score >= 40 else "Low"
    return {"score": score, "label": label, "components_used": len(parts)}
