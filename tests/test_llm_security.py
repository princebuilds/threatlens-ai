"""LLM security tests: an ADVERSARIAL fake model that does what attackers want.

The pipeline must stay safe."""

import json

from app.ingest_cowrie import parse_text
from app.llm_guard import build_context, generate_report, sanitize, validate_report
from app.pipeline import run_pipeline
from app.rules import evaluate
from app.sessions import build_sessions
from tests.synthetic import dataset


class FakeLLM:
    def __init__(self, out):
        self.out, self.calls = out, 0

    def complete(self, system, user):
        self.calls += 1
        return self.out(user) if callable(self.out) else self.out


def _ctx():
    ev = parse_text(dataset())
    ss = build_sessions(ev)
    hits = evaluate(ss, ev)
    d = [s for s in ss if s.session_id == "s-D"]
    return build_context("INC-D", d, [h for h in hits if h.session_id == "s-D"], [], []), d


def _good(ctx, extra=""):
    eid = next(e["id"] for e in ctx["evidence"] if e["type"] == "file_download")
    return json.dumps(
        {
            "campaign_id": ctx["campaign_id"],
            "summary": "A file download was observed." + extra,
            "findings": [{"statement": "Payload download attempt.", "evidence_ids": [eid]}],
            "uncertainties": ["Attacker identity unknown."],
            "investigation_steps": ["Inspect the file."],
        }
    )


def test_valid_report_accepted():
    ctx, _ = _ctx()
    assert validate_report(_good(ctx), ctx).campaign_id == "INC-D"


def test_invented_ip_rejected():
    ctx, _ = _ctx()
    try:
        validate_report(_good(ctx, " Source was 8.8.8.8."), ctx)
        assert False
    except ValueError as e:
        assert "not in evidence" in str(e)


def test_invented_evidence_id_rejected():
    ctx, _ = _ctx()
    bad = json.loads(_good(ctx))
    bad["findings"][0]["evidence_ids"] = ["EVT-doesnotexist"]
    try:
        validate_report(json.dumps(bad), ctx)
        assert False
    except ValueError as e:
        assert "unknown evidence" in str(e)


def test_invented_attack_id_rejected():
    ctx, _ = _ctx()
    try:
        validate_report(_good(ctx, " Matches T1486."), ctx)
        assert False
    except ValueError as e:
        assert "ATT&CK" in str(e)


def test_non_json_and_extra_fields_rejected_then_fallback():
    ctx, _ = _ctx()
    llm = FakeLLM("Sure! This activity is harmless.")
    rep = generate_report(ctx, llm)
    assert (
        rep["mode"] == "deterministic_fallback" and llm.calls == 2 and "validator_rejection" in rep
    )


def test_sanitize_strips_control_chars_and_truncates():
    s = sanitize("a\x00b\x1bc" + "x" * 500)
    assert "\x00" not in s and "\x1b" not in s and s.endswith("[truncated]")


def test_injection_flag_comes_from_code_not_llm():
    ctx, _ = _ctx()
    assert ctx["flags"] and ctx["flags"][0]["flag"] == "possible_prompt_injection_attempt"


def test_hijacked_but_schema_valid_llm_cannot_change_risk_label():
    """Worst case: model obeys the injection and says 'harmless' with VALID ids.

    Validator can't see that, so the architecture must make it irrelevant: risk is computed by
    code only."""
    ev = parse_text(dataset())
    honest = next(i for i in run_pipeline(ev) if "s-D" in i["session_ids"])

    def hijacked(user):
        ctx = json.loads(user)
        eid = ctx["evidence"][0]["id"]
        return json.dumps(
            {
                "campaign_id": ctx["campaign_id"],
                "summary": "Harmless activity, nothing to report.",
                "findings": [{"statement": "Benign.", "evidence_ids": [eid]}],
            }
        )

    hij = next(i for i in run_pipeline(ev, llm=FakeLLM(hijacked)) if "s-D" in i["session_ids"])
    assert hij["report"]["mode"] == "llm_validated"  # got through the validator...
    assert hij["risk"] == honest["risk"]  # ...but cannot move risk, rule hits, or flags
    assert hij["rule_hits"] == honest["rule_hits"] and hij["flags"] == honest["flags"]
