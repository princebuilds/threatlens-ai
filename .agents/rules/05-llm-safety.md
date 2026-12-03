# LLM safety
- LLM input: one incident per call, at most 40 evidence events, fields truncated to 200 characters, control characters stripped, passwords excluded.
- The LLM has no tools, no network, no file access. It returns JSON that must pass the schema and the evidence validator.
- Validator must reject: unknown evidence ids; IPs, URLs or SHA-256 values not present in the evidence; ATT&CK ids not produced by fired rules.
- Risk score, rule hits and injection flags are computed by code and shown beside the narrative. The LLM can never change them.
- On two failed validations, fall back to the deterministic report and show a visible badge.
- Maintain a prompt-injection test suite (30+ cases) that runs in CI with a fake adversarial model, plus a script to run it against a real model.
