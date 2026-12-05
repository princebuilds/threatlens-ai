# ThreatLens AI — Evaluation Report (Phase P3)

> [!IMPORTANT]
> **SYNTHETIC - tests code, not detection quality**
> No REAL honeypot logs exist yet in `eval/manifests/real.json`. All metrics below measure code and harness behavior on frozen `SYNTHETIC` data only.

## Run Metadata
- **Data Mode**: `SYNTHETIC`
- **Git Commit**: `5bdaa56`
- **Date**: `2026-12-04`
- **Seed**: `202703`
- **Dataset SHA-256 (`synthetic_eval.jsonl`)**: `ed54c5001281783467d8ccd42d3ead361daf4508eefc523959df809c39e6e2ee`
- **Labels A1 SHA-256**: `ad63b4f6d79d15df76f9c84bc0988ab4a2dc26a02a9bdfeea6cbcfffd714c395`
- **Labels A2 SHA-256**: `e90efa21e76ef002142f1a8be79cf7e4a7dea5bf645f4d2aee74ac28254cadfb`

## E2: Rules vs. Session Labels & Baselines (`SYNTHETIC`)
- **Evaluated Sessions**: 60
- **Inter-Annotator Agreement (A1 vs A2)**: raw=0.9500, Cohen's kappa=0.9369 (n=60)

| Model / Baseline | Accuracy (Wilson 95% CI) | Macro F1 |
|---|---|---|
| **ThreatLens Rules** | 0.8833 (95% CI 0.7782–0.9423, n=60) | 0.8765 |
| Baseline: Keyword Rule | 0.4333 (95% CI 0.3157–0.5590, n=60) | 0.3418 |
| Baseline: Majority (`recon`) | 0.2333 (95% CI 0.1444–0.3544, n=60) | 0.0757 |

### Per-Rule Precision & Coverage (`SYNTHETIC`)
| Rule | Target Class | Hits | Coverage (95% CI) | Precision on Hits (95% CI) |
|---|---|---|---|---|
| `R-BRUTE-IP` | `brute_force` | 0 | 0.0000 (95% CI 0.0000–0.0602, n=60) | 0.0000 (95% CI 0.0000–0.0000, n=0) |
| `R-BRUTE-S` | `brute_force` | 16 | 0.2667 (95% CI 0.1713–0.3901, n=60) | 0.7500 (95% CI 0.5050–0.8982, n=16) |
| `R-CLEAN` | `payload_drop` | 3 | 0.0500 (95% CI 0.0171–0.1370, n=60) | 1.0000 (95% CI 0.4385–1.0000, n=3) |
| `R-EXEC` | `payload_drop` | 7 | 0.1167 (95% CI 0.0577–0.2218, n=60) | 1.0000 (95% CI 0.6457–1.0000, n=7) |
| `R-RECON` | `recon` | 20 | 0.3333 (95% CI 0.2273–0.4594, n=60) | 0.7000 (95% CI 0.4810–0.8545, n=20) |
| `R-TRANSFER` | `payload_drop` | 15 | 0.2500 (95% CI 0.1578–0.3723, n=60) | 0.8667 (95% CI 0.6212–0.9626, n=15) |

### Confusion Matrix (True rows × Predicted columns, `SYNTHETIC`)
| True \ Pred | scan_only | brute_force | recon | payload_drop | other |
|---|---|---|---|---|---|
| `scan_only` | 10 | 0 | 0 | 0 | 0 |
| `brute_force` | 0 | 12 | 0 | 0 | 2 |
| `recon` | 0 | 0 | 12 | 2 | 0 |
| `payload_drop` | 0 | 0 | 0 | 13 | 1 |
| `other` | 0 | 0 | 2 | 0 | 6 |

### Three Concrete Error Examples (`SYNTHETIC`)
- **false_positive** (`syn-fp-health-00`): Benign command matched recon signature. Details: `{"kind": "false_positive", "session_id": "syn-fp-health-00", "true_label": "other", "predicted_label": "recon", "rules_fired": ["R-RECON"], "sample_commands": ["uname -a"], "reason": "Benign command matched recon signature."}`
- **miss** (`syn-brute-slow-00`): Activity fell below threshold or used an unmapped transfer method. Details: `{"kind": "miss", "session_id": "syn-brute-slow-00", "true_label": "brute_force", "predicted_label": "other", "rules_fired": [], "sample_commands": [], "reason": "Activity fell below threshold or used an unmapped transfer method."}`
- **ambiguous** (`syn-ambig-00`): Annotators disagreed on whether probe-only URL check counts as payload_drop or recon. Details: `{"kind": "ambiguous", "session_id": "syn-ambig-00", "annotator_1": "recon", "annotator_2": "payload_drop", "predicted_label": "payload_drop", "rules_fired": ["R-RECON", "R-TRANSFER"], "sample_commands": ["uname -a", "curl -I http://198.51.100.90/health?n=0"], "reason": "Annotators disagreed on whether probe-only URL check counts as payload_drop or recon."}`

## E3: Campaign Correlation & False-Merge Guards (`SYNTHETIC`)
- **Campaigns Found**: 4 (16 / 60 sessions)
- **Campaign Size Distribution**: `{"3": 2, "4": 1, "6": 1}`
- **Payload Sessions Grouped**: 0.7143 (95% CI 0.4535–0.8828, n=14)
- **False-Merge Guards Passed**: `True` (`{"empty_sha256_not_merged": true, "short_command_list_not_merged": true, "shared_ip_only_not_merged": true}`)
- Manual review sheet exported to `reports/e3_campaign_review_sheet.md`.

## Risk Weight Sensitivity (±20%)
- Offline benchmark runs with abuse_score=None and ml_prob=None; perturbing inactive components produces 0 flips.
| Weight | Delta | Incidents | Label Flips | Max Score Delta |
|---|---|---|---|---|
| `rule_severity` | -20% | 29 | 2 | 4 |
| `rule_severity` | +20% | 29 | 0 | 4 |
| `campaign_size` | -20% | 29 | 3 | 5 |
| `campaign_size` | +20% | 29 | 0 | 4 |
| `abuse_score` | -20% | 29 | 0 | 0 |
| `abuse_score` | +20% | 29 | 0 | 0 |
| `ml_prob` | -20% | 29 | 0 | 0 |
| `ml_prob` | +20% | 29 | 0 | 0 |

## E6: Throughput & Latency
- Live timing benchmark is written separately to `reports/e6_throughput.md` so `reports/metrics.json` remains byte-identical across repeated runs.

## Limitations
1. **Synthetic data only**: No real Cowrie honeypot logs have been collected yet; numbers test code paths and reproducibility, not real-world precision/recall.
2. **No Cowrie port-scan visibility**: Cowrie cannot observe raw network port scans without Zeek flow data (`scan_only` reflects connect+disconnect sessions only).
3. **No campaign recall ground truth**: Correlation review measures precision on grouped campaigns via `e3_campaign_review_sheet.md`; unmerged split campaigns are not measured against true attacker attribution.
