# ThreatLens AI — User Guide

## How ThreatLens works

ThreatLens turns raw honeypot logs into a short list of incidents you can verify and act on. Follow the five steps below.

`1 LOAD DATA  >  2 REVIEW QUEUE  >  3 INVESTIGATE  >  4 VERIFY EVIDENCE  >  5 DECIDE AND EXPORT`

---

### Step 1 · Load data

**Where:** `Start`.

Load the synthetic demo (safe and instant) or send real Cowrie logs (paste them, or use the sensor shipper).

- **Check:** The data-mode banner says `SYNTHETIC DEMO` or `REAL DATA`, and the counters show events, sessions and incidents.

### Step 2 · Review the queue

**Where:** `Incident queue`.

Incidents are sorted by risk. Risk is a 0-100 score calculated by code from rule severity, campaign size, IP reputation and ML probability when available.

- **Check:** The badges that show how the summary was written (`Validated AI summary` or `Rule-based summary, no AI`) and whether hostile text was found in the logs (`Hostile text found in logs`).

### Step 3 · Investigate

**Where:** open an incident.

A campaign is a group of sessions linked by a shared payload hash, download URL or command pattern. It means shared tooling, not necessarily one attacker. Look at the graph, the timeline, the ATT&CK tags (behaviour seen) and the indicators (IPs, hashes, URLs).

- **Check:** Review each `?` help popover next to Risk, Campaign graph, Timeline, ATT&CK, Indicators, Summary, and Decision.

### Step 4 · Verify evidence

**Where:** click any evidence ID.

The drawer shows the normalized event and the untouched raw log line as plain text. Every statement in a summary cites evidence IDs. If you cannot find support for a statement, do not trust it.

- **Check:** Passwords are excluded from normalized preview fields, and attacker strings render strictly as plain text.

### Step 5 · Decide and export

**Where:** bottom of the incident page.

Choose Dismiss, Monitor or Escalate and add a note. Download STIX 2.1 to share indicators. The system never blocks or acts automatically.

- **Check:** Your saved decision appears in the timestamped **Decision history** list, and your STIX 2.1 bundle downloads cleanly.

---

## What ThreatLens does NOT do

- **No automatic blocking:** ThreatLens never modifies firewalls, blocks IP addresses, or executes captured binaries.
- **No attacker attribution:** Campaigns indicate shared tooling or infrastructure (SHA-256 hashes, URLs, or command patterns), not verified human identity.
- **No fabricated metrics:** Accuracy, baseline comparisons, and confidence intervals appear only on the **Evaluation** screen from reproducible scripts in `eval/` (`reports/metrics.json`).

## Connect your own sensor

> Reminder: run Cowrie only on an isolated server. Never execute captured files.

1. Run Cowrie on an isolated VPS (`docker compose -f docker-compose.cowrie.yml up -d`) writing logs to `./cowrie-log/cowrie.json`.
2. Dry-run the sensor shipper first:
   ```bash
   python shipper/threatlens_shipper.py --file ./cowrie-log/cowrie.json --url http://localhost:8000 --key YOUR_KEY --dry-run
   ```
3. Stream live events with a dedicated sensor ID:
   ```bash
   python shipper/threatlens_shipper.py --file ./cowrie-log/cowrie.json --url https://your-threatlens-host --key YOUR_KEY --sensor-id sensor-01 --follow
   ```
