import { expect, test } from "@playwright/test";

const VIEWPORTS = [
  { width: 1280, height: 800 },
  { width: 768, height: 900 },
  { width: 390, height: 844 },
];

test("hard UI cases: API down error + Retry and slow API skeletons", async ({ page }) => {
  // 1. API completely down -> friendly error alert + Retry button, zero stack traces
  await page.route("**/overview", async (route) => {
    await route.fulfill({
      status: 503,
      contentType: "application/json",
      headers: { "X-Request-ID": "req-down-503" },
      body: JSON.stringify({
        error: "service_unavailable",
        message: "Database offline",
        request_id: "req-down-503",
      }),
    });
  });

  await page.addInitScript(() => {
    window.localStorage.setItem("tl_has_visited", "1");
  });
  await page.goto("/");
  await expect(page.getByText(/Database offline.*req-down-503/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry" })).toBeVisible();
  const bodyText = await page.locator("body").innerText();
  expect(bodyText).not.toContain("Traceback");

  // 2. Slow API -> skeleton loading rows appear before data arrives
  await page.unroute("**/overview");
  let releaseOverview!: () => void;
  const gate = new Promise<void>((resolve) => {
    releaseOverview = resolve;
  });

  await page.route("**/overview", async (route) => {
    await gate;
    await route.continue();
  });

  await page.goto("/");
  await expect(page.getByLabel("Loading content")).toBeVisible();
  releaseOverview();
  await expect(page.getByRole("heading", { name: "Overview & ingestion status" })).toBeVisible();
});

test("hard UI cases: 1000-session incident, queue pagination (>25), and hostile Unicode/10k strings across 1280/768/390px", async ({
  page,
}) => {
  let alertTriggered = false;
  page.on("dialog", async (dialog) => {
    alertTriggered = true;
    await dialog.dismiss();
  });

  const thousandSessions = Array.from({ length: 1000 }, (_, i) => `sess-1k-${i}`);
  const xss = '<img src=x onerror="alert(1)">';
  const rlo = "\u202eexe.ndm\u202c";
  const emoji = "🧨👾🔓";
  const longToken = "cmd_" + "A".repeat(10_000);

  const hugeIncident = {
    id: "CAMP-1000SESS",
    type: "campaign",
    session_ids: thousandSessions,
    source_ips: ["198.51.100.1", "203.0.113.2"],
    first_seen: "2026-01-20T00:00:00Z",
    last_seen: "2026-01-20T12:00:00Z",
    rule_hits: [
      {
        rule_id: "R-TRANSFER",
        name: `Tool transfer ${xss} ${rlo} ${emoji}`,
        attack_id: "T1105",
        severity: "high",
        session_id: "sess-1k-0",
        evidence_ids: ["EVT-hostile10k"],
      },
    ],
    shared_indicators: [
      { kind: "sha256", value: "a".repeat(64), session_ids: thousandSessions.slice(0, 50) },
    ],
    iocs: [
      { kind: "ip", value: "198.51.100.1" },
      { kind: "url", value: `http://198.51.100.1/${xss}?q=${emoji}` },
    ],
    enrichment: [{ source: "abuseipdb", ip: "198.51.100.1", status: "no_api_key" }],
    flags: [{ flag: "possible_prompt_injection_attempt", evidence_id: "EVT-hostile10k" }],
    risk: { score: 92, label: "High", components_used: 3 },
    report: {
      campaign_id: "CAMP-1000SESS",
      mode: "deterministic_fallback",
      summary: `Hostile summary ${xss} ${rlo} ${emoji}`,
      findings: [
        {
          statement: `Finding ${xss} ${rlo} ${emoji}`,
          evidence_ids: ["EVT-hostile10k"],
        },
      ],
      uncertainties: [`Uncertainty ${emoji}`],
      investigation_steps: ["Inspect evidence drawer"],
    },
    review: "pending",
    review_history: [],
  };

  // Create 35 incidents so queue tests 25-per-page pagination (Page 1 of 2 -> Next page)
  const manyIncidents = [
    hugeIncident,
    ...Array.from({ length: 34 }, (_, idx) => ({
      ...hugeIncident,
      id: `INC-PAG-${String(idx + 2).padStart(3, "0")}`,
      type: "single_session",
      session_ids: [`sess-p-${idx}`],
      source_ips: [`192.0.2.${10 + (idx % 200)}`],
      shared_indicators: [],
      risk: { score: Math.max(10, 80 - idx), label: idx < 10 ? "High" : "Medium", components_used: 2 },
    })),
  ];

  await page.route("**/overview", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        events_count: 1034,
        sessions_count: 1034,
        incidents_count: manyIncidents.length,
        rejections_count: 0,
        sensor_ids: ["sensor-01"],
        schema_version: 1,
        data_mode: "SYNTHETIC",
        last_ingest_at: "2026-01-20T12:00:00Z",
        llm_configured: false,
        llm_provider: "none",
        llm_budget: { requests_used: 0, requests_remaining: 50, daily_max_requests: 50, fallback_count: 1 },
        llm_mode_default: "deterministic_fallback",
        abuseipdb_configured: false,
        p2_auth_enabled: false,
        token_protection_enabled: false,
      }),
    });
  });

  await page.route("**/incidents", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(manyIncidents),
    });
  });

  await page.route("**/incidents/CAMP-1000SESS/timeline", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        incident_id: "CAMP-1000SESS",
        events: [
          {
            event_id: "EVT-hostile10k",
            session_id: "sess-1k-0",
            sensor_id: "sensor-01",
            source_ip: "198.51.100.1",
            timestamp_utc: "2026-01-20T00:00:01Z",
            event_type: "command",
            fields: {
              username: `root_${xss}_${rlo}_${emoji}`,
              input: `${longToken} ${xss} ${rlo} ${emoji}`,
            },
          },
        ],
      }),
    });
  });

  await page.route("**/events/EVT-hostile10k", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        normalized: {
          event_id: "EVT-hostile10k",
          sensor_id: "sensor-01",
          timestamp_utc: "2026-01-20T00:00:01Z",
          source_ip: "198.51.100.1",
          session_id: "sess-1k-0",
          event_type: "command",
          raw_event_ref: "abc123",
          fields: { username: `u_${xss}_${rlo}`, input: `${longToken} ${emoji}` },
        },
        raw: JSON.stringify({ input: longToken, xss, rlo, emoji }),
      }),
    });
  });

  await page.addInitScript(() => {
    window.localStorage.setItem("tl_has_visited", "1");
  });
  await page.goto("/");

  // Verify pagination on Incident queue (35 incidents -> Page 1 of 2 -> Next page)
  await page.getByRole("button", { name: "Incident queue", exact: true }).click();
  await expect(page.getByText(/Page 1 of 2 \(35 matching/)).toBeVisible();
  await page.getByRole("button", { name: "Next page" }).click();
  await expect(page.getByText(/Page 2 of 2/)).toBeVisible();
  await page.getByRole("button", { name: "Previous page" }).click();

  // Open 1000-session campaign incident & inspect across 1280, 768, 390 viewports
  await page.locator("button.tl-incident-row", { hasText: "CAMP-1000SESS" }).click();
  await expect(page.getByRole("img", { name: /Campaign correlation graph/ })).toBeVisible();
  await expect(page.getByText(/Hostile summary/).first()).toBeVisible();

  for (const vp of VIEWPORTS) {
    await page.setViewportSize(vp);
    const diag = await page.evaluate(() => {
      const cw = document.documentElement.clientWidth;
      const sw = document.documentElement.scrollWidth;
      const offenders = Array.from(document.querySelectorAll("*"))
        .filter((el) => el.getBoundingClientRect().right > cw + 1)
        .slice(0, 5)
        .map((el) => `${el.tagName}.${el.className}:${Math.round(el.getBoundingClientRect().right)}`);
      return { cw, sw, offenders };
    });
    expect(diag.sw, `Viewport ${vp.width}: ${JSON.stringify(diag)}`).toBeLessThanOrEqual(diag.cw);
  }

  // Open evidence drawer containing 10k-character command, XSS, RTL override, emoji
  await page.getByRole("button", { name: "Open drawer" }).first().click();
  const drawer = page.locator("dialog.tl-drawer");
  await expect(drawer).toBeVisible();
  await expect(drawer.getByText(/cmd_AAAAA/).first()).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(drawer).not.toBeVisible();
  expect(alertTriggered).toBe(false);
});

test("hard UI cases: keyboard-only path, reduced motion, and dark/light themes across 1280/768/390px", async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto("/");

  // Guide appears on first visit; keyboard navigation through controls & theme toggle
  await expect(page.getByRole("heading", { name: "How ThreatLens works" })).toBeVisible();

  const themeBtn = page.getByRole("button", { name: /Switch color theme/ });
  await themeBtn.focus();
  await page.keyboard.press("Enter");
  const scheme1 = await page.locator('meta[name="color-scheme"]').getAttribute("content");
  await page.keyboard.press("Space");
  const scheme2 = await page.locator('meta[name="color-scheme"]').getAttribute("content");
  expect(new Set([scheme1, scheme2])).toEqual(new Set(["light", "dark"]));

  // Keyboard navigation to Start & Incident queue
  const startNav = page.getByRole("button", { name: "Start", exact: true });
  await startNav.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Overview & ingestion status" })).toBeVisible();

  for (const vp of VIEWPORTS) {
    await page.setViewportSize(vp);
    const diag = await page.evaluate(() => {
      const cw = document.documentElement.clientWidth;
      const sw = document.documentElement.scrollWidth;
      const offenders = Array.from(document.querySelectorAll("*"))
        .filter((el) => el.getBoundingClientRect().right > cw + 1)
        .slice(0, 5)
        .map((el) => `${el.tagName}.${el.className}:${Math.round(el.getBoundingClientRect().right)}`);
      return { cw, sw, offenders };
    });
    expect(diag.sw, `Viewport ${vp.width}: ${JSON.stringify(diag)}`).toBeLessThanOrEqual(diag.cw);
  }
});
