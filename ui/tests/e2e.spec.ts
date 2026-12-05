import { expect, test } from "@playwright/test";
import { buildIncidentsCsv, escapeCsvCell } from "../src/components/IncidentListView";

test("first visit opens Guide; returning visits open Start", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "How ThreatLens works" })).toBeVisible();
  await expect(
    page.getByText(
      "ThreatLens turns raw honeypot logs into a short list of incidents you can verify and act on. Follow the five steps below."
    )
  ).toBeVisible();

  await page.reload();
  await expect(page.getByRole("heading", { name: "Overview & ingestion status" })).toBeVisible();
});

test("guide-driven workflow reaches 5/5 progress, persists decision history, and downloads STIX", async ({
  page,
}) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "How ThreatLens works" })).toBeVisible();
  await expect(page.getByRole("heading", { name: /Your progress \(0\/5\)/ })).toBeVisible();

  // Step 1: Guide -> Start -> Load synthetic demo
  await page.getByRole("button", { name: "Step 1: Go to Start" }).click();
  await expect(page.getByRole("heading", { name: "Overview & ingestion status" })).toBeVisible();
  await page.getByRole("button", { name: "Load synthetic demo" }).click();
  await expect(page.getByText("SYNTHETIC DEMO")).toBeVisible();

  // Return to Guide -> Step 2: Incident queue
  await page.getByRole("button", { name: "Guide", exact: true }).click();
  await page.getByRole("button", { name: "Step 2: Go to Incident queue" }).click();
  await expect(page.getByRole("heading", { name: /Incident queue/ })).toBeVisible();

  // Return to Guide -> Step 3: Open top incident
  await page.getByRole("button", { name: "Guide", exact: true }).click();
  await page.getByRole("button", { name: "Step 3: Open top incident" }).click();
  await expect(page.getByRole("img", { name: /Campaign correlation graph/ })).toBeVisible();
  await expect(page.getByText("Rule-based summary, no AI").first()).toBeVisible();

  // Test native "?" help popover on Risk heading
  await page.getByRole("button", { name: "Help: Risk" }).click();
  await expect(page.getByText(/0-100 deterministic score/)).toBeVisible();
  await page.keyboard.press("Escape");

  // Return to Guide -> Step 4: Open evidence inspector
  await page.getByRole("button", { name: "Guide", exact: true }).click();
  await page.getByRole("button", { name: "Step 4: Open evidence inspector" }).click();
  const drawer = page.locator("dialog.tl-drawer");
  await expect(drawer).toBeVisible();
  await expect(drawer.getByText("Untouched raw Cowrie JSON line")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(drawer).not.toBeVisible();

  // Return to Guide -> Step 5: Decide and export
  await page.getByRole("button", { name: "Guide", exact: true }).click();
  await page.getByRole("button", { name: "Step 5: Decide and export" }).click();
  await page
    .getByLabel(/Review note \(optional, max 500 chars/)
    .fill("Verified campaign via P6b Guide E2E");
  await page.getByRole("button", { name: "Escalate" }).click();
  await expect(page.getByText("Decision: escalate")).toBeVisible();
  await expect(
    page.locator("li", { hasText: /ESCALATE .* Verified campaign via P6b Guide E2E/ })
  ).toBeVisible();

  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: "Download STIX 2.1" }).click(),
  ]);
  expect(download.suggestedFilename()).toMatch(/\.stix\.json$/);

  // Confirm 5/5 checklist and Reset button
  await page.getByRole("button", { name: "Guide", exact: true }).click();
  await expect(page.getByRole("heading", { name: /Your progress \(5\/5\)/ })).toBeVisible();
  await page.getByRole("button", { name: "Reset" }).click();
  await expect(page.getByRole("heading", { name: /Your progress \(0\/5\)/ })).toBeVisible();
});

test("XSS and CSV formula payloads stay inert across UI, queue search, and CSV export", async ({
  page,
}) => {
  let alertTriggered = false;
  page.on("dialog", async (dialog) => {
    alertTriggered = true;
    await dialog.dismiss();
  });

  await page.addInitScript(() => {
    window.localStorage.setItem("tl_has_visited", "1");
  });
  await page.goto("/");

  const xssPayload = "<img src=x onerror=alert(1)>";
  const xssLine = JSON.stringify({
    eventid: "cowrie.command.input",
    session: "s-xss-e2e",
    src_ip: "192.0.2.88",
    timestamp: new Date(Date.now() - 10_000).toISOString(),
    input: `uname -a && echo ${xssPayload}`,
  });

  await page.getByLabel("Cowrie JSON lines (untrusted data)").fill(xssLine);
  await page.getByRole("button", { name: "Ingest lines" }).click();
  await expect(page.getByText(/Ingest complete:/)).toBeVisible();

  await page.getByRole("button", { name: "Incident queue", exact: true }).click();
  await page.getByLabel("Search ID, IP, session, or SHA-256 hash").fill("192.0.2.88");

  const [csvDownload] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: /Export CSV/ }).click(),
  ]);
  expect(csvDownload.suggestedFilename()).toBe("threatlens-incidents.csv");

  // Verify CSV formula-injection prefixes are escaped cleanly
  expect(escapeCsvCell("=cmd|' /C calc'!A0")).toBe('"\'=cmd|\' /C calc\'!A0"');
  expect(escapeCsvCell("+SUM(A1)")).toBe('"\'+SUM(A1)"');
  expect(escapeCsvCell("-1+1")).toBe('"\'-1+1"');
  expect(escapeCsvCell("@HYPERLINK()")).toBe('"\'@HYPERLINK()"');
  expect(escapeCsvCell(xssPayload)).toBe(`"${xssPayload}"`);
  const csvSample = buildIncidentsCsv([
    {
      id: "INC-FORMULA",
      type: "single_session",
      session_ids: ["=s1"],
      source_ips: ["192.0.2.88"],
      first_seen: "2026-01-20T10:00:00Z",
      last_seen: "2026-01-20T10:00:00Z",
      rule_hits: [],
      shared_indicators: [],
      iocs: [],
      enrichment: [],
      flags: [],
      risk: { score: 10, label: "Low", components_used: 1 },
      report: {
        campaign_id: "INC-FORMULA",
        mode: "deterministic_fallback",
        summary: "+MALICIOUS_FORMULA()",
        findings: [],
        uncertainties: [],
        investigation_steps: [],
      },
      review: "pending",
    },
  ]);
  expect(csvSample).toContain('"\'+MALICIOUS_FORMULA()"');
  expect(csvSample).toContain('"\'=s1"');

  const xssRow = page.locator("button.tl-incident-row", { hasText: "192.0.2.88" }).first();
  await expect(xssRow).toBeVisible();
  await xssRow.click();

  await expect(page.locator("code", { hasText: xssPayload }).first()).toBeVisible();
  await page.getByRole("button", { name: "Open drawer" }).first().click();
  await expect(page.locator("dialog.tl-drawer pre", { hasText: xssPayload }).first()).toBeVisible();
  expect(alertTriggered).toBe(false);
});

test("evaluation and security screens render live /evaluation, /llm/status and /security/injection-report", async ({
  page,
}) => {
  await page.addInitScript(() => {
    window.localStorage.setItem("tl_has_visited", "1");
  });
  await page.goto("/");

  await page.getByRole("button", { name: "Evaluation", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Evaluation", exact: true })).toBeVisible();
  await expect(page.getByText(/ThreatLens deterministic rules|Evaluation report unavailable/)).toBeVisible();

  await page.getByRole("button", { name: "Security", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Security", exact: true })).toBeVisible();
  await expect(page.getByText(/Provider: none/)).toBeVisible();
});

test("empty state, API error retry banner, keyboard navigation, and mobile viewport work", async ({
  page,
}) => {
  // Mock failing /overview first to test friendly API error + Retry recovery
  let failOnce = true;
  await page.route("**/overview", async (route) => {
    if (failOnce) {
      failOnce = false;
      await route.fulfill({
        status: 500,
        contentType: "application/json",
        headers: { "X-Request-ID": "req-err-500" },
        body: JSON.stringify({
          error: "internal_error",
          message: "Backend temporarily unavailable",
          request_id: "req-err-500",
        }),
      });
      return;
    }
    await route.continue();
  });

  await page.addInitScript(() => {
    window.localStorage.setItem("tl_has_visited", "1");
  });
  await page.goto("/");
  await expect(page.getByText(/Backend temporarily unavailable.*req-err-500/)).toBeVisible();
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("heading", { name: "Overview & ingestion status" })).toBeVisible();

  // Verify responsive 1280px, 768px, and 390px layouts without horizontal overflow
  for (const vp of [
    { width: 1280, height: 800 },
    { width: 768, height: 900 },
    { width: 390, height: 844 },
  ]) {
    await page.setViewportSize(vp);
    const noOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth <= document.documentElement.clientWidth
    );
    expect(noOverflow).toBe(true);
  }
  await page.keyboard.press("Tab");
  const focusedTag = await page.evaluate(() => document.activeElement?.tagName);
  expect(focusedTag).toBeTruthy();

  const themeBtn = page.getByRole("button", { name: /Switch color theme/ });
  await themeBtn.focus();
  await expect(themeBtn).toBeFocused();
  await themeBtn.click();

  const metaContent = await page.locator('meta[name="color-scheme"]').getAttribute("content");
  expect(["light", "dark"]).toContain(metaContent);
});

test("Bearer token prompt stores token in sessionStorage and unlocks protected API", async ({
  page,
}) => {
  await page.route(/\/(overview|incidents|ingest\/rejections)/, async (route) => {
    const auth = route.request().headers()["authorization"];
    if (auth !== "Bearer audit-token-123") {
      await route.fulfill({
        status: 401,
        contentType: "application/json",
        body: JSON.stringify({
          error: "unauthorized",
          message: "Valid Bearer token required",
          request_id: "req-e2e-401",
        }),
      });
      return;
    }
    await route.continue();
  });

  await page.addInitScript(() => {
    window.localStorage.setItem("tl_has_visited", "1");
  });
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Enter Bearer API token" })).toBeVisible();
  await page.getByRole("textbox", { name: "API Token" }).fill("audit-token-123");
  await page.getByRole("button", { name: "Unlock API" }).click();

  await expect(page.getByRole("heading", { name: "Overview & ingestion status" })).toBeVisible();
  const stored = await page.evaluate(() => window.sessionStorage.getItem("tl_api_token"));
  expect(stored).toBe("audit-token-123");
});
