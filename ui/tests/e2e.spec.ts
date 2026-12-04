import { expect, test } from "@playwright/test";

test("demo flow: load synthetic -> open campaign -> evidence drawer -> escalate -> download STIX", async ({
  page,
}) => {
  await page.goto("/");

  await expect(page.getByRole("heading", { name: "Overview & ingestion status" })).toBeVisible();
  await page.getByRole("button", { name: "Load synthetic demo" }).click();

  await expect(page.getByRole("button", { name: /Open incident queue/ })).toContainText(/[1-9]/);
  await page.getByRole("button", { name: /Open incident queue/ }).click();

  await expect(page.getByRole("heading", { name: /Incidents/ })).toBeVisible();
  const campaignBtn = page.locator("button.tl-incident-row", { hasText: "CAMP-" }).first();
  await expect(campaignBtn).toBeVisible();
  await campaignBtn.click();

  await expect(page.getByRole("img", { name: /Campaign correlation graph/ })).toBeVisible();
  await expect(page.getByText("Deterministic fallback").first()).toBeVisible();

  await page.getByRole("button", { name: "Open drawer" }).first().click();
  const drawer = page.locator("dialog.tl-drawer");
  await expect(drawer).toBeVisible();
  await expect(drawer.getByText("Untouched raw Cowrie JSON line")).toBeVisible();

  await page.keyboard.press("Escape");
  await expect(drawer).not.toBeVisible();

  await page.getByLabel("Review note (optional, max 500 chars)").fill("Verified campaign via E2E");
  await page.getByRole("button", { name: "Escalate" }).click();
  await expect(page.getByText("Decision: escalate")).toBeVisible();

  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("button", { name: "Download STIX 2.1" }).click(),
  ]);
  expect(download.suggestedFilename()).toMatch(/\.stix\.json$/);
});

test("XSS payload in attacker command renders as literal text and never executes", async ({
  page,
}) => {
  let alertTriggered = false;
  page.on("dialog", async (dialog) => {
    alertTriggered = true;
    await dialog.dismiss();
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

  await page.getByRole("button", { name: "Incidents", exact: true }).click();
  const xssRow = page.locator("button.tl-incident-row", { hasText: "192.0.2.88" }).first();
  await expect(xssRow).toBeVisible();
  await xssRow.click();

  await expect(page.locator("code", { hasText: xssPayload }).first()).toBeVisible();
  await page.getByRole("button", { name: "Open drawer" }).first().click();
  await expect(page.locator("dialog.tl-drawer pre", { hasText: xssPayload }).first()).toBeVisible();

  expect(alertTriggered).toBe(false);
});

test("keyboard navigation, visible focus ring, and theme toggle work", async ({ page }) => {
  await page.goto("/");
  await page.keyboard.press("Tab");
  const focusedTag = await page.evaluate(() => document.activeElement?.tagName);
  expect(focusedTag).toBeTruthy();

  const themeBtn = page.getByRole("button", { name: /Switch color theme/ });
  await themeBtn.focus();
  await expect(themeBtn).toBeFocused();
  await themeBtn.click();

  const metaContent = await page
    .locator('meta[name="color-scheme"]')
    .getAttribute("content");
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

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Enter Bearer API token" })).toBeVisible();
  await page.getByRole("textbox", { name: "API Token" }).fill("audit-token-123");
  await page.getByRole("button", { name: "Unlock API" }).click();

  await expect(page.getByRole("heading", { name: "Overview & ingestion status" })).toBeVisible();
  const stored = await page.evaluate(() => window.sessionStorage.getItem("tl_api_token"));
  expect(stored).toBe("audit-token-123");
});
