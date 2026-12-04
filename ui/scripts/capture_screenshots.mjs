import { chromium } from "@playwright/test";
import { mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";

const baseUrl = process.env.SCREENSHOT_BASE_URL || "http://127.0.0.1:8011";
const outDir = resolve(process.env.SCREENSHOT_OUT_DIR || "../docs/screenshots");
mkdirSync(outDir, { recursive: true });

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1360, height: 860 } });
page.on("pageerror", (err) => console.error("PAGEERROR:", err));
page.on("response", (res) => {
  if (res.status() >= 400) console.error("HTTP", res.status(), res.url());
});

try {
  await page.goto(baseUrl, { waitUntil: "networkidle" });
  await page.getByRole("button", { name: "Load synthetic demo" }).click();
  await page.getByRole("button", { name: /Open incident queue \([1-9]/ }).waitFor();
  await page.screenshot({ path: resolve(outDir, "01-overview-dark.png"), fullPage: true });

  await page.getByRole("button", { name: /Open incident queue/ }).click();
  await page.locator("button.tl-incident-row", { hasText: "CAMP-" }).first().waitFor();
  await page.screenshot({ path: resolve(outDir, "02-incidents-list.png"), fullPage: true });

  await page.locator("button.tl-incident-row", { hasText: "CAMP-" }).first().click();
  await page.getByRole("img", { name: /Campaign correlation graph/ }).waitFor();
  await page.waitForTimeout(350);
  await page.screenshot({ path: resolve(outDir, "03-campaign-detail-graph.png"), fullPage: true });

  await page.getByRole("button", { name: "Open drawer" }).first().click();
  await page.locator("dialog.tl-drawer").waitFor({ state: "visible" });
  await page.waitForTimeout(250);
  await page.screenshot({ path: resolve(outDir, "04-evidence-drawer.png") });

  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Overview", exact: true }).click();
  await page.getByRole("button", { name: /Switch color theme/ }).click();
  const meta = await page.locator('meta[name="color-scheme"]').getAttribute("content");
  if (meta !== "light") {
    await page.getByRole("button", { name: /Switch color theme/ }).click();
  }
  await page.waitForTimeout(150);
  await page.screenshot({ path: resolve(outDir, "05-overview-light.png"), fullPage: true });
  console.log(`Captured 5 SYNTHETIC screenshots in ${dirname(resolve(outDir, "01-overview-dark.png"))}`);
} finally {
  await browser.close();
}
