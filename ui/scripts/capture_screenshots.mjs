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
  // 1. Guide view (first visit)
  await page.goto(baseUrl, { waitUntil: "networkidle" });
  await page.getByRole("heading", { name: "How ThreatLens works" }).waitFor();
  await page.screenshot({ path: resolve(outDir, "01-guide-dark.png"), fullPage: true });

  // 2. Start view + Load SYNTHETIC demo
  await page.getByRole("button", { name: "Step 1: Go to Start" }).click();
  await page.getByRole("heading", { name: "Overview & ingestion status" }).waitFor();
  await page.getByRole("button", { name: "Load synthetic demo" }).click();
  await page.getByRole("button", { name: /Open incident queue \([1-9]/ }).waitFor();
  await page.screenshot({ path: resolve(outDir, "02-start-synthetic.png"), fullPage: true });

  // 3. Incident queue view
  await page.getByRole("button", { name: /Open incident queue/ }).click();
  await page.locator("button.tl-incident-row", { hasText: "CAMP-" }).first().waitFor();
  await page.screenshot({ path: resolve(outDir, "03-queue-synthetic.png"), fullPage: true });

  // 4. Incident detail view + Cytoscape graph
  await page.locator("button.tl-incident-row", { hasText: "CAMP-" }).first().click();
  await page.getByRole("img", { name: /Campaign correlation graph/ }).waitFor();
  await page.waitForTimeout(350);
  await page.screenshot({ path: resolve(outDir, "04-incident-detail-synthetic.png"), fullPage: true });

  // 5. Evidence drawer modal
  await page.getByRole("button", { name: "Open drawer" }).first().click();
  await page.locator("dialog.tl-drawer").waitFor({ state: "visible" });
  await page.waitForTimeout(250);
  await page.screenshot({ path: resolve(outDir, "05-evidence-drawer-synthetic.png") });
  await page.keyboard.press("Escape");

  // 6. Evaluation view (captioned SYNTHETIC)
  await page.getByRole("button", { name: "Evaluation", exact: true }).click();
  await page.getByRole("heading", { name: "Evaluation", exact: true }).waitFor();
  await page.waitForTimeout(200);
  await page.screenshot({ path: resolve(outDir, "06-evaluation-synthetic.png"), fullPage: true });

  console.log(
    `Captured 6 SYNTHETIC screenshots in ${dirname(resolve(outDir, "01-guide-dark.png"))}`
  );
} finally {
  await browser.close();
}
