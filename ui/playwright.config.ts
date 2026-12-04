import { defineConfig } from "@playwright/test";
import { tmpdir } from "node:os";
import { join } from "node:path";

const pythonBin =
  process.env.PLAYWRIGHT_PYTHON ||
  (process.platform === "win32" ? ".venv\\Scripts\\python.exe" : "python3");

const e2eTmp = join(tmpdir(), `threatlens-e2e-${process.pid}`);

export default defineConfig({
  testDir: "./tests",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  use: {
    baseURL: process.env.E2E_BASE_URL || "http://127.0.0.1:8010",
    trace: "on-first-retry",
  },
  webServer: process.env.E2E_SKIP_SERVER
    ? undefined
    : {
        command: `${pythonBin} -m uvicorn app.main:app --host 127.0.0.1 --port 8010`,
        cwd: "..",
        url: "http://127.0.0.1:8010/overview",
        reuseExistingServer: false,
        env: {
          TL_DB: join(e2eTmp, "e2e_threatlens.db"),
          TL_ENRICH_DB: join(e2eTmp, "e2e_enrich.db"),
        },
      },
});
