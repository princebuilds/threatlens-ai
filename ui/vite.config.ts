import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/overview": "http://127.0.0.1:8000",
      "/incidents": "http://127.0.0.1:8000",
      "/events": "http://127.0.0.1:8000",
      "/ingest": "http://127.0.0.1:8000",
      "/demo": "http://127.0.0.1:8000",
    },
  },
});
