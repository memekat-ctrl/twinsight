/// <reference types="vitest/config" />
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// In development the browser talks only to Vite (localhost:5173). Calls to /api/... are
// forwarded to the backend, so cookies stay same-origin and no CORS opening is needed.
const backend = "http://localhost:8000"; // where the backend runs (uvicorn --port 8000)

// Test workers: half the CPUs (at least 2), so a loaded laptop is not oversubscribed. Node provides `navigator`.
const cpus = typeof navigator !== "undefined" && navigator.hardwareConcurrency ? navigator.hardwareConcurrency : 4;
const testWorkers = Math.max(2, Math.floor(cpus / 2));

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": { target: backend, changeOrigin: false, rewrite: (path) => path.replace(/^\/api/, "") },
    },
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test/setup.ts"],
    css: true, // lets a test read the real stylesheet (the mobile-navigation regression test)
    // Stable under load: generous per-test and hook limits, separate processes, bounded parallelism, each file
    // isolated. No retries: a test that only passes on a second try is hiding a bug.
    testTimeout: 20000,
    hookTimeout: 20000,
    pool: "forks",
    maxWorkers: testWorkers,
    isolate: true,
    retry: 0,
  },
});
