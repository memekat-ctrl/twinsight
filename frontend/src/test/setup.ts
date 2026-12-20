import "@testing-library/jest-dom/vitest";
import { cleanup, configure } from "@testing-library/react";
import { afterEach, vi } from "vitest";

// findBy*/waitFor give up after 5 s instead of 1 s: under parallel load a render can take longer than a second.
// A missing element still fails; only the wait is longer (see vite.config.ts for the runner settings).
configure({ asyncUtilTimeout: 5000 });

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  document.cookie = "twinsight_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT";
  window.sessionStorage.clear();
  window.localStorage.clear(); // the remembered snapshot must not leak between tests
});

import { afterEach as __afterEach } from "vitest";
import { clearPageMemory } from "../state/pageMemory";
__afterEach(() => clearPageMemory());
