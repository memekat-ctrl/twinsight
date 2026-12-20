import { describe, expect, it } from "vitest";
import conf from "../../nginx.conf?raw";

/** Guards the caching rules of the web container. index.html names the content-hashed bundle; when browsers were
 *  allowed to reuse a stored copy, a new tab kept running the previous bundle after a rebuild until a manual
 *  refresh. This reads the configuration text only — the behaviour itself was checked in a real browser against
 *  the built image (old build, swap to the new image, new tab without refresh). */

/** The body of one `location <selector> { ... }` block, comments removed; null when the block is absent. */
function locationBody(selector: string): string | null {
  const text = conf.replace(/#[^\n]*/g, "");
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/\s+/g, "\\s+");
  const match = new RegExp(`location\\s+${escaped}\\s*\\{([^{}]*)\\}`).exec(text);
  return match ? match[1] : null;
}

describe("web container caching rules", () => {
  it("makes the browser re-check index.html on every visit", () => {
    const body = locationBody("= /index.html");
    expect(body).not.toBeNull();
    expect(body).toMatch(/add_header\s+Cache-Control\s+"no-cache"\s*;/);
  });

  it("sends frontend routes to that same index.html", () => {
    // the fallback is an internal redirect to /index.html, so routes get the exact-match block and its header
    expect(locationBody("/")).toMatch(/try_files\s+\$uri\s+\$uri\/\s+\/index\.html\s*;/);
  });

  it("keeps the long-lived policy for content-hashed assets", () => {
    const body = locationBody("/assets/");
    expect(body).toMatch(/expires\s+30d\s*;/);
    expect(body).toMatch(/add_header\s+Cache-Control\s+"public,\s*immutable"\s*;/);
    expect(body).not.toMatch(/no-cache/);
  });
});

describe("web container security headers", () => {
  const HEADERS: [string, string][] = [
    ["X-Content-Type-Options", "nosniff"],
    ["X-Frame-Options", "DENY"],
    ["Referrer-Policy", "strict-origin-when-cross-origin"],
  ];
  /** The server block's own directives: everything outside the location blocks. */
  const serverLevel = conf.replace(/#[^\n]*/g, "").replace(/location\s+[^{]*\{[^{}]*\}/g, "");

  // a location with its own add_header inherits NONE of the server-level ones, so each such block needs them all
  for (const [where, body] of [["server level", serverLevel], ["= /index.html", locationBody("= /index.html")],
                               ["/assets/", locationBody("/assets/")]] as const) {
    it(`sends every security header at the ${where}`, () => {
      expect(body).not.toBeNull();
      for (const [name, value] of HEADERS) {
        expect(body).toMatch(new RegExp(`add_header\\s+${name}\\s+"${value}"\\s+always\\s*;`));
      }
      const csp = /add_header\s+Content-Security-Policy\s+"([^"]+)"\s+always\s*;/.exec(body!)?.[1];
      expect(csp).toBeDefined();
      expect(csp).toContain("default-src 'self'");
      expect(csp).toContain("img-src 'self' data:");        // the map's device icons
      expect(csp).toContain("frame-ancestors 'none'");
      const directives = Object.fromEntries(csp!.split(";").map((d) => d.trim()).filter(Boolean)
        .map((d) => { const [name, ...sources] = d.split(/\s+/); return [name, sources]; }));
      // 'unsafe-inline' only for styles (Cytoscape's canvas style attributes); never for scripts or the default
      expect(directives["style-src"]).toEqual(["'self'", "'unsafe-inline'"]);
      expect(directives["script-src"]).toEqual(["'self'"]);
      expect(directives["default-src"]).toEqual(["'self'"]);
      expect(Object.entries(directives).filter(([, s]) => s.includes("'unsafe-inline'")).map(([n]) => n)).toEqual(["style-src"]);
      expect(csp).not.toMatch(/unsafe-eval|\*/);
    });
  }

  it("does not send HSTS: TwinSight is served over plain http on 127.0.0.1", () => {
    expect(conf.replace(/#[^\n]*/g, "")).not.toMatch(/Strict-Transport-Security/i);
  });
});
