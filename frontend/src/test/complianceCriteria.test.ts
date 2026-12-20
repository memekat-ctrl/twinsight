/* The drawer's "Criteria applied" in words: every criteria shape a profile records becomes a sentence; nothing raw. */
import { describe, expect, it } from "vitest";
import { criteriaSentences } from "../pages/compliance/logic";

describe("criteriaSentences", () => {
  it("toggle: negative means the command must be absent, positive that it must be present", () => {
    expect(criteriaSentences({ command: "service lab-recovery", kind: "toggle", description: "x", negative: true }))
      .toEqual(["Checks that `service lab-recovery` is absent (toggle)."]);
    expect(criteriaSentences({ command: "ssh copy-tool enable", kind: "toggle", description: "x", negative: false }))
      .toEqual(["Checks that `ssh copy-tool enable` is present (toggle)."]);
  });

  it("number: a single value or a range, with the range the command accepts", () => {
    expect(criteriaSentences({ command: "proto version", kind: "number", description: "x", min: 2, max: 2, valid_min: 1, valid_max: 2 }))
      .toEqual(["Checks that `proto version` is set to `2` (the command accepts 1–2)."]);
    expect(criteriaSentences({ command: "login attempts max", kind: "number", description: "x", min: 1, max: 4, valid_min: 1, valid_max: 20 }))
      .toEqual(["Checks that `login attempts max` is set to between `1` and `4` (the command accepts 1–20)."]);
  });

  it("required values for one setting, several settings, and per-setting rules", () => {
    expect(criteriaSentences({ setting: "hard-crypto", required_value: "enable" })).toEqual(["Checks that `hard-crypto` is set to `enable`."]);
    expect(criteriaSentences({ settings: ["auto-a", "auto-b", "auto-c"], required_value: "disable" }))
      .toEqual(["Checks that `auto-a`, `auto-b` and `auto-c` are set to `disable`."]);
    expect(criteriaSentences({ settings: { status: { value: "enable", comparison: "exact" }, "min-len": { value: 12, comparison: "at_least" },
      "apply-to": { value: ["pw-a", "pw-b"], comparison: "includes_all" } }, basis: "ignored" }))
      .toEqual(["Checks that `status` is exactly `enable`; `min-len` is at least `12`; `apply-to` includes `pw-a pw-b`."]);
  });

  it("forbidden access and service rules; anything else in plain words; basis and description are not criteria", () => {
    expect(criteriaSentences({ forbidden_access: ["ftp", "rlogin"], basis: "b" })).toEqual(["Checks that no interface allows `ftp` or `rlogin` access."]);
    expect(criteriaSentences({ service_name: "ANYSVC", permitting_actions: ["allow", "tunnel"], deny_actions: ["block"] }))
      .toEqual(["Checks that no policy with action `allow` or `tunnel` uses the service `ANYSVC`."]);
    expect(criteriaSentences({ lockout_tries: 4, lockout_seconds: 600, basis: "b" })).toEqual(["Checks lockout tries `4`, lockout seconds `600`."]);
    expect(criteriaSentences({ basis: "only a basis" })).toEqual([]);
    expect(criteriaSentences(null)).toEqual([]);
  });
});
