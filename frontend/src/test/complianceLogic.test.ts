/** Pure helpers of the Compliance page: counts come from the rows, not-assessed groups add up, levels and applicability
 * come from the profile as applied, and the Inventory line is honest. */
import { describe, expect, it } from "vitest";
import { appliesText, countVerdicts, deviceSummary, filterRows, levelCounts, notAssessedGroups, notAssessedShort, rows } from "../pages/compliance/logic";
import { devices, PROFILE } from "./complianceFixture";

describe("compliance logic", () => {
  it("builds one row per assessed device and recommendation, in order", () => {
    const list = rows(devices());
    expect(list.map((r) => `${r.device.asset_id}:${r.result.recommendation.id}`)).toEqual(
      ["edge-a:4.1.2", "edge-a:4.3.9", "edge-a:7.2.1", "edge-b:4.1.2", "edge-b:4.3.9", "edge-b:7.2.1"]);
    expect(countVerdicts(list)).toEqual({ pass: 3, fail: 1, unknown: 1, not_applicable: 1 });
  });

  it("groups not-assessed devices by reason and the groups add up to the total", () => {
    const g = notAssessedGroups(devices());
    expect(g.total).toBe(4);
    expect(g.groups).toEqual([{ code: "endpoint_standin", label: "endpoint stand-in", count: 2 },
      { code: "no_vendor_information", label: "no software information", count: 1 },
      { code: "version_not_covered", label: "version not covered", count: 1 }]);
    expect(g.groups.reduce((n, x) => n + x.count, 0)).toBe(g.total);
    expect(notAssessedShort("some_new_code")).toBe("some new code");
    expect(notAssessedShort(undefined)).toBe("reason not recorded");
  });

  it("derives levels, totals and applicability from the profile, never from a constant", () => {
    expect(levelCounts(PROFILE)).toEqual([{ level: "Level 1", count: 2 }, { level: "Level 2", count: 1 }]);
    expect(levelCounts({ ...PROFILE, recommendations: [{ id: "1.1" }, { id: "1.2", level: 1 }] })).toEqual([{ level: "Level 1", count: 1 }, { level: "Level not stated", count: 1 }]);
    expect(levelCounts(null)).toEqual([]);
    expect(appliesText(PROFILE)).toBe("FortiOS 7.2.0 up to, but not including, 7.3.0");
    expect(appliesText(null)).toBeNull();
  });

  it("filters by verdict, device and level together", () => {
    const list = rows(devices());
    expect(filterRows(list, "pass", "", "").map((r) => r.device.asset_id)).toEqual(["edge-a", "edge-b", "edge-b"]);
    expect(filterRows(list, "all", "edge-b", "2")).toHaveLength(1);
    expect(filterRows(list, "fail", "edge-b", "")).toHaveLength(0);
  });

  it("summarises one device for Inventory without a score", () => {
    const all = devices();
    expect(deviceSummary(all[0])).toBe("Pass 1 · Fail 1 · Unknown 1");
    expect(deviceSummary(all[1])).toBe("Pass 2 · Not applicable 1");
    expect(deviceSummary(all[2])).toBe("Not assessed — endpoint stand-in");
    expect(deviceSummary(undefined)).toBe("Not in this assessment");
    expect(deviceSummary({ ...all[0], results: [] })).toBe("No recommendations assessed");
  });
});
