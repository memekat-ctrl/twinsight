import { describe, expect, it } from "vitest";
import { categoryOf, checklist, explanationParts } from "../pages/alerts/evidence";
import { DETAILS } from "./alertsFixture";

describe("categories", () => {
  it("maps every finding type to one of four categories", () => {
    expect(["policy_deny", "no_policy_permits", "missing_route", "port_shutdown", "missing_vlan", "connectivity_failure"].map(categoryOf))
      .toEqual(Array(6).fill("access_broken"));
    expect(categoryOf("excess_access")).toBe("unwanted_access");   // traffic PROVEN to get through
    expect(categoryOf("broad_rule")).toBe("rule_hygiene");         // a rule, not proven traffic
    expect(["service_stopped", "interface_recorded_down"].map(categoryOf)).toEqual(["recorded", "recorded"]);
  });
});

describe("evidence checklist", () => {
  it("S2: matching a policy and its action are neutral facts; only the outcome is a failure", () => {
    const lines = checklist(DETAILS[50]);
    const marker = (text: string) => lines.find((l) => l.text.includes(text))?.marker;
    expect(marker("Matched policy 40 (allow-app-db)")).toBe("fact");
    expect(marker("Policy action: DENY")).toBe("fact");
    expect(marker("Decided at I-FW (in vlan30, out vlan40)")).toBe("fact");
    expect(marker("Path traced: APP-S → I-FW")).toBe("fact");
    expect(marker("Outcome: blocked by a firewall policy")).toBe("fail");
    expect(lines.filter((l) => l.marker === "fail")).toHaveLength(1);
  });

  it("unwanted access: the permitting policy is a fact, the forbidden flow getting through is the failure", () => {
    const lines = checklist(DETAILS[51]);
    expect(lines[0]).toEqual({ marker: "fact", text: "REQ-07: permitted by policy 5 (allow-all-test) on I-FW" });
    expect(lines[1]).toEqual({ marker: "fail", text: "Forbidden by REQ-07, yet it gets through: 10.10.20.10 → 10.10.30.10 TCP/22" });
  });

  it("rule hygiene: a concern, and linked to proven traffic only if the finding says so", () => {
    const linked = checklist(DETAILS[52]);
    expect(linked.map((l) => l.marker)).toEqual(["fact", "warn", "fail"]);
    const unlinked = checklist({ ...DETAILS[52], requirement_codes: [] });
    expect(unlinked[2]).toEqual({ marker: "fact", text: "No tested requirement is violated through it" });
  });

  it("recorded evidence: an observation with its time and source, and the network paths that pass", () => {
    const lines = checklist(DETAILS[53]);
    expect(lines.map((l) => l.marker)).toEqual(["fact", "warn", "pass"]);
    expect(lines[0].text).toContain("not a live test");
  });
});

describe("explanation parts", () => {
  it("splits the finding endpoint's two sections", () => {
    expect(explanationParts("**WHAT HAPPENED:** A.\\n**SUGGESTED NEXT STEP:** B.".replace("\\n", "\n")))
      .toEqual({ happened: "A.", next: "B." });
    expect(explanationParts("plain text")).toBeNull();
  });
});

describe("evidence checklist: Cisco ASA access-list entries", () => {
  const DENY = "deny tcp host 172.16.20.3 object DMZ-WEB eq 443";
  const base = { ...DETAILS[50], type: "policy_deny", evidence: { ...(DETAILS[50].evidence as object),
    decision_point: { node: "fw-asa-01", input_interface: "Ethernet0", output_interface: "Ethernet2", filter: "INSIDE-OUT", action: "DENIED" },
    policy: { policy_id: "INSIDE-OUT#2", policy_name: DENY, action: "DENY" } } } as unknown as typeof DETAILS[50];
  it("names the verified deciding entry", () => {
    const f = { ...base, evidence: { ...(base.evidence as object), acl_entry: { acl: "INSIDE-OUT", verified: true, index: 2, body: DENY } } } as typeof base;
    expect(checklist(f).map((l) => l.text)).toContain(`Access-list INSIDE-OUT entry 2: ${DENY} — verified as the deciding entry`);
  });
  it("says when the deciding entry is unverified, and no longer claims that no policy matched", () => {
    const f = { ...base, type: "no_policy_permits", evidence: { ...(base.evidence as object), policy: { policy_id: null, policy_name: null, action: "DENY" },
      acl_entry: { acl: "INSIDE-OUT", verified: false, index: null, reason: "the engine's deciding line matches no entry of access-list INSIDE-OUT" } } } as typeof base;
    const lines = checklist(f).map((l) => l.text);
    expect(lines).toContain("Denied by access-list INSIDE-OUT; deciding entry unverified: the engine's deciding line matches no entry of access-list INSIDE-OUT");
    expect(lines).not.toContain("No firewall policy matched on this path");
  });
  it("router access-lists: explicit entry with interface and direction, and the implicit deny", () => {
    const deny = "deny icmp host 192.168.80.3 host 192.168.100.3";
    const binds = [{ acl: "BRANCH-LAN-IN", direction: "in", interface: "Ethernet0/2", nameif: "Ethernet0/2" }];
    const explicit = { ...base, evidence: { ...(base.evidence as object), decision_point: { node: "riyadh", input_interface: "Ethernet0/2", output_interface: "Ethernet0/0", filter: "BRANCH-LAN-IN", action: "DENIED" },
      policy: { policy_id: "BRANCH-LAN-IN#1", policy_name: deny, action: "DENY" },
      acl_entry: { platform: "ios", acl: "BRANCH-LAN-IN", verified: true, index: 1, body: deny, bindings: binds } } } as typeof base;
    expect(checklist(explicit).map((l) => l.text)).toContain(`Router access-list BRANCH-LAN-IN entry 1 (applied in on Ethernet0/2): ${deny} — verified as the deciding entry`);
    const implicit = { ...explicit, type: "no_policy_permits", evidence: { ...(explicit.evidence as object), policy: { policy_id: null, action: "DENY" },
      acl_entry: { platform: "ios", acl: "BRANCH-LAN-IN", verified: false, status: "implicit", index: null, bindings: binds } } } as typeof base;
    expect(checklist(implicit).map((l) => l.text)).toContain("No entry of router access-list BRANCH-LAN-IN (applied in on Ethernet0/2) permits this traffic; its implicit deny applies");
  });
  it("shows both entries of a rule-order finding, which wins, the overlap and the candidate repairs", () => {
    const f = { ...base, evidence: { ...(base.evidence as object), acl_entry: { acl: "INSIDE-OUT", verified: true, index: 2, body: DENY },
      acl_order: { firewall: "fw-asa-01", acl: "INSIDE-OUT", verified: true, deciding: { index: 2, body: DENY, action: "deny" },
        later_permit: { index: 3, body: "permit tcp object-group OG_INSIDE_USERS any eq 443", action: "permit" }, between: [],
        overlap: "For this flow both entries match: entry 2 on source host 172.16.20.3, destination object DMZ-WEB; entry 3 on source object-group OG_INSIDE_USERS (172.16.20.0/24 contains 172.16.20.3), destination any." } } } as typeof base;
    const lines = checklist(f).map((l) => l.text);
    expect(lines).toContain("Rule order on FW-ASA-01 INSIDE-OUT: entry 2 (deny) comes first; entry 3 (permit: permit tcp object-group OG_INSIDE_USERS any eq 443) also matches this flow but is never reached");
    expect(lines.some((t) => t.startsWith("For this flow both entries match"))).toBe(true);
    expect(lines).toContain("Candidate repairs: remove entry 2, or insert a permit for exactly this flow before it. Not verified: simulate and compare every requirement before and after");
  });
});
