/** Presentation-time wording: stored text is reworded for the screen without being changed; unknown codes stay. */
import { describe, expect, it } from "vitest";
import { plainDisposition, plainDispositions, plainText, UNRECOGNISED_OUTCOME } from "../plain";

describe("plainText", () => {
  it.each([
    ["REQ-05: APP-S → DB-S TCP/1433 fails with NEIGHBOR_UNREACHABLE at SW2. No finding.",
     "REQ-05: APP-S → DB-S TCP/1433 fails at SW2: the next device could not be reached. No finding."],
    ["ACC-77: 192.168.5.21 → 172.31.70.4 TCP/8443 fails with DENIED_OUT at core-fw-2.",
     "ACC-77: 192.168.5.21 → 172.31.70.4 TCP/8443 fails at core-fw-2: blocked by a firewall policy."],
    ["REQ-12 is still not accepted (DENIED_OUT).", "REQ-12 is still not accepted (blocked by a firewall policy)."],
    ["the exact flow is accepted (ACCEPTED, DELIVERED_TO_SUBNET)", "the exact flow is accepted (delivered; delivered to the destination subnet)"],
    ["resulting in a BATFISH DISPOSITION of DENIED_OUT.", "resulting in the outcome 'blocked by a firewall policy'."],   // an old stored answer
    ["the trace shows a DENIED_OUT disposition at i-fw", "the trace shows the outcome 'blocked by a firewall policy' at i-fw"],
    ["Batfish could not test it; Batfish's message: no start location", "The traffic analysis could not test it; the traffic analysis' message: no start location"],
    ["Fails at SW2. Batfish traced it to SW2.", "Fails at SW2. The traffic analysis traced it to SW2."],
    ["BatfishQueryError: reachability: the analysis engine did not return a result table: No matching source locations",
     "Analysis engine problem: reachability: the analysis engine did not return a result table: No matching source locations"],   // an old run's stored reason
    ["fails with SOME_NEW_CODE at R1.", "fails with SOME_NEW_CODE at R1."],     // unknown: left exactly as written
    ["Policy 40 (allow-app-db) on I-FW denies it.", "Policy 40 (allow-app-db) on I-FW denies it."],   // ordinary text untouched
  ])("%s", (text, expected) => {
    expect(plainText(text)).toBe(expected);
  });

  it("never leaves the engine's name or a known code behind", () => {
    const out = plainText("Batfish reports DENIED_IN then NO_ROUTE; Batfish's trace ends with NEIGHBOR_UNREACHABLE.");
    expect(out).not.toMatch(/batfish|DENIED_IN|NO_ROUTE|NEIGHBOR_UNREACHABLE/);
  });
});

describe("outcome labels", () => {
  it("map known codes and give unknown ones a neutral label", () => {
    expect(plainDisposition("NO_ROUTE")).toBe("not delivered: no route to the destination");
    expect(plainDisposition("WHATEVER_NEW")).toBe(UNRECOGNISED_OUTCOME);
    expect(plainDispositions(["DENIED_IN", "DENIED_OUT"])).toBe("blocked by a firewall policy");
  });
});
