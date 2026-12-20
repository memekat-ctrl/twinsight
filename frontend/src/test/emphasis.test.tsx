/** 0.3: AI answers bold their labels, requirement IDs and the run's own device/service names (renamed here). */
import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Emphasis } from "../components/Emphasis";

const bold = (container: HTMLElement) => [...container.querySelectorAll("strong")].map((s) => s.textContent);

describe("Emphasis", () => {
  it("bolds the six labels, requirement IDs and the given names; starts each numbered point on its own line", () => {
    const text = "1. Review: confirm SVC-04 and REQ-12 on PORTAL-7. 2. Candidate change: enable Gi0/7 on EDGE-SW-4. 3. Verification: retest.";
    const { container } = render(<p><Emphasis text={text} names={["PORTAL-7", "EDGE-SW-4"]} /></p>);
    expect(bold(container)).toEqual(["1. Review:", "SVC-04", "REQ-12", "PORTAL-7", "2. Candidate change:", "EDGE-SW-4", "3. Verification:"]);
    expect(container.querySelectorAll("br")).toHaveLength(2);
  });

  it("bolds only whole names, so a longer name is not half-bolded", () => {
    const { container } = render(<p><Emphasis text="EDGE-SW-40 and EDGE-SW-4 differ." names={["EDGE-SW-4"]} /></p>);
    expect(bold(container)).toEqual(["EDGE-SW-4"]);
  });

  it("knows no device names of its own, and never renders the answer as HTML", () => {
    const { container } = render(<p><Emphasis text={'Result: <img src=x onerror="alert(1)"> on I-FW'} /></p>);
    expect(container.querySelector("img")).toBeNull();
    expect(bold(container)).toEqual(["Result:"]);                       // "I-FW" is not bolded without the run's names
  });
});
