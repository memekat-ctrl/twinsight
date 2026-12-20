import { act, render, renderHook, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { arcTicks, useCountUp } from "../pages/alerts/motion";

describe("arc ticks", () => {
  it("one tick per requirement up to the maximum, in pass, fail, unknown order", () => {
    expect(arcTicks({ pass: 2, fail: 1, unknown: 1 })).toEqual(["pass", "pass", "fail", "unknown"]);
    expect(arcTicks({ pass: 25, fail: 1, unknown: 0 })).toHaveLength(26);
    expect(arcTicks({ pass: 0, fail: 0, unknown: 0 })).toEqual([]);
  });

  it("beyond the maximum: proportional, never more than the maximum, and no non-zero status disappears", () => {
    const ticks = arcTicks({ pass: 500, fail: 1, unknown: 3 }, 40);
    expect(ticks).toHaveLength(40);
    expect(ticks.filter((t) => t === "fail").length).toBeGreaterThanOrEqual(1);
    expect(ticks.filter((t) => t === "unknown").length).toBeGreaterThanOrEqual(1);
  });
});

describe("count-up", () => {
  const original = window.matchMedia;
  afterEach(() => { window.matchMedia = original; vi.restoreAllMocks(); });

  function motionAllowed(reduced: boolean) {
    window.matchMedia = ((q: string) => ({ matches: reduced && q.includes("reduce"), media: q,
      addEventListener() {}, removeEventListener() {} })) as unknown as typeof window.matchMedia;
  }

  it("shows the final number immediately when the user prefers reduced motion", () => {
    motionAllowed(true);
    const { result } = renderHook(() => useCountUp(26));
    expect(result.current).toBe(26);
  });

  it("otherwise counts up with an ease-out and settles exactly on the target", () => {
    motionAllowed(false);
    let now = 0;
    const frames: FrameRequestCallback[] = [];
    vi.spyOn(performance, "now").mockImplementation(() => now);
    vi.spyOn(window, "requestAnimationFrame").mockImplementation((cb) => { frames.push(cb); return frames.length; });
    vi.spyOn(window, "cancelAnimationFrame").mockImplementation(() => {});
    const { result } = renderHook(() => useCountUp(26, 400));
    expect(result.current).toBe(0);
    const step = (t: number) => act(() => { now = t; frames.shift()!(t); });
    step(100); const early = result.current;
    step(200); const middle = result.current;
    expect(early).toBeGreaterThan(0);
    expect(middle - early).toBeLessThan(early); // ease-out: fast start, slower finish
    step(400);
    expect(result.current).toBe(26);
  });

  it("screen readers get the final value at once, even while the display is still counting", () => {
    motionAllowed(false);
    vi.spyOn(window, "requestAnimationFrame").mockImplementation(() => 1); // freeze the animation at 0
    function Probe() { const v = useCountUp(7); return <button><span aria-hidden="true">{v}</span><span className="visually-hidden">7</span> findings</button>; }
    render(<Probe />);
    expect(screen.getByRole("button")).toHaveAccessibleName("7 findings");
  });
});
