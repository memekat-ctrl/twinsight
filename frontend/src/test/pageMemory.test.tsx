/** Page memory isolation: state belongs to ONE page + snapshot + run key. Switching keys never carries a value over,
 * returning to a key restores it, and a late write for a key we have left never lands on the new one. */
import { act, renderHook } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { startPageSession, useRemembered } from "../state/pageMemory";

function remember(initialKey: string) {
  return renderHook(({ k }) => useRemembered<string | null>(k, null), { initialProps: { k: initialKey } });
}

describe("page memory isolation", () => {
  it("switching runs within one package starts the new run from its own state", () => {
    const hook = remember("network:1:10:result");
    act(() => hook.result.current[1]("result of run 10"));
    hook.rerender({ k: "network:1:12:result" });                         // same package, newer run
    expect(hook.result.current[0]).toBeNull();
    hook.rerender({ k: "network:1:10:result" });                          // back again
    expect(hook.result.current[0]).toBe("result of run 10");
    hook.rerender({ k: "network:1:12:result" });
    expect(hook.result.current[0]).toBeNull();                            // run 12 was never given run 10's value
  });

  it("switching snapshots never carries a value over, and returning restores it", () => {
    const hook = remember("alerts:1:9:query");
    act(() => hook.result.current[1]("firewall"));
    hook.rerender({ k: "alerts:2:20:query" });
    expect(hook.result.current[0]).toBeNull();
    act(() => hook.result.current[1]("switch"));
    hook.rerender({ k: "alerts:1:9:query" });
    expect(hook.result.current[0]).toBe("firewall");
    hook.rerender({ k: "alerts:2:20:query" });
    expect(hook.result.current[0]).toBe("switch");
  });

  it("a value set while the run was still loading is not written over that run's remembered state", () => {
    const first = remember("network:1:10:inputs");
    act(() => first.result.current[1]("APP-S to DB-S"));
    first.unmount();                                                       // leave the page
    const hook = remember("network:1:loading:inputs");                     // come back before the overview loads
    expect(hook.result.current[0]).toBeNull();
    hook.rerender({ k: "network:1:10:inputs" });                           // the overview arrives
    expect(hook.result.current[0]).toBe("APP-S to DB-S");
  });

  it("an old request finishing after a switch never lands on the new run", () => {
    const hook = remember("network:1:10:result");
    const oldSetter = hook.result.current[1];                              // captured by a request started on run 10
    hook.rerender({ k: "network:1:12:result" });
    act(() => oldSetter("late answer for run 10"));
    expect(hook.result.current[0]).toBeNull();                             // run 12 is untouched
    hook.rerender({ k: "network:1:10:result" });
    expect(hook.result.current[0]).toBe("late answer for run 10");         // it belongs to run 10, and stays there
  });

  it("a new sign-in session starts empty", () => {
    const first = remember("network:1:10:result");
    act(() => first.result.current[1]("account A's path result"));
    first.unmount();
    startPageSession();                                                    // sign-out, expiry or the next sign-in
    expect(remember("network:1:10:result").result.current[0]).toBeNull();
  });

  it("a page of an earlier session can never write into the new session's store", () => {
    const old = remember("network:1:10:result");
    const oldSetter = old.result.current[1];                               // captured by a request started on run 10
    old.rerender({ k: "network:1:12:result" });                            // the page moved on; that request is still out
    startPageSession();                                                    // the session ends and the next one begins
    const next = remember("network:1:10:result");                          // the same page and run, in the new session
    act(() => oldSetter("account A's late path result"));
    expect(next.result.current[0]).toBeNull();                             // not shown…
    next.unmount();
    expect(remember("network:1:10:result").result.current[0]).toBeNull();  // …and not waiting in the new store either
    // the old page's own value is still its own: its store was not emptied under it, only left behind
    old.rerender({ k: "network:1:10:result" });
    expect(old.result.current[0]).toBe("account A's late path result");
  });

  it("a late write after the old page has closed is not kept for the new session either", () => {
    const old = remember("network:1:10:inputs");
    const oldSetter = old.result.current[1];
    old.unmount();
    startPageSession();
    act(() => oldSetter("account A's inputs"));
    expect(remember("network:1:10:inputs").result.current[0]).toBeNull();
  });

  it("functional updates use the current key's value", () => {
    const hook = renderHook(({ k }) => useRemembered<number>(k, 0), { initialProps: { k: "a" } });
    act(() => hook.result.current[1]((n) => n + 1));
    hook.rerender({ k: "b" });
    act(() => hook.result.current[1]((n) => n + 5));
    expect(hook.result.current[0]).toBe(5);
    hook.rerender({ k: "a" });
    expect(hook.result.current[0]).toBe(1);
  });
});
