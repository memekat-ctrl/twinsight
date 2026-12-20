/** Collapsible sidebar (Overview redesign, phase 1): a toggle turns the sidebar into an icon rail and back; every icon
 *  keeps its name (aria-label + title tooltip) on the rail; the Network group opens its pages in a flyout; the choice is
 *  remembered per account; the phone layout (≤760px) is unchanged. */
import { act, render, renderHook, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it } from "vitest";
import railCss from "../components/sidebarRail.css?raw";
import appCss from "../styles/app.css?raw";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { sidebarKey, useSidebarCollapsed } from "../state/sidebar";
import { fakeBackend } from "./fakeBackend";

const ANALYST = { id: 7, email: "analyst@example.com", role: "analyst" };
const OTHER = { id: 8, email: "other@example.com", role: "analyst" };
const TOP_LINKS = ["Overview", "Alerts", "Inventory", "Compliance", "TwinSight AI"];

function signedIn(user = ANALYST, path = "/") {
  fakeBackend({ "GET /auth/me": { body: user }, "GET /snapshots": { body: [] } });
  return render(<MemoryRouter initialEntries={[path]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
}
const shell = () => document.querySelector(".shell")!;
const mainNav = () => screen.getByRole("navigation", { name: "Main" });

const originalMatchMedia = window.matchMedia;
function phoneWidth() {
  window.matchMedia = ((query: string) => ({
    matches: query === "(max-width: 760px)", media: query, onchange: null,
    addEventListener: () => {}, removeEventListener: () => {}, addListener: () => {}, removeListener: () => {}, dispatchEvent: () => false,
  })) as typeof window.matchMedia;
}
afterEach(() => { window.matchMedia = originalMatchMedia; });

describe("collapsible sidebar", () => {
  it("starts expanded, collapses to the icon rail and expands again", async () => {
    signedIn();
    const collapse = await screen.findByRole("button", { name: "Collapse sidebar" });
    expect(collapse).toHaveAttribute("aria-expanded", "true");
    expect(collapse).toHaveAttribute("aria-controls", "app-sidebar");
    expect(document.getElementById("app-sidebar")).toHaveClass("sidebar");
    expect(shell()).not.toHaveClass("sidebar-collapsed");
    // at the top, right of the logo (under the koi on the rail): the sidebar head holds the logo, then the toggle
    const head = collapse.parentElement!;
    expect(head).toHaveClass("sidebar-head");
    expect(Array.from(head.children).map((el) => el.className)).toEqual(["brand-logo", "sidebar-toggle"]);
    expect(head.nextElementSibling).toBe(mainNav());
    expect(railCss).toMatch(/\.shell\.sidebar-collapsed \.sidebar-head \{ flex-direction: column;/);

    await userEvent.click(collapse);
    expect(shell()).toHaveClass("sidebar-collapsed");
    const expand = screen.getByRole("button", { name: "Expand sidebar" });
    expect(expand).toHaveAttribute("aria-expanded", "false");
    expect(expand).toHaveAttribute("title", "Expand sidebar");

    await userEvent.click(expand);
    expect(shell()).not.toHaveClass("sidebar-collapsed");
    expect(screen.getByRole("button", { name: "Collapse sidebar" })).toHaveAttribute("aria-expanded", "true");
  });

  it("on the rail every icon keeps its accessible name and a tooltip; expanded links carry no extra title", async () => {
    signedIn();
    await screen.findByRole("button", { name: "Collapse sidebar" });
    for (const name of TOP_LINKS) expect(within(mainNav()).getByRole("link", { name })).not.toHaveAttribute("title");

    await userEvent.click(screen.getByRole("button", { name: "Collapse sidebar" }));
    for (const name of TOP_LINKS) {
      const link = within(mainNav()).getByRole("link", { name });
      expect(link).toHaveAttribute("aria-label", name);
      expect(link).toHaveAttribute("title", name);
      expect(link.querySelector("svg")).toBeInTheDocument();          // the icon is what is seen
    }
    const network = within(mainNav()).getByRole("button", { name: "Network" });
    expect(network).toHaveAttribute("aria-label", "Network");
    expect(network).toHaveAttribute("title", "Network");
  });

  it("on the rail the Network group opens its pages in a flyout that closes on Escape, a click elsewhere and a page change", async () => {
    signedIn();
    await userEvent.click(await screen.findByRole("button", { name: "Collapse sidebar" }));
    const network = within(mainNav()).getByRole("button", { name: "Network" });
    expect(network).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByRole("link", { name: "Simulation Lab" })).toBeNull();

    await userEvent.click(network);
    const flyout = screen.getByRole("list", { name: "Network" });
    expect(flyout).toHaveClass("nav-flyout");
    expect(network).toHaveAttribute("aria-expanded", "true");
    expect(within(flyout).getByRole("link", { name: "Network map" })).toHaveAttribute("href", "/network");
    expect(within(flyout).getByRole("link", { name: "Simulation Lab" })).toHaveAttribute("href", "/simulation");
    expect(within(flyout).getByRole("link", { name: "Versions" })).toHaveAttribute("href", "/versions");

    await userEvent.keyboard("{Escape}");
    expect(network).toHaveAttribute("aria-expanded", "false");
    expect(network).toHaveFocus();

    await userEvent.click(network);
    await userEvent.click(screen.getByRole("heading", { name: "Overview" }));
    expect(network).toHaveAttribute("aria-expanded", "false");

    await userEvent.click(network);
    await userEvent.click(screen.getByRole("link", { name: "Versions" }));
    await waitFor(() => expect(within(mainNav()).getByRole("link", { name: "Versions", hidden: true })).toHaveAttribute("aria-current", "page"));
    expect(within(mainNav()).getByRole("button", { name: "Network" })).toHaveAttribute("aria-expanded", "false");
  });

  it("expanded again, the Network group opens inline as before (no flyout)", async () => {
    signedIn();
    await userEvent.click(await screen.findByRole("button", { name: "Collapse sidebar" }));
    await userEvent.click(screen.getByRole("button", { name: "Expand sidebar" }));
    await userEvent.click(within(mainNav()).getByRole("button", { name: "Network" }));
    const submenu = document.getElementById("network-submenu")!;
    expect(submenu).not.toHaveClass("nav-flyout");
    expect(submenu).not.toHaveAttribute("hidden");
    expect(within(submenu).getByRole("link", { name: "Simulation Lab" })).toBeInTheDocument();
  });

  it("remembers the choice per account in this browser, expanded by default", async () => {
    const first = signedIn(ANALYST);
    await userEvent.click(await screen.findByRole("button", { name: "Collapse sidebar" }));
    expect(window.localStorage.getItem(sidebarKey(ANALYST.id))).toBe("1");
    first.unmount();

    const again = signedIn(ANALYST);                                // same account, later visit: still the rail
    expect(await screen.findByRole("button", { name: "Expand sidebar" })).toBeInTheDocument();
    expect(shell()).toHaveClass("sidebar-collapsed");
    again.unmount();

    signedIn(OTHER);                                                // another account: its own default, expanded
    expect(await screen.findByRole("button", { name: "Collapse sidebar" })).toBeInTheDocument();
    expect(shell()).not.toHaveClass("sidebar-collapsed");
    expect(window.localStorage.getItem(sidebarKey(OTHER.id))).toBeNull();
    expect(window.localStorage.getItem(sidebarKey(ANALYST.id))).toBe("1");
  });

  it("switches to the newly signed-in account's choice without carrying the previous one over", () => {
    window.localStorage.setItem(sidebarKey(ANALYST.id), "1");
    const { result, rerender } = renderHook(({ id }: { id: number | undefined }) => useSidebarCollapsed(id), { initialProps: { id: ANALYST.id as number | undefined } });
    expect(result.current[0]).toBe(true);
    rerender({ id: OTHER.id });
    expect(result.current[0]).toBe(false);
    act(() => result.current[1](true));
    expect(window.localStorage.getItem(sidebarKey(OTHER.id))).toBe("1");
    rerender({ id: undefined });                                    // signed out: nothing remembered, default
    expect(result.current[0]).toBe(false);
  });

  it("on a phone-width screen nothing changes: no toggle, no rail, even with a remembered collapsed sidebar", async () => {
    phoneWidth();
    window.localStorage.setItem(sidebarKey(ANALYST.id), "1");
    signedIn();
    await screen.findByRole("link", { name: "Overview" });
    expect(screen.queryByRole("button", { name: /sidebar/ })).toBeNull();
    expect(shell()).not.toHaveClass("sidebar-collapsed");
    for (const name of TOP_LINKS) expect(within(mainNav()).getByRole("link", { name })).not.toHaveAttribute("title");
    await userEvent.click(within(mainNav()).getByRole("button", { name: "Network" }));
    expect(document.getElementById("network-submenu")).not.toHaveClass("nav-flyout");
  });

  it("the rail drives --sidebar-width on wide screens only, with a width transition that reduced motion turns off", () => {
    expect(appCss).toMatch(/\.shell \{ display: grid; grid-template-columns: var\(--sidebar-width\) 1fr;/);
    const wide = railCss.slice(railCss.indexOf("@media (min-width: 761px)"), railCss.indexOf("@media (max-width: 760px)"));
    expect(wide).toMatch(/\.shell\.sidebar-collapsed \{ --sidebar-width: 64px; \}/);
    expect(wide).toMatch(/\.shell \{ transition: grid-template-columns/);
    expect(railCss.slice(railCss.indexOf("@media (max-width: 760px)"))).not.toContain("sidebar-collapsed");   // none outside it
    expect(railCss).toMatch(/@media \(max-width: 760px\) \{ \.sidebar-toggle \{ display: none; \} \}/);
    expect(railCss).toMatch(/@media \(prefers-reduced-motion: reduce\) \{ \.shell \{ transition: none; \} \}/);
  });
});
