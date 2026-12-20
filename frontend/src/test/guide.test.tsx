/** The in-app guides: readable signed out (public shell) and signed in (inside AppShell), reachable from the login
 * page, the empty Overview and the account menu. Every response is mocked. */
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { sectionsOf } from "../pages/guide/GuidePage";
import packageGuide from "../guide/TwinSight_Package_Guide.md?raw";
import { fakeBackend } from "./fakeBackend";

const USER = { id: 1, email: "maria@example.com", role: "admin" };
const signedOut = () => fakeBackend({ "GET /auth/me": { status: 401 }, "GET /auth/google/config": { body: { enabled: false, redirect_uri: null } } });
const signedIn = () => fakeBackend({ "GET /auth/me": { body: USER }, "GET /snapshots": { body: [] } });
const renderAt = (path: string) => render(<MemoryRouter initialEntries={[path]}><AuthProvider><App /></AuthProvider></MemoryRouter>);

describe("guides", () => {
  it("/guide shows the user guide signed out, in the public shell with a way back to sign in", async () => {
    signedOut();
    renderAt("/guide");
    expect(await screen.findByRole("heading", { level: 1, name: "TwinSight User Guide" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Back to sign in" })).toHaveAttribute("href", "/login");
    expect(screen.queryByRole("navigation", { name: "Main" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Account menu/ })).toBeNull();
    // the contents list comes from the H2 headings and links to them
    const contents = screen.getByRole("navigation", { name: "Contents" });
    const first = within(contents).getByRole("link", { name: "1. What TwinSight does" });
    expect(document.getElementById(first.getAttribute("href")!.slice(1))).toHaveTextContent("1. What TwinSight does");
  });

  it("/guide/package shows the package guide, its tables, and copies the section 7 prompt exactly", async () => {
    signedOut();
    const user = userEvent.setup();                                  // installs its own clipboard: spy on it after
    const writeText = vi.spyOn(navigator.clipboard, "writeText");
    renderAt("/guide/package");
    expect(await screen.findByRole("heading", { level: 1, name: "TwinSight Network Package Guide" })).toBeInTheDocument();
    expect(screen.getAllByRole("table").length).toBeGreaterThan(0);
    expect(screen.getByRole("link", { name: "Package guide" })).toHaveAttribute("aria-current", "page");
    const copy = screen.getAllByRole("button", { name: "Copy prompt" });
    expect(copy).toHaveLength(1);                                    // only the prompt in section 7
    await user.click(copy[0]);
    const prompt = writeText.mock.calls[0][0] as string;
    expect(prompt.startsWith("I am preparing a network package for TwinSight")).toBe(true);
    expect(prompt.endsWith("Here is my network: ...")).toBe(true);
    expect(packageGuide).toContain(prompt);                         // the guide's own text, unchanged
    expect(await screen.findByText("Prompt copied.")).toBeInTheDocument();
  });

  it("each guide can be downloaded as its Markdown file and printed", async () => {
    signedOut();
    const print = vi.spyOn(window, "print").mockImplementation(() => {});
    renderAt("/guide");
    await screen.findByRole("heading", { level: 1, name: "TwinSight User Guide" });
    const download = screen.getByRole("link", { name: "Download (.md)" });
    expect(download).toHaveAttribute("download", "TwinSight_User_Guide.md");
    expect(download.getAttribute("href")).toMatch(/\.md$/);
    await userEvent.setup().click(screen.getByRole("button", { name: "Print / save as PDF" }));
    expect(print).toHaveBeenCalledTimes(1);
  });

  it("the package guide downloads its own file", async () => {
    signedOut();
    renderAt("/guide/package");
    await screen.findByRole("heading", { level: 1, name: "TwinSight Network Package Guide" });
    const download = screen.getByRole("link", { name: "Download (.md)" });
    expect(download).toHaveAttribute("download", "TwinSight_Package_Guide.md");
    expect(download.getAttribute("href")).toMatch(/TwinSight_Package_Guide.*\.md$/);
  });

  it("the contents list ignores '## ' lines inside code blocks", () => {
    expect(sectionsOf("# T\n## A\n```\n## not a heading\n```\n## B").map((s) => s.title)).toEqual(["A", "B"]);
  });

  it("the login page has no user guide link (the guide itself stays public at /guide)", async () => {
    signedOut();
    renderAt("/login");
    await screen.findByRole("button", { name: "Sign in" });
    expect(screen.queryByRole("link", { name: "User guide" })).toBeNull();
    expect(document.querySelector(".login-form a[href='/guide']")).toBeNull();
  });

  it("the empty Overview offers Read the guide next to the upload button", async () => {
    signedIn();
    renderAt("/");
    await screen.findByRole("heading", { name: "Welcome to TwinSight" });
    const guide = screen.getByRole("link", { name: "Read the guide" });
    expect(guide).toHaveAttribute("href", "/guide");
    // before a file is chosen, both actions are the same lilac button
    expect(guide).toHaveClass("btn", "btn-primary");
    expect(screen.getByLabelText("Choose network package").closest("label")).toHaveClass("btn", "btn-primary");
  });

  it("signed in, the guide has a Back link to the Overview; signed out it does not (Back to sign in instead)", async () => {
    signedIn();
    const { unmount } = renderAt("/guide");
    await screen.findByRole("heading", { level: 1, name: "TwinSight User Guide" });
    expect(screen.getByRole("link", { name: "Back" })).toHaveAttribute("href", "/");
    unmount();
    vi.restoreAllMocks();
    signedOut();
    renderAt("/guide");
    await screen.findByRole("heading", { level: 1, name: "TwinSight User Guide" });
    expect(screen.queryByRole("link", { name: "Back" })).toBeNull();
    expect(screen.getByRole("link", { name: "Back to sign in" })).toBeInTheDocument();
  });

  it("signed in, the guide is a page inside AppShell with the sidebar, and the account menu has a Guide item", async () => {
    signedIn();
    renderAt("/guide");
    expect(await screen.findByRole("heading", { level: 1, name: "TwinSight User Guide" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Overview" })).toBeInTheDocument();          // the sidebar is there
    expect(screen.queryByRole("link", { name: "Back to sign in" })).toBeNull();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: /Account menu/ }));
    expect(await screen.findByRole("menuitem", { name: "Guide" })).toHaveAttribute("href", "/guide");
  });
});
