/** Manage Users (administrators): the account menu entry and route exist only for admins, the table reflects the backend rules
 *  (last active admin and your own row are locked), and changes go out with the CSRF header. */
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it } from "vitest";
import { App } from "../App";
import { AuthProvider } from "../auth/AuthContext";
import { fakeBackend } from "./fakeBackend";
import usersCss from "../pages/admin/users.css?raw";

const ADMIN = { id: 1, email: "admin@example.com", role: "admin" };
const ANALYST = { id: 2, email: "analyst@example.com", role: "analyst" };
const USERS = [
  { id: 1, email: "admin@example.com", role: "admin", is_active: true, has_password: true, google_linked: false, created_at: "2026-11-01T09:00:00", last_login_at: "2026-12-07T08:00:00" },
  { id: 2, email: "analyst@example.com", role: "analyst", is_active: true, has_password: true, google_linked: true, created_at: "2026-11-02T09:00:00", last_login_at: null },
  { id: 3, email: "old@example.com", role: "analyst", is_active: false, has_password: true, google_linked: false, created_at: "2026-11-03T09:00:00", last_login_at: null },
];
const renderAt = (url: string) => render(<MemoryRouter initialEntries={[url]}><AuthProvider><App /></AuthProvider></MemoryRouter>);
const base = (me: typeof ADMIN) => ({ "GET /auth/me": { body: me }, "GET /snapshots": { body: [] }, "GET /users": { body: USERS } });

beforeEach(() => { document.cookie = "twinsight_csrf=tok789"; });

describe("Manage Users", () => {
  it("is in the account menu for an administrator and opens the page", async () => {
    fakeBackend(base(ADMIN));
    renderAt("/");
    const nav = await screen.findByRole("navigation", { name: "Main" });
    expect(within(nav).queryByText("Manage Users")).toBeNull();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: /Account menu for/ }));
    await user.click(within(screen.getByRole("menu")).getByRole("menuitem", { name: "Manage Users" }));
    expect(screen.queryByRole("menu")).toBeNull();
    expect(await screen.findByRole("heading", { name: "Manage Users" })).toBeInTheDocument();
    const rows = await screen.findAllByRole("row");
    expect(rows).toHaveLength(4);                                                            // header + 3 users
    expect(rows[1]).toHaveTextContent("admin@example.com (you)");
    expect(rows[2]).toHaveTextContent("Password · Google");
    expect(rows[3]).toHaveTextContent("Deactivated");
  });

  it("is hidden from an analyst and the route sends them home; the users API is never called", async () => {
    const calls = fakeBackend(base(ANALYST));
    renderAt("/admin/users");
    const nav = await screen.findByRole("navigation", { name: "Main" });
    expect(within(nav).queryByText("Manage Users")).toBeNull();
    await userEvent.setup().click(screen.getByRole("button", { name: /Account menu for/ }));
    expect(within(screen.getByRole("menu")).queryByRole("menuitem", { name: "Manage Users" })).toBeNull();
    expect(await screen.findByText(/Welcome to TwinSight/)).toBeInTheDocument();           // redirected to Overview
    expect(screen.queryByRole("heading", { name: "Manage Users" })).toBeNull();
    expect(calls.some((c) => c.path.startsWith("/users"))).toBe(false);
  });

  it("locks your own row and the last active administrator, and explains why", async () => {
    fakeBackend(base(ADMIN));
    renderAt("/admin/users");
    const role = await screen.findByRole("combobox", { name: "Role for admin@example.com" });
    expect(role).toBeDisabled();
    expect(role).toHaveAttribute("title", expect.stringMatching(/your own role/));
    const [deactivateMe] = within(role.closest("tr")!).getAllByRole("button", { name: "Deactivate" });
    expect(deactivateMe).toBeDisabled();
    // the analyst's row is free
    expect(screen.getByRole("combobox", { name: "Role for analyst@example.com" })).toBeEnabled();
    // a deactivated account: role locked until reactivated, Reactivate offered
    const old = screen.getByRole("combobox", { name: "Role for old@example.com" });
    expect(old).toBeDisabled();
    expect(within(old.closest("tr")!).getByRole("button", { name: "Reactivate" })).toBeEnabled();
  });

  it("changes a role with PATCH + CSRF and shows the result", async () => {
    const calls = fakeBackend({ ...base(ADMIN), "PATCH /users/2": { body: { ...USERS[1], role: "admin" } } });
    renderAt("/admin/users");
    const role = await screen.findByRole("combobox", { name: "Role for analyst@example.com" });
    await userEvent.setup().selectOptions(role, "admin");
    expect(await screen.findByRole("status")).toHaveTextContent("analyst@example.com is now an Administrator.");
    const call = calls.find((c) => c.method === "PATCH")!;
    expect(call.path).toBe("/users/2");
    expect(JSON.parse(String(call.init.body))).toEqual({ role: "admin" });
    expect(new Headers(call.init.headers).get("X-CSRF-Token")).toBe("tok789");
    expect(role).toHaveValue("admin");
  });

  it("deactivates after an inline confirmation and says the sessions were signed out; a backend refusal is shown", async () => {
    const calls = fakeBackend({ ...base(ADMIN),
      "PATCH /users/2": { body: { ...USERS[1], is_active: false } },
      "PATCH /users/3": { body: { ...USERS[2], is_active: true } } });
    renderAt("/admin/users");
    const user = userEvent.setup();
    const row = (await screen.findByRole("combobox", { name: "Role for analyst@example.com" })).closest("tr")!;
    await user.click(within(row).getByRole("button", { name: "Deactivate" }));
    expect(within(row).getByText(/Sign out and block analyst@example.com\?/)).toBeInTheDocument();
    await user.click(within(row).getByRole("button", { name: "Keep" }));
    expect(calls.filter((c) => c.method === "PATCH")).toHaveLength(0);                    // Keep sends nothing
    await user.click(within(row).getByRole("button", { name: "Deactivate" }));
    await user.click(within(row).getByRole("button", { name: "Deactivate" }));          // the confirm button
    expect(await screen.findByRole("status")).toHaveTextContent("Their open sessions were signed out.");
    expect(JSON.parse(String(calls.find((c) => c.method === "PATCH")!.init.body))).toEqual({ is_active: false });
    expect(within(row).getByText("Deactivated")).toBeInTheDocument();
    // reactivate the old account
    const oldRow = screen.getByRole("combobox", { name: "Role for old@example.com" }).closest("tr")!;
    await user.click(within(oldRow).getByRole("button", { name: "Reactivate" }));
    expect(await screen.findByRole("status")).toHaveTextContent("old@example.com can sign in again.");
  });

  // Bug (19 Dec 2026): the confirmation opened as one unbreakable line inside the Actions cell; the automatic table
  // layout widened that column to fit it and crushed the Email column to four characters a line.
  it("keeps every column's width through the Deactivate confirmation, deactivating, reactivating and role changes", async () => {
    fakeBackend({ ...base(ADMIN),
      "PATCH /users/2": (init) => ({ body: { ...USERS[1], ...JSON.parse(String(init.body)) } }),
      "PATCH /users/3": { body: { ...USERS[2], is_active: true } } });
    renderAt("/admin/users");
    const user = userEvent.setup();
    const row = (await screen.findByRole("combobox", { name: "Role for analyst@example.com" })).closest("tr")!;
    const table = row.closest("table")!;
    // the layout is fixed and the widths live on the six header cells, which no row state touches
    const headers = () => Array.from(table.querySelectorAll("thead th")).map((th) => th.className);
    const HEADERS = ["", "users-col-role", "users-col-status", "users-col-signin", "users-col-when users-when", "users-col-actions"];
    expect(headers()).toEqual(HEADERS);
    const rule = usersCss.match(/\.users-table\s*\{([^}]*)\}/)![1];
    expect(rule).toMatch(/table-layout:\s*fixed/);
    expect(rule).toMatch(/min-width:\s*\d+px/);                                   // narrower than this, the wrap scrolls
    for (const col of ["role", "status", "signin", "when", "actions"]) {
      expect(usersCss).toMatch(new RegExp(`\\.users-table \\.users-col-${col}\\s*\\{\\s*width:\\s*\\d+px;?\\s*\\}`));
    }
    const cells = (tr: Element) => Array.from(tr.children).map((td) => (td as HTMLTableCellElement).colSpan);
    expect(cells(row)).toEqual([1, 1, 1, 1, 1, 1]);
    // the confirmation takes the row's last three cells (six columns still) and its question is allowed to wrap
    await user.click(within(row).getByRole("button", { name: "Deactivate" }));
    expect(cells(row)).toEqual([1, 1, 1, 3]);
    const question = within(row).getByText("Sign out and block analyst@example.com?");
    expect(question.closest("td")).toHaveClass("users-actions", "users-confirm-cell");
    expect(within(row).getByText("Active")).toBeInTheDocument();                  // email, role and status stay in view
    expect(usersCss).toMatch(/\.users-confirm > \.small\s*\{[^}]*white-space:\s*normal/);
    expect(headers()).toEqual(HEADERS);
    await user.click(within(row).getByRole("button", { name: "Keep" }));
    expect(cells(row)).toEqual([1, 1, 1, 1, 1, 1]);
    // deactivate, reactivate another account, change a role: the same six cells and the same header every time
    await user.click(within(row).getByRole("button", { name: "Deactivate" }));
    await user.click(within(row).getByRole("button", { name: "Deactivate" }));
    expect(await within(row).findByText("Deactivated")).toBeInTheDocument();
    expect(cells(row)).toEqual([1, 1, 1, 1, 1, 1]);
    const oldRow = screen.getByRole("combobox", { name: "Role for old@example.com" }).closest("tr")!;
    await user.click(within(oldRow).getByRole("button", { name: "Reactivate" }));
    expect(await within(oldRow).findByText("Active")).toBeInTheDocument();
    await user.selectOptions(screen.getByRole("combobox", { name: "Role for old@example.com" }), "admin");
    await screen.findByText("old@example.com is now an Administrator.");
    for (const tr of table.querySelectorAll("tbody tr")) expect(cells(tr)).toEqual([1, 1, 1, 1, 1, 1]);
    expect(headers()).toEqual(HEADERS);
  });

  it("shows the backend's reason when a change is refused (409) and leaves the row unchanged", async () => {
    fakeBackend({ ...base(ADMIN), "PATCH /users/2": { status: 409, body: { detail: "This is the last active administrator. Make someone else an administrator first." } } });
    renderAt("/admin/users");
    const role = await screen.findByRole("combobox", { name: "Role for analyst@example.com" });
    await userEvent.setup().selectOptions(role, "admin");
    expect(await screen.findByRole("alert")).toHaveTextContent("last active administrator");
    await waitFor(() => expect(role).toHaveValue("analyst"));
  });

  it("adds a password account with an Initial password and the chosen role", async () => {
    const created = { id: 4, email: "new@example.com", role: "admin", is_active: true, has_password: true, google_linked: false, created_at: "2026-12-07T10:00:00", last_login_at: null };
    const calls = fakeBackend({ ...base(ADMIN), "POST /users": { status: 201, body: created } });
    renderAt("/admin/users");
    const user = userEvent.setup();
    await screen.findByRole("heading", { name: "Add user" });
    await user.type(screen.getByLabelText("Email"), "new@example.com");
    await user.type(screen.getByLabelText("Initial password"), "correct-horse-battery");
    await user.selectOptions(screen.getByLabelText("Role"), "admin");
    await user.click(screen.getByRole("button", { name: "Add user" }));
    expect(await screen.findByRole("status")).toHaveTextContent("new@example.com was added as an Administrator.");
    const call = calls.find((c) => c.method === "POST")!;
    expect(JSON.parse(String(call.init.body))).toEqual({ email: "new@example.com", initial_password: "correct-horse-battery", role: "admin" });
    expect(new Headers(call.init.headers).get("X-CSRF-Token")).toBe("tok789");
    expect(screen.getAllByRole("row")).toHaveLength(5);
    expect(screen.getByLabelText("Email")).toHaveValue("");                                   // form reset
    expect(screen.getByLabelText("Initial password")).toHaveAttribute("type", "password");
  });

  it("shows a duplicate-email refusal inside the form", async () => {
    fakeBackend({ ...base(ADMIN), "POST /users": { status: 409, body: { detail: "A user with that email already exists." } } });
    renderAt("/admin/users");
    const user = userEvent.setup();
    await screen.findByRole("heading", { name: "Add user" });
    await user.type(screen.getByLabelText("Email"), "analyst@example.com");
    await user.type(screen.getByLabelText("Initial password"), "correct-horse-battery");
    await user.click(screen.getByRole("button", { name: "Add user" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("already exists");
    expect(screen.getAllByRole("row")).toHaveLength(4);
  });
});
