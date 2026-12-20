import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { NetworkMenu } from "../components/AppShell";

describe("Network navigation group", () => {
  it("starts closed outside Network and exposes the existing routes when expanded", async () => {
    render(<MemoryRouter><NetworkMenu /></MemoryRouter>);
    const toggle = screen.getByRole("button", { name: "Network", expanded: false });
    expect(screen.queryByRole("link", { name: "Simulation Lab" })).not.toBeInTheDocument();
    await userEvent.click(toggle);
    expect(screen.getByRole("link", { name: "Network map" })).toHaveAttribute("href", "/network");
    expect(screen.getByRole("link", { name: "Simulation Lab" })).toHaveAttribute("href", "/simulation");
    expect(screen.getByRole("link", { name: "Versions" })).toHaveAttribute("href", "/versions");
    await userEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "false");
  });
  it.each(["/network", "/simulation", "/versions"])("opens automatically for a direct visit to %s", (route) => {
    render(<MemoryRouter initialEntries={[route]}><NetworkMenu /></MemoryRouter>);
    expect(screen.getByRole("button", { name: "Network", expanded: true })).toBeInTheDocument();
    expect(screen.getByRole("link", { current: "page" })).toHaveAttribute("href", route);
  });
});
