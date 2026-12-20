/** The sidebar's collapsed/expanded choice, remembered per account in this browser (like the selected snapshot). */
import { useCallback, useEffect, useState } from "react";

export const sidebarKey = (userId: number) => `twinsight.sidebarCollapsed:${userId}`;
/** The phone layout (a horizontal strip above the page) never collapses; it matches the stylesheet's breakpoint. */
export const MOBILE_QUERY = "(max-width: 760px)";

function stored(userId: number | undefined): boolean {
  if (userId === undefined) return false;                       // default: expanded
  try { return window.localStorage.getItem(sidebarKey(userId)) === "1"; } catch { return false; }
}

export function useSidebarCollapsed(userId: number | undefined): [boolean, (next: boolean) => void] {
  const [state, setState] = useState(() => ({ userId, collapsed: stored(userId) }));
  // another account signs in: start from THAT account's choice, never the previous one's
  const collapsed = state.userId === userId ? state.collapsed : stored(userId);
  const setCollapsed = useCallback((next: boolean) => {
    setState({ userId, collapsed: next });
    if (userId === undefined) return;
    try { window.localStorage.setItem(sidebarKey(userId), next ? "1" : "0"); } catch { /* storage unavailable: fine */ }
  }, [userId]);
  return [collapsed, setCollapsed];
}

export function useMediaQuery(query: string): boolean {
  const supported = typeof window !== "undefined" && typeof window.matchMedia === "function";
  const [matches, setMatches] = useState(() => supported && window.matchMedia(query).matches);
  useEffect(() => {
    if (!supported) return;
    const list = window.matchMedia(query);
    const update = () => setMatches(list.matches);
    update();
    list.addEventListener?.("change", update);
    return () => list.removeEventListener?.("change", update);
  }, [query, supported]);
  return matches;
}
