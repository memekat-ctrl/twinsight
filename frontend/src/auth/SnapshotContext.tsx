import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { api } from "../api/client";
import type { Overview, SnapshotSummary } from "../api/types";
import { useAuth } from "./AuthContext";

/** The snapshot list, and the overview of the selected snapshot.
 * - loading, an empty list and a failed request are three different states;
 * - an overview is only ever shown for the snapshot that is selected NOW: a slower answer for a
 *   previously selected snapshot is discarded, and switching shows "loading" until the right one arrives. */

export type ListState =
  | { status: "loading" }
  | { status: "ready"; snapshots: SnapshotSummary[] }
  | { status: "error"; message: string };

export type OverviewState =
  | { status: "none" }
  | { status: "loading"; snapshotId: number }
  | { status: "ready"; snapshotId: number; data: Overview; refreshing?: boolean }
  | { status: "error"; snapshotId: number; message: string };

interface SnapshotState {
  list: ListState;
  snapshots: SnapshotSummary[];
  selectedId: number | null;
  select: (id: number) => void;
  overview: OverviewState;
  reloadList: () => void;
  reloadOverview: () => void;
}

const SnapshotContext = createContext<SnapshotState | null>(null);
// The remembered snapshot belongs to one account (BUG-05): the next account in this browser never starts on it.
const LEGACY_KEY = "twinsight.selectedSnapshot";   // the old key, shared by every account
const keyFor = (userId: number) => `${LEGACY_KEY}:${userId}`;

function remembered(userId: number | undefined): number | null {
  if (userId === undefined) return null;          // no one signed in: nothing is remembered
  try {
    window.localStorage.removeItem(LEGACY_KEY);   // one-time cleanup of the unscoped key
    const value = Number(window.localStorage.getItem(keyFor(userId)));
    return Number.isFinite(value) && value > 0 ? value : null;
  } catch {
    return null;
  }
}

/** How often an updating twin version is re-checked. Tests shorten it. */
export const twinPollSettings = { intervalMs: 2000 };

export function SnapshotProvider({ children }: { children: ReactNode }) {
  const userId = useAuth().user?.id;
  const [list, setList] = useState<ListState>({ status: "loading" });
  const [selectedId, setSelectedId] = useState<number | null>(() => remembered(userId));
  const [overview, setOverview] = useState<OverviewState>({ status: "none" });
  const [overviewAttempt, setOverviewAttempt] = useState(0);
  const listRequest = useRef(0);

  const reloadList = useCallback(() => {
    const request = ++listRequest.current; // only the newest list request may update the state
    setList({ status: "loading" });
    api<SnapshotSummary[]>("/snapshots")
      .then((snapshots) => {
        if (request !== listRequest.current) return;
        setList({ status: "ready", snapshots });
        setSelectedId((current) => (current && snapshots.some((s) => s.id === current) ? current : snapshots[0]?.id ?? null));
      })
      .catch((err: Error) => {
        if (request === listRequest.current) setList({ status: "error", message: err.message });
      });
  }, []);

  useEffect(() => { reloadList(); }, [reloadList]);

  // Only ask for an overview once the list has loaded and contains the selection, so a remembered
  // snapshot that no longer exists (or a failed list) never produces a second, confusing error.
  const listedSelection = list.status === "ready" && list.snapshots.some((s) => s.id === selectedId) ? selectedId : null;

  useEffect(() => {
    if (listedSelection === null || userId === undefined) return;
    try { window.localStorage.setItem(keyFor(userId), String(listedSelection)); } catch { /* storage unavailable: fine */ }
  }, [listedSelection, userId]);

  useEffect(() => {
    const selectedId = listedSelection;
    if (selectedId === null) { setOverview({ status: "none" }); return; }
    const controller = new AbortController();
    let current = true;
    // Reloading the SAME snapshot keeps its data on screen (marked refreshing); a different snapshot
    // starts from "loading", so another snapshot's numbers are never shown.
    setOverview((prev) => (prev.status === "ready" && prev.snapshotId === selectedId
      ? { ...prev, refreshing: true } : { status: "loading", snapshotId: selectedId }));
    api<Overview>(`/snapshots/${selectedId}/overview`, { signal: controller.signal })
      .then((data) => {
        if (current && data.snapshot.id === selectedId) setOverview({ status: "ready", snapshotId: selectedId, data });
      })
      .catch((err: Error) => {
        if (current) setOverview({ status: "error", snapshotId: selectedId, message: err.message });
      });
    return () => { current = false; controller.abort(); }; // a newer selection makes this answer irrelevant
  }, [listedSelection, overviewAttempt]);

  const reloadOverview = useCallback(() => setOverviewAttempt((n) => n + 1), []);
  // While the active twin version is updating (its fresh analysis after Apply has not finished), every page waits
  // on this overview: poll it so all pages move to the new version together, and never show older results meanwhile.
  useEffect(() => {
    if (overview.status !== "ready" || overview.data.active_version?.state !== "updating") return;
    const timer = setTimeout(() => setOverviewAttempt((n) => n + 1), twinPollSettings.intervalMs);
    return () => clearTimeout(timer);
  }, [overview]);
  const snapshots = list.status === "ready" ? list.snapshots : [];
  // Never hand out an overview that belongs to a different snapshot than the selected one.
  const visibleOverview: OverviewState =
    overview.status !== "none" && overview.snapshotId !== selectedId ? { status: "none" } : overview;

  return (
    <SnapshotContext.Provider value={{ list, snapshots, selectedId, select: setSelectedId, overview: visibleOverview,
                                       reloadList, reloadOverview }}>
      {children}
    </SnapshotContext.Provider>
  );
}

export function useSnapshots(): SnapshotState {
  const value = useContext(SnapshotContext);
  if (!value) throw new Error("useSnapshots must be used inside SnapshotProvider");
  return value;
}
