import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../../api/client";
import { ACTIVE_RUN, type Finding, type FindingDetail, type Run, type SnapshotDetail } from "../../api/types";
import { flowAddresses, latestOpen } from "./results";

/** How often a queued or running analysis is checked. Tests shorten it. */
export const pollSettings = { intervalMs: 2000 };

export type Loadable<T> =
  | { status: "loading" }
  | { status: "ready"; data: T }
  | { status: "error"; message: string };

/** GET /snapshots/{id}: the full package check (issues). Answers for another snapshot are discarded. */
export function useSnapshotDetail(snapshotId: number | null) {
  const [state, setState] = useState<Loadable<SnapshotDetail> & { id: number | null }>({ status: "loading", id: null });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    if (snapshotId === null) return;
    let current = true;
    const controller = new AbortController();
    setState({ status: "loading", id: snapshotId });
    api<SnapshotDetail>(`/snapshots/${snapshotId}`, { signal: controller.signal })
      .then((data) => { if (current) setState({ status: "ready", data, id: snapshotId }); })
      .catch((err: Error) => { if (current) setState({ status: "error", message: err.message, id: snapshotId }); });
    return () => { current = false; controller.abort(); };
  }, [snapshotId, attempt]);
  const reload = useCallback(() => setAttempt((n) => n + 1), []);
  const visible: Loadable<SnapshotDetail> = state.id === snapshotId ? state : { status: "loading" };
  return { state: visible, reload };
}

/** GET /runs/{id}, repeated while the run is queued or running. Stops when the run finishes, when another
 * run or snapshot is chosen, or when the page closes. Stopping only stops WATCHING: the backend keeps going.
 *
 * onFinished (refresh the overview) fires when a run is seen to have ended while the caller still believed
 * it was active: during polling, on the very first answer (a quick run, or returning to Home after it ended),
 * or after a retry. It fires at most ONCE per run, so a stale overview can never cause a refresh loop. */
export function useRun(runId: number | null, believedActive: boolean, onFinished: () => void) {
  const [state, setState] = useState<Loadable<Run> & { id: number | null }>({ status: "loading", id: null });
  const finished = useRef(onFinished);
  finished.current = onFinished;
  const expected = useRef(believedActive);
  expected.current = believedActive;
  const notified = useRef<number | null>(null); // the run we already refreshed for
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    if (runId === null) return;
    let current = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let controller: AbortController | undefined;
    let sawActive = false;
    setState((prev) => (prev.id === runId && prev.status === "ready" ? prev : { status: "loading", id: runId }));
    const check = () => {
      controller = new AbortController();
      api<Run>(`/runs/${runId}`, { signal: controller.signal })
        .then((run) => {
          if (!current) return;
          setState({ status: "ready", data: run, id: runId });
          if (ACTIVE_RUN.includes(run.status)) {
            sawActive = true;
            timer = setTimeout(check, pollSettings.intervalMs);
          } else if ((sawActive || expected.current) && notified.current !== runId) {
            notified.current = runId;
            finished.current(); // the run ended: load its results
          }
        })
        .catch((err: Error) => { if (current) setState({ status: "error", message: err.message, id: runId }); });
    };
    check();
    return () => { current = false; clearTimeout(timer); controller?.abort(); };
  }, [runId, attempt]);

  const reload = useCallback(() => setAttempt((n) => n + 1), []);
  const visible: Loadable<Run> = state.id === runId ? state : { status: "loading" };
  return { state: visible, reload };
}

export interface LatestFindingRow { finding: Finding; addresses: { src: string; dst: string } | null }

/** The run's latest OPEN findings (GET /runs/{id}/findings, as Alerts uses), then each one's evidence for the tested
 *  flow's addresses. A finding whose detail cannot be loaded keeps its row, without addresses. null = nothing to load. */
export function useLatestFindings(runId: number | null) {
  const [state, setState] = useState<Loadable<LatestFindingRow[]> & { id: number | null }>({ status: "loading", id: null });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    if (runId === null) return;
    let current = true;
    const controller = new AbortController();
    setState({ status: "loading", id: runId });
    api<Finding[]>(`/runs/${runId}/findings`, { signal: controller.signal })
      .then((all) => Promise.all(latestOpen(all).map((finding) =>
        api<FindingDetail>(`/findings/${finding.id}`, { signal: controller.signal })
          .then((detail) => ({ finding, addresses: flowAddresses(detail.evidence) }))
          .catch(() => ({ finding, addresses: null })))))
      .then((rows) => { if (current) setState({ status: "ready", data: rows, id: runId }); })
      .catch((err: Error) => { if (current) setState({ status: "error", message: err.message, id: runId }); });
    return () => { current = false; controller.abort(); };
  }, [runId, attempt]);
  const reload = useCallback(() => setAttempt((n) => n + 1), []);
  const visible: Loadable<LatestFindingRow[]> = state.id === runId ? state : { status: "loading" };
  return { state: visible, reload };
}
