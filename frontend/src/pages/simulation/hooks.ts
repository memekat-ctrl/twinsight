import { useCallback, useEffect, useState } from "react";
import { api } from "../../api/client";
import type { Candidate, PathResult } from "../../api/types";
import { useLoad } from "../alerts/hooks";
import type { Loadable } from "../home/hooks";
import { pollSettings } from "../home/hooks";
import { queryKey, type PathQuery } from "./logic";

/** GET /candidates/{id}; while its simulation is queued or running, it is checked again regularly.
 * Leaving the page or choosing another candidate stops WATCHING only: the backend run carries on. */
export function useCandidate(id: number | null) {
  const { state, reload } = useLoad<Candidate>(id === null ? null : `/candidates/${id}`);
  const running = state.status === "ready" && ["queued", "running"].includes(state.data.candidate_run?.status ?? "");
  useEffect(() => {
    if (!running) return;
    const timer = setTimeout(reload, pollSettings.intervalMs);
    return () => clearTimeout(timer);
  }, [running, state, reload]);
  return { state, reload };
}

/** POST /runs/{run}/paths for one flow. Answers for another run or flow are discarded. */
export function usePath(runId: number | null, query: PathQuery | null) {
  const key = runId !== null && query ? queryKey(runId, query) : null;
  const [state, setState] = useState<Loadable<PathResult> & { key: string | null }>({ status: "loading", key: null });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    if (key === null || runId === null || !query) return;
    let current = true;
    setState({ status: "loading", key });
    api<PathResult>(`/runs/${runId}/paths`, { method: "POST", json: query })
      .then((data) => { if (current) setState({ status: "ready", data, key }); })
      .catch((err: Error) => { if (current) setState({ status: "error", message: err.message, key }); });
    return () => { current = false; };
    // the query is fully described by its key
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, attempt]);
  const retry = useCallback(() => setAttempt((n) => n + 1), []);
  const visible: Loadable<PathResult> | null = key === null ? null : state.key === key ? state : { status: "loading" };
  return { state: visible, retry };
}
