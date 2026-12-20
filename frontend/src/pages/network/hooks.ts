import { useCallback, useEffect, useState } from "react";
import { api } from "../../api/client";
import type { FindingDetail, RequirementResult, Topology } from "../../api/types";
import type { Loadable } from "../home/hooks";

/** GET /snapshots/{id}/topology. Works before any analysis; answers for another snapshot are discarded. */
/** GET /snapshots/{id}/topology for ONE run: the snapshot's current results run (runId), or the snapshot without a
 * completed run (null). Nothing is requested until the run is known (undefined), so the map, its markers, the path
 * tests and the page memory always describe the same run. Answers for another snapshot or run are discarded. */
export function useTopology(snapshotId: number | null, runId: number | null | undefined) {
  const want = snapshotId === null || runId === undefined ? null : `${snapshotId}:${runId ?? "none"}`;
  const [state, setState] = useState<Loadable<Topology> & { key: string | null }>({ status: "loading", key: null });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    if (want === null || snapshotId === null) return;
    let current = true;
    const controller = new AbortController();
    setState({ status: "loading", key: want });
    api<Topology>(`/snapshots/${snapshotId}/topology${typeof runId === "number" ? `?run_id=${runId}` : ""}`, { signal: controller.signal })
      .then((data) => { if (current && data.snapshot_id === snapshotId) setState({ status: "ready", data, key: want }); })
      .catch((err: Error) => { if (current) setState({ status: "error", message: err.message, key: want }); });
    return () => { current = false; controller.abort(); };
    // the request is fully described by `want`
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [want, attempt]);
  const reload = useCallback(() => setAttempt((n) => n + 1), []);
  const visible: Loadable<Topology> = want !== null && state.key === want ? state : { status: "loading" };
  return { state: visible, reload };
}

export interface RunMapData { topology: Topology; requirements: RequirementResult[]; findings: FindingDetail[] }

/** Everything the Overview's mini map draws, for ONE run: the topology (the same useTopology request as the Network
 * page), that run's requirement results (with their stored trace paths) and the detail of each finding the topology
 * marks (each failing-access finding carries the exact flow it diagnosed and that flow's trace). A finding whose
 * detail cannot be loaded only loses its drawn path; its device is still marked from the topology. */
export function useRunMap(snapshotId: number | null, runId: number | null) {
  const { state: topology, reload: reloadTopology } = useTopology(snapshotId, runId ?? undefined);
  const [extra, setExtra] = useState<Loadable<Omit<RunMapData, "topology">> & { key: string | null }>({ status: "loading", key: null });
  const [attempt, setAttempt] = useState(0);
  const ready = topology.status === "ready" ? topology.data : null;
  const key = ready && runId !== null ? `${ready.snapshot_id}:${runId}` : null;
  useEffect(() => {
    if (!ready || runId === null || key === null) return;
    let current = true;
    const controller = new AbortController();
    setExtra({ status: "loading", key });
    const ids = [...new Set(ready.markers.map((m) => m.finding_id))];
    Promise.all([
      api<RequirementResult[]>(`/runs/${runId}/requirements`, { signal: controller.signal }),
      Promise.all(ids.map((id) => api<FindingDetail>(`/findings/${id}`, { signal: controller.signal }).catch(() => null))),
    ])
      .then(([requirements, details]) => {
        if (current) setExtra({ status: "ready", key, data: { requirements, findings: details.filter((d): d is FindingDetail => d !== null) } });
      })
      .catch((err: Error) => { if (current) setExtra({ status: "error", message: err.message, key }); });
    return () => { current = false; controller.abort(); };
    // the request is fully described by `key` (and the topology it was made from)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, ready, attempt]);
  const reload = useCallback(() => { reloadTopology(); setAttempt((n) => n + 1); }, [reloadTopology]);
  let state: Loadable<RunMapData>;
  if (topology.status !== "ready") state = topology;
  else if (extra.key !== key || extra.status === "loading") state = { status: "loading" };
  else if (extra.status === "error") state = extra;
  else state = { status: "ready", data: { topology: topology.data, ...extra.data } };
  // the topology alone, as soon as it is loaded (device names and roles do not wait for the run's results)
  return { state, reload, topology: ready };
}
