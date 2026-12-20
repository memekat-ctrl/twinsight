import { useCallback, useEffect, useState } from "react";
import { api } from "../../api/client";
import type { Loadable } from "../home/hooks";

/** GET a path; null = nothing to load. Answers for a previous path are discarded (no mixed snapshots/runs). */
export function useLoad<T>(path: string | null) {
  const [state, setState] = useState<Loadable<T> & { path: string | null }>({ status: "loading", path: null });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    if (path === null) return;
    let current = true;
    const controller = new AbortController();
    setState((prev) => (prev.path === path && prev.status === "ready" ? prev : { status: "loading", path }));
    api<T>(path, { signal: controller.signal })
      .then((data) => { if (current) setState({ status: "ready", data, path }); })
      .catch((err: Error) => { if (current) setState({ status: "error", message: err.message, path }); });
    return () => { current = false; controller.abort(); };
  }, [path, attempt]);
  const reload = useCallback(() => setAttempt((n) => n + 1), []);
  const visible: Loadable<T> = state.path === path ? state : { status: "loading" };
  return { state: visible, reload };
}
