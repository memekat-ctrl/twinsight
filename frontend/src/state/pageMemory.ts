import { useCallback, useEffect, useState, type Dispatch, type SetStateAction } from "react";

/** Page state kept for this browser session, so leaving a page and coming back restores it. Every key includes
 * the page, the snapshot and the run, so state is never carried over to another snapshot or run. Nothing is
 * written to storage: a reload starts fresh.
 *
 * Isolation rules (tested in pageMemory.test.tsx):
 * - When the key changes on a mounted page (another run or snapshot, or the run finishing loading), the value is
 *   read from THAT key's memory; the previous key's value is never carried over or written under the new key.
 * - A setter belongs to the key it was created for. A late call (for example an old request finishing after a
 *   switch) updates only that key's memory and never the value now on screen.
 * - Remembered state belongs to ONE sign-in session. Every sign-in, sign-out and session expiry starts a new, empty
 *   store (startPageSession). A page keeps the store of the session it was opened in for its whole life, so anything
 *   it writes later (for example a request that finishes after the next person has signed in) goes to that old
 *   store, which no page of the new session can read. The keys carry no user, so this is what keeps one account's
 *   path results and AI answers out of the next account's session, also when the same user signs back in. */
let memory = new Map<string, unknown>();

/** A sign-in session begins or ends: pages opened from now on share a new, empty store. */
export function startPageSession(): void { memory = new Map(); }

export function clearPageMemory(): void { memory.clear(); }

export function useRemembered<T>(key: string, initial: T): [T, Dispatch<SetStateAction<T>>] {
  const [store] = useState(() => memory);          // the store of the session this page was opened in
  const read = (k: string): T => (store.has(k) ? (store.get(k) as T) : initial);
  const [state, setState] = useState<{ key: string; value: T }>(() => ({ key, value: read(key) }));

  // The key changed while mounted: show THIS key's remembered value (React allows this update during render).
  const current = state.key === key ? state : { key, value: read(key) };
  if (current !== state) setState(current);

  useEffect(() => { store.set(current.key, current.value); }, [store, current.key, current.value]);

  const set = useCallback<Dispatch<SetStateAction<T>>>((next) => {
    setState((prev) => {
      const base = prev.key === key ? prev.value : read(key);
      const value = typeof next === "function" ? (next as (p: T) => T)(base) : next;
      if (prev.key !== key) {        // a late write for a key we have left: keep it for that key only
        store.set(key, value);
        return prev;
      }
      return { key, value };
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  return [current.value, set];
}
