/** Picking and uploading a network package, shared by the Overview's welcome (no snapshots yet) and the top bar's
 *  Upload control (once a snapshot exists). One instance lives in the app shell, so the progress strip, the busy
 *  state and the result message on the Overview are the same whichever control started the upload. */
import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { useLocation } from "react-router-dom";
import { api, ApiError } from "../api/client";
import type { SnapshotDetail } from "../api/types";
import { useSnapshots } from "../auth/SnapshotContext";

/** `beforeFirstRun` marks a message that describes one stage only: the named snapshot before its first analysis run
 *  ("…you can now run the analysis."). The Overview shows it only while that is still true. */
export type UploadMessageState = { tone: "error" | "ok"; text: string; beforeFirstRun?: number } | null;

export function useUploadForm() {
  const { select, reloadList } = useSnapshots();
  const input = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<UploadMessageState>(null);
  const { pathname } = useLocation();

  // The result belongs to the Overview: leaving it clears the message and any chosen file, as before (the page
  // used to own this state). A message that arrives while elsewhere waits on the Overview until it is left again.
  useEffect(() => { if (pathname !== "/") { setMessage(null); setFile(null); } }, [pathname]);

  /** A chosen file, checked for .zip; returns it when it can be uploaded. */
  function choose(chosen: File | undefined | null): File | null {
    setMessage(null);
    if (!chosen) return null;
    if (!chosen.name.toLowerCase().endsWith(".zip")) {
      setFile(null);
      setMessage({ tone: "error", text: "Choose a .zip network package." });
      return null;
    }
    setFile(chosen);
    return chosen;
  }

  async function upload(chosen: File | null = file) {
    if (!chosen) return;
    setBusy(true);
    setMessage(null);
    const form = new FormData();
    form.append("file", chosen);
    try {
      const snapshot = await api<SnapshotDetail>("/snapshots", { method: "POST", body: form });
      select(snapshot.id);
      reloadList();
      setMessage(snapshot.status === "blocked"
        ? { tone: "ok", text: `Uploaded ${chosen.name}, but the package check found critical issues (see below).` }
        : { tone: "ok", text: `Uploaded ${chosen.name}. The package check passed; you can now run the analysis.`,
            beforeFirstRun: snapshot.id });
      setFile(null);
      if (input.current) input.current.value = "";
    } catch (err) {
      setMessage({ tone: "error", text: err instanceof ApiError ? `Upload refused: ${err.message}` : "Upload failed." });
    } finally {
      setBusy(false);
    }
  }

  /** The top bar's picker: the file dialog is the confirmation, so a valid choice is uploaded straight away. */
  function chooseAndUpload(chosen: File | undefined | null) {
    const valid = choose(chosen);
    if (valid) void upload(valid);
  }

  return { input, file, busy, message, choose, upload, chooseAndUpload };
}

export type UploadForm = ReturnType<typeof useUploadForm>;
const UploadContext = createContext<UploadForm | null>(null);

export function UploadProvider({ children }: { children: ReactNode }) {
  return <UploadContext.Provider value={useUploadForm()}>{children}</UploadContext.Provider>;
}

export function useUpload(): UploadForm {
  const value = useContext(UploadContext);
  if (!value) throw new Error("useUpload must be used inside UploadProvider");
  return value;
}
