import type { ReactNode } from "react";
import { AlertIcon, FileIcon } from "../../components/Icons";
import type { Category, Line } from "./evidence";
import { CATEGORY } from "./evidence";

/** Status: always a symbol AND a word. */
export function StatusMark({ status, projected = false }: { status: "pass" | "fail" | "unknown"; projected?: boolean }) {
  // A projected pass only assumes a service restart: it is never shown as a plain pass.
  if (status === "pass" && projected) return <span className="mark mark-warn" title="Projected: rests on an assumption (a service restart or interface restoration); pending fresh evidence"><span aria-hidden="true">◐</span>Projected pass</span>;
  const look = { pass: ["✓", "Pass"], fail: ["✕", "Fail"], unknown: ["?", "Unknown"] }[status];
  return <span className={`mark mark-${status}`}><span aria-hidden="true">{look[0]}</span>{look[1]}</span>;
}

export function CategoryPill({ category }: { category: Category }) {
  const c = CATEGORY[category];
  return <span className={`cat-pill cat-${category}`}>{c.tone === "fail" ? <AlertIcon /> : <FileIcon />}{c.label}</span>;
}

const MARK: Record<Line["marker"], { symbol: string; word: string }> = {
  fact: { symbol: "•", word: "Fact" }, fail: { symbol: "✕", word: "Failed" },
  pass: { symbol: "✓", word: "Works" }, warn: { symbol: "!", word: "Note" },
};

export function Checklist({ lines }: { lines: Line[] }) {
  if (!lines.length) return <p className="muted small">No structured evidence was recorded for this finding.</p>;
  return (
    <ul className="checklist">
      {lines.map((l, i) => (
        <li key={i} className={`check-${l.marker}`}>
          <span className="check-symbol" aria-hidden="true">{MARK[l.marker].symbol}</span>
          <span className="visually-hidden">{MARK[l.marker].word}: </span>
          <span>{l.text}</span>
        </li>
      ))}
    </ul>
  );
}

export function Chips({ codes }: { codes: string[] }) {
  return <span className="chips">{codes.map((c) => <span key={c} className="chip">{c}</span>)}</span>;
}

export function LoadError({ what, message, onRetry }: { what: string; message: string; onRetry: () => void }) {
  return <p className="inline-error" role="alert">Could not load {what}: {message}
    <button className="btn btn-small" onClick={onRetry}>Retry</button></p>;
}

export function ReadOnlyStatus({ status }: { status: string }): ReactNode {
  return <span className="status-pill" title="Finding status is read-only for now">
    <span className="status-dot" aria-hidden="true" />{status === "open" ? "Open" : status}<span className="visually-hidden"> (read-only)</span></span>;
}
