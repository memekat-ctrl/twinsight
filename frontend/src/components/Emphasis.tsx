import { Fragment, type ReactNode } from "react";
import { plainText } from "../plain";

/** The labels TwinSight's AI answers are asked to use, plus Finding detail's two section names. */
const LABELS = ["Deciding evidence", "Candidate change", "Suggested next step", "What happened", "Verification", "Result", "Limits", "Review"];

const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Plain text with the important parts in bold: the answer labels, requirement IDs (REQ-05, SVC-01, IF-02) and the
 * device/service names passed in, which come from the selected package and run (never a fixed list). Numbered points
 * ("1. … 2. …") start on their own line. Text is rendered as text, never as HTML. */
export function Emphasis({ text: raw, names = [] }: { text: string; names?: string[] }): ReactNode {
  const text = plainText(raw);   // presentation only: the stored text is unchanged
  const known = [...new Set(names.filter((n) => n && n.trim().length > 1))].sort((a, b) => b.length - a.length);
  const parts = [
    `(?:\\d+[.)]\\s*)?(?:${LABELS.map(escape).join("|")}):`,
    "\\b(?:REQ|SVC|IF)-\\d+\\b",
    ...(known.length ? [`(?<![\\w-])(?:${known.map(escape).join("|")})(?![\\w-])`] : []),
  ];
  const rx = new RegExp(`(${parts.join("|")})`, "g");
  // A numbered label in the middle of a line starts a new line ("… 2. Deciding evidence: …").
  const lines = text.replace(/\s+(?=\d+[.)]\s*(?:Result|Deciding evidence|Limits|Review|Candidate change|Verification):)/g, "\n").split("\n");
  return (
    <>{lines.map((line, i) => (
      <Fragment key={i}>
        {i > 0 && <br />}
        {line.split(rx).map((piece, k) => (k % 2 ? <strong key={k}>{piece}</strong> : <Fragment key={k}>{piece}</Fragment>))}
      </Fragment>))}</>
  );
}
