import { useState } from "react";
import Markdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";
import { Link, NavLink } from "react-router-dom";
import { useAuth } from "../../auth/AuthContext";
import packageGuide from "../../guide/TwinSight_Package_Guide.md?raw";
import packageGuideUrl from "../../guide/TwinSight_Package_Guide.md?url";
import userGuide from "../../guide/TwinSight_User_Guide.md?raw";
import userGuideUrl from "../../guide/TwinSight_User_Guide.md?url";
import "./guide.css";

/** The in-app guides. The Markdown files are the content and are rendered as React elements: raw HTML in them is
 * shown as text, never inserted, so the page needs no inline script and no dangerouslySetInnerHTML (the CSP stays
 * script-src 'self'). The same page is used signed out (public shell) and signed in (inside AppShell). */

export type GuideKind = "user" | "package";

interface Guide { source: string; url: string; file: string; label: string; to: string; copySection?: string }
const GUIDES: Record<GuideKind, Guide> = {
  user: { source: userGuide, url: userGuideUrl, file: "TwinSight_User_Guide.md", label: "User guide", to: "/guide" },
  // the code block in this section is the prompt for the reader's own AI assistant: it gets a Copy button
  package: { source: packageGuide, url: packageGuideUrl, file: "TwinSight_Package_Guide.md", label: "Package guide",
             to: "/guide/package", copySection: "7." },
};

/** Heading text as the reader sees it: inline Markdown marks removed. */
const plainHeading = (text: string) => text.replace(/[`*_]/g, "").trim();
export const headingId = (text: string) =>
  `guide-${plainHeading(text).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "")}`;

interface Section { title: string; id: string; line: number }

/** The H2 sections with their 1-based source lines; lines inside fenced code blocks are not headings. */
export function sectionsOf(source: string): Section[] {
  const sections: Section[] = [];
  let fenced = false;
  source.split("\n").forEach((raw, index) => {
    const line = raw.trimEnd();
    if (/^(```|~~~)/.test(line)) fenced = !fenced;
    const match = !fenced && /^## (.+)$/.exec(line);
    if (match) sections.push({ title: plainHeading(match[1]), id: headingId(match[1]), line: index + 1 });
  });
  return sections;
}

/** The plain text of a rendered node (heading ids come from what the reader sees). */
function textOf(node: unknown): string {
  if (!node || typeof node !== "object") return "";
  const n = node as { type?: string; value?: string; children?: unknown[] };
  if (n.type === "text") return n.value ?? "";
  return (n.children ?? []).map(textOf).join("");
}

function CopyButton({ text }: { text: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setState("copied");
    } catch {
      setState("failed");
    }
  }
  return (
    <div className="guide-copy">
      <button type="button" className="btn btn-small" onClick={copy}>Copy prompt</button>
      <span role="status" className="muted">
        {state === "copied" ? "Prompt copied." : state === "failed" ? "Copy did not work here; select the text instead." : ""}
      </span>
    </div>
  );
}

function components(source: string, copyRange: [number, number] | null): Components {
  const lines = source.split("\n");
  return {
    h2: ({ node, children }) => <h2 id={headingId(textOf(node))}>{children}</h2>,
    a: ({ href, children }) => {
      const external = !!href && /^https?:\/\//.test(href);
      return external ? <a href={href} target="_blank" rel="noreferrer">{children}</a> : <a href={href}>{children}</a>;
    },
    table: ({ children }) => <div className="table-wrap"><table className="data-table">{children}</table></div>,
    pre: ({ node, children }) => {
      const start = node?.position?.start.line ?? 0;
      const end = node?.position?.end.line ?? 0;
      const copyable = copyRange !== null && start > copyRange[0] && start < copyRange[1];
      // the exact text between the fences, as written in the guide
      const text = copyable ? lines.slice(start, end - 1).join("\n") : "";
      return <div className="guide-code">{copyable && <CopyButton text={text} />}<pre>{children}</pre></div>;
    },
  };
}

export function GuidePage({ guide }: { guide: GuideKind }) {
  const { source, url, file, copySection } = GUIDES[guide];
  const signedIn = useAuth().user !== null;   // signed out, the public header's "Back to sign in" is the way back
  const sections = sectionsOf(source);
  const target = copySection ? sections.findIndex((s) => s.title.startsWith(copySection)) : -1;
  const copyRange: [number, number] | null = target < 0 ? null
    : [sections[target].line, sections[target + 1]?.line ?? Number.MAX_SAFE_INTEGER];
  return (
    <div className="page guide-page">
      <div className="guide-bar">
        {signedIn && <Link to="/" className="guide-back-link"><span aria-hidden="true">←</span> Back</Link>}
        <div className="guide-bar-row">
          <nav className="guide-switch" aria-label="Guides">
            {(Object.keys(GUIDES) as GuideKind[]).map((key) => (
              <NavLink key={key} to={GUIDES[key].to} end className="guide-switch-link">{GUIDES[key].label}</NavLink>
            ))}
          </nav>
          <div className="guide-actions">
            <a className="btn btn-small" href={url} download={file}>Download (.md)</a>
            <button type="button" className="btn btn-small" onClick={() => window.print()}>Print / save as PDF</button>
          </div>
        </div>
      </div>
      <div className="guide-layout">
        {sections.length > 0 && (
          <nav className="guide-toc panel" aria-label="Contents">
            <h2 className="guide-toc-title">Contents</h2>
            <ol>
              {sections.map((s) => <li key={s.id}><a href={`#${s.id}`}>{s.title}</a></li>)}
            </ol>
          </nav>
        )}
        <article className="guide-doc panel">
          <Markdown remarkPlugins={[remarkGfm]} components={components(source, copyRange)}>{source}</Markdown>
        </article>
      </div>
    </div>
  );
}
