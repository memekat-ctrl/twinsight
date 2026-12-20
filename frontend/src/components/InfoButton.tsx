import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";

/** A small accessible info button: one CSS circle with a plain "i". Its popover is rendered into document.body (so no
 * table or card container can clip it), positioned from the button and clamped inside the visible viewport. Text wraps
 * normally. Closes with Escape (focus returns to the button) or a click elsewhere. */
export function InfoButton({ label, title, children }: { label: string; title: string; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  const btn = useRef<HTMLButtonElement>(null);
  const pop = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ top: number; left: number } | null>(null);
  useLayoutEffect(() => {
    if (!open) return;
    const place = () => {
      const b = btn.current!.getBoundingClientRect();
      const w = Math.min(340, window.innerWidth - 16);
      const h = pop.current?.offsetHeight ?? 0;
      const left = Math.min(Math.max(8, b.right - w), window.innerWidth - w - 8);
      const below = b.bottom + 6;
      const top = below + h > window.innerHeight - 8 && b.top - h - 6 > 8 ? b.top - h - 6 : below;
      setPos({ top, left });
    };
    place();
    window.addEventListener("scroll", place, true); window.addEventListener("resize", place);
    return () => { window.removeEventListener("scroll", place, true); window.removeEventListener("resize", place); };
  }, [open]);
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") { e.stopPropagation(); setOpen(false); btn.current?.focus(); } };
    const onDown = (e: MouseEvent) => {
      const t = e.target as Node;
      if (!btn.current?.contains(t) && !pop.current?.contains(t)) setOpen(false);
    };
    document.addEventListener("keydown", onKey, true); document.addEventListener("mousedown", onDown);
    return () => { document.removeEventListener("keydown", onKey, true); document.removeEventListener("mousedown", onDown); };
  }, [open]);
  return (
    <>
      <button type="button" ref={btn} className="info-btn" aria-label={label} aria-expanded={open} onClick={() => setOpen((o) => !o)}>i</button>
      {open && createPortal(
        <div ref={pop} className="info-pop" role="dialog" aria-label={title}
          style={{ top: pos?.top ?? -9999, left: pos?.left ?? -9999, width: Math.min(340, window.innerWidth - 16) }}>
          {children}
        </div>, document.body)}
    </>
  );
}
