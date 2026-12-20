/** One loading indicator for every page: a spinner and animated dots, announced once, still under reduced motion. */
export function Busy({ text, className = "" }: { text: string; className?: string }) {
  return (
    <p className={`busy muted small ${className}`.trim()} role="status">
      <span className="spinner" aria-hidden="true" /> {text}<span className="busy-dots" aria-hidden="true"><i>.</i><i>.</i><i>.</i></span>
    </p>
  );
}
