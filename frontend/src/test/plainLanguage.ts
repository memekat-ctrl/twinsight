/** Words a normal user must not see (mentor requirement). The evidence stays underneath: stored data, tooltips,
 * exports. Backend messages that still contain engine names are reworded in the backend patch. */
export const FORBIDDEN_ON_SCREEN = /\b(?:batfish|qwen|groq|tokens?|synthetic|fixture)\b|AI GENERATED|AI-generated|\b(?:DENIED_(?:IN|OUT)|NO_ROUTE|NEIGHBOR_UNREACHABLE|NULL_ROUTED|EXITS_NETWORK|INSUFFICIENT_INFO|DELIVERED_TO_SUBNET)\b/i;

/** Everything a normal user reads. The one labelled engineers' section (the stored raw evidence, folded, marked
 * `data-technical`) is the stored record itself and is left out of this check. */
export function visibleText(): string {
  const clone = document.body.cloneNode(true) as HTMLElement;
  clone.querySelectorAll("[data-technical]").forEach((el) => el.remove());
  return (clone.textContent ?? "").replace(/\s+/g, " ");
}
