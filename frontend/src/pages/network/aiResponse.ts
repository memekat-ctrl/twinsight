/** Split the AI's two labelled sections without supplying any generated content ourselves. */
export function splitAIResponse(text: string): { explanation: string; remediation: string | null } {
  const marker = /(?:\*\*|#{1,6}\s*)?(?:suggested\s+)?remediation(?:\*\*)?\s*:?\s*(?:\*\*)?/i.exec(text);
  if (!marker) return { explanation: text.trim(), remediation: null };
  const explanation = text.slice(0, marker.index).replace(/^\s*(?:\*\*|#{1,6}\s*)?(?:explanation|what happened)(?:\*\*)?\s*:?\s*(?:\*\*)?/i, "").trim();
  const remediation = text.slice(marker.index + marker[0].length).trim();
  return { explanation: explanation || text.trim(), remediation: remediation || null };
}
