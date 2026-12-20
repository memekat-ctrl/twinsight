// Only a conversation pointer is kept in this tab. Messages remain in the authenticated backend.
export interface ConversationPointer { conversation_id: string; run_id: number }

export function readConversation(key: string): ConversationPointer | null {
  try {
    const value = JSON.parse(sessionStorage.getItem(key) ?? "null");
    return value && /^[0-9a-f-]{36}$/i.test(value.conversation_id) && Number.isInteger(value.run_id)
      ? value : null;
  } catch { return null; }
}

export function rememberConversation(key: string, value: ConversationPointer | null) {
  try {
    if (value) sessionStorage.setItem(key, JSON.stringify(value));
    else sessionStorage.removeItem(key);
  } catch { /* Storage may be disabled; the current conversation still works. */ }
}
