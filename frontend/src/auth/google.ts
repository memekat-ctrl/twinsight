/** Sign in with Google: the backend owns the whole OAuth flow. The browser only navigates to /api/auth/google/start
 *  (a full-page redirect to Google, never a fetch) and comes back to the app with ?google=linked or ?error=google_…
 *  Messages are written here so the login page and the account menu say the same thing. */
import { api } from "../api/client";

export interface GoogleConfig { enabled: boolean; redirect_uri: string | null; auto_create?: boolean }
export interface GoogleLink { enabled: boolean; linked: boolean; email: string | null; linked_at: string | null; can_disconnect?: boolean }

export const googleStartUrl = (mode: "login" | "link") => `/api/auth/google/start?mode=${mode}`;
export const fetchGoogleConfig = () => api<GoogleConfig>("/auth/google/config");
export const fetchGoogleLink = () => api<GoogleLink>("/auth/google/link");
export const disconnectGoogle = () => api<void>("/auth/google/link", { method: "DELETE" });

export const GOOGLE_MESSAGES: Record<string, string> = {
  google_not_linked: "This TwinSight account is unavailable.",
  google_no_account: "No TwinSight account is connected to that Google account. Ask your administrator for an account, sign in with its password once, then connect Google from the account menu.",
  google_email_in_use: "This email already has a TwinSight account. Sign in with your TwinSight password, then connect Google from the account menu.",
  google_state: "The Google sign-in could not be verified (the link was reused, expired or not started here). Start again.",
  google_browser: "Finish Google sign-in in the same browser where you started it. Start again.",
  google_denied: "Google sign-in was cancelled.",
  google_token: "Google returned an identity TwinSight could not verify. Start again; if it repeats, tell the administrator.",
  google_exchange: "TwinSight could not reach Google to finish signing in. Try again in a moment.",
  google_unverified: "Google reports that this email address is not verified, so it cannot be used to sign in.",
  google_locked: "This TwinSight account is temporarily locked after failed sign-ins. Try again later.",
  google_already_linked: "A different Google account is already connected to this TwinSight account. Disconnect it first.",
  google_linked_elsewhere: "That Google account is already connected to another TwinSight account.",
};

export function googleMessage(code: string | null): string | null {
  return code ? GOOGLE_MESSAGES[code] ?? null : null;
}
