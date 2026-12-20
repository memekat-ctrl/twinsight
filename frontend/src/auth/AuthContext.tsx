import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { api, ApiError, setUnauthorizedHandler } from "../api/client";
import type { User } from "../api/types";
import { startPageSession } from "../state/pageMemory";

interface AuthState {
  user: User | null;
  checking: boolean;
  signIn: (email: string, password: string) => Promise<void>;
  signOut: () => Promise<void>;
}

const AuthContext = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [checking, setChecking] = useState(true);

  useEffect(() => {
    api<User>("/auth/me").then(setUser).catch(() => setUser(null)).finally(() => setChecking(false));
    // an expired session returns to the login page, and what its pages remembered ends with it
    setUnauthorizedHandler(() => { startPageSession(); setUser(null); });
    return () => setUnauthorizedHandler(null);
  }, []);

  const signIn = useCallback(async (email: string, password: string) => {
    const next = await api<User>("/auth/login", { method: "POST", json: { email, password } });
    startPageSession(); // a new sign-in session never starts with what an earlier one remembered
    setUser(next);
  }, []);

  /** Signs out only when the backend confirms it. If the request fails, the server session may still be
   * valid, so the app stays signed in and the error is thrown for the caller to show (and retry). */
  const signOut = useCallback(async () => {
    try {
      await api("/auth/logout", { method: "POST" });
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        startPageSession();
        setUser(null); // the session had already ended: the user is signed out either way
        return;
      }
      throw err;
    }
    startPageSession();
    setUser(null);
  }, []);

  return <AuthContext.Provider value={{ user, checking, signIn, signOut }}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const value = useContext(AuthContext);
  if (!value) throw new Error("useAuth must be used inside AuthProvider");
  return value;
}
