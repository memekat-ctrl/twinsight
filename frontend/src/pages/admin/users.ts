/** Manage Users API (administrators only — the backend enforces it; the page is just hidden from analysts). */
import { api } from "../../api/client";

export interface ManagedUser {
  id: number; email: string; role: "admin" | "analyst"; is_active: boolean;
  has_password: boolean; google_linked: boolean; created_at: string; last_login_at: string | null;
}

export const listUsers = () => api<ManagedUser[]>("/users");
export const createUser = (email: string, initial_password: string, role: ManagedUser["role"]) =>
  api<ManagedUser>("/users", { method: "POST", json: { email, initial_password, role } });
export const updateUser = (id: number, patch: { role?: ManagedUser["role"]; is_active?: boolean }) =>
  api<ManagedUser>(`/users/${id}`, { method: "PATCH", json: patch });

/** The rules the backend enforces, mirrored so the controls can be disabled with a reason instead of failing. */
export function lockReason(user: ManagedUser, meId: number, users: ManagedUser[]): string | null {
  if (user.id === meId) return "You cannot change your own role or deactivate your own account. Ask another administrator.";
  const activeAdmins = users.filter((u) => u.role === "admin" && u.is_active).length;
  if (user.role === "admin" && user.is_active && activeAdmins <= 1) return "This is the last active administrator. Make someone else an administrator first.";
  return null;
}
