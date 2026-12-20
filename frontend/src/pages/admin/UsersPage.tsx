/** Manage Users: list, add a password account, change role, deactivate / reactivate. Administrators only. */
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { ApiError } from "../../api/client";
import { useAuth } from "../../auth/AuthContext";
import { AlertIcon } from "../../components/Icons";
import { InfoButton } from "../../components/InfoButton";
import { formatTime } from "../home/format";
import { createUser, listUsers, lockReason, updateUser, type ManagedUser } from "./users";
import "./users.css";

type Role = ManagedUser["role"];
const ROLE_LABEL: Record<Role, string> = { admin: "Administrator", analyst: "Analyst" };

export function UsersPage() {
  const { user: me } = useAuth();
  const [users, setUsers] = useState<ManagedUser[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: "ok" | "error"; text: string } | null>(null);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [confirmId, setConfirmId] = useState<number | null>(null);

  const load = useCallback(() => {
    setLoadError(null);
    listUsers().then(setUsers).catch((err: Error) => setLoadError(err.message));
  }, []);
  useEffect(load, [load]);

  const replace = (row: ManagedUser) => setUsers((prev) => prev ? prev.map((u) => (u.id === row.id ? row : u)) : prev);
  const fail = (err: unknown) => setNotice({ kind: "error", text: err instanceof ApiError ? err.message : "The request failed." });

  async function changeRole(u: ManagedUser, role: Role) {
    if (role === u.role) return;
    setBusyId(u.id); setNotice(null);
    try { replace(await updateUser(u.id, { role })); setNotice({ kind: "ok", text: `${u.email} is now an ${ROLE_LABEL[role]}.` }); }
    catch (err) { fail(err); }
    finally { setBusyId(null); }
  }

  async function setActive(u: ManagedUser, active: boolean) {
    setBusyId(u.id); setNotice(null); setConfirmId(null);
    try {
      replace(await updateUser(u.id, { is_active: active }));
      setNotice({ kind: "ok", text: active ? `${u.email} can sign in again.` : `${u.email} is deactivated. Their open sessions were signed out.` });
    } catch (err) { fail(err); }
    finally { setBusyId(null); }
  }

  return (
    <div className="page users-page">
      <div className="page-head">
        <h1>Manage Users</h1>
      </div>

      {notice && (
        <div className={`notice${notice.kind === "ok" ? " notice-ok" : ""}`} role={notice.kind === "ok" ? "status" : "alert"}>
          {notice.kind === "error" && <AlertIcon />}<span>{notice.text}</span>
        </div>
      )}

      <div className="users-layout">
        <section className="panel" aria-labelledby="users-title">
          <h2 id="users-title">Users</h2>
          {loadError && <p className="inline-error" role="alert">Could not load users: {loadError} <button className="btn btn-small" onClick={load}>Retry</button></p>}
          {users === null && !loadError && <p className="muted" role="status">Loading users…</p>}
          {users && (
            <div className="table-wrap">
              <table className="data-table users-table">
                {/* Fixed layout: the header cells carry the column widths (users.css), so no row state can move a column. */}
                <thead><tr><th>Email</th><th className="users-col-role">Role</th><th className="users-col-status">Status</th>
                  <th className="users-col-signin">Sign-in</th><th className="users-col-when users-when">Last sign-in</th>
                  <th className="users-col-actions"><span className="visually-hidden">Actions</span></th></tr></thead>
                <tbody>
                  {users.map((u) => {
                    const lock = me ? lockReason(u, me.id, users) : null;
                    const busy = busyId === u.id;
                    const confirming = u.is_active && confirmId === u.id;
                    return (
                      <tr key={u.id} className={u.is_active ? undefined : "users-row-inactive"} aria-busy={busy}>
                        <td>{u.email}{me && u.id === me.id && <span className="muted small"> (you)</span>}</td>
                        <td>
                          <select className="select users-role" aria-label={`Role for ${u.email}`} value={u.role} disabled={!!lock || busy || !u.is_active}
                                  title={lock ?? (!u.is_active ? "Reactivate the account to change its role." : undefined)}
                                  onChange={(e) => void changeRole(u, e.target.value as Role)}>
                            <option value="analyst">Analyst</option><option value="admin">Administrator</option>
                          </select>
                        </td>
                        <td><span className={`badge ${u.is_active ? "badge-pass" : "badge-unknown"}`}>{u.is_active ? "Active" : "Deactivated"}</span></td>
                        {/* The confirmation needs more room than the Actions column has. It takes the row's last three
                            cells and may wrap there; it never widens a column (that used to crush the Email column). */}
                        {confirming ? (
                          <td className="users-actions users-confirm-cell" colSpan={3}>
                            <span className="users-confirm">
                              <span className="small">Sign out and block {u.email}?</span>
                              <button className="btn btn-small btn-primary" disabled={busy} onClick={() => void setActive(u, false)}>Deactivate</button>
                              <button className="btn btn-small" onClick={() => setConfirmId(null)}>Keep</button>
                            </span>
                          </td>
                        ) : (<>
                          <td className="muted small">{[u.has_password && "Password", u.google_linked && "Google"].filter(Boolean).join(" · ") || "—"}</td>
                          <td className="muted small users-when">{u.last_login_at ? formatTime(u.last_login_at) : "Never"}</td>
                          <td className="users-actions">
                            {u.is_active
                              ? <button className="btn btn-small" disabled={!!lock || busy} title={lock ?? undefined} onClick={() => setConfirmId(u.id)}>Deactivate</button>
                              : <button className="btn btn-small" disabled={busy} onClick={() => void setActive(u, true)}>Reactivate</button>}
                          </td>
                        </>)}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <AddUser onAdded={(row) => { setUsers((prev) => (prev ? [...prev, row] : [row])); setNotice({ kind: "ok", text: `${row.email} was added as an ${ROLE_LABEL[row.role]}. Give them the initial password in person; it keeps working after their first sign-in.` }); }} />
      </div>
    </div>
  );
}

function AddUser({ onAdded }: { onAdded: (row: ManagedUser) => void }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<Role>("analyst");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true); setError(null);
    try {
      onAdded(await createUser(email, password, role));
      setEmail(""); setPassword(""); setRole("analyst");
    } catch (err) { setError(err instanceof ApiError ? err.message : "The request failed."); }
    finally { setBusy(false); }
  }

  return (
    <section className="panel users-add" aria-labelledby="add-user-title">
      <div className="users-add-title">
        <h2 id="add-user-title">Add user</h2>
        <InfoButton label="About adding users" title="About adding users">
          <dl>
            <dt>Sign-in</dt>
            <dd>Users sign in with their initial password. They can then connect Google from the account menu.</dd>
            <dt>Snapshot access</dt>
            <dd>Administrators see every snapshot on this instance. Analysts see only their own uploads.</dd>
          </dl>
        </InfoButton>
      </div>
      <form className="users-form" onSubmit={submit}>
        <div className="field"><label htmlFor="nu-email">Email</label>
          <input id="nu-email" className="input" type="email" autoComplete="off" required value={email} onChange={(e) => setEmail(e.target.value)} /></div>
        <div className="field"><label htmlFor="nu-password">Initial password</label>
          <input id="nu-password" className="input" type="password" autoComplete="new-password" required minLength={12} value={password} onChange={(e) => setPassword(e.target.value)} /></div>
        <div className="field"><label htmlFor="nu-role">Role</label>
          <select id="nu-role" className="select" value={role} onChange={(e) => setRole(e.target.value as Role)}>
            <option value="analyst">Analyst</option><option value="admin">Administrator</option>
          </select></div>
        {error && <div className="notice login-notice" role="alert"><AlertIcon /><span>{error}</span></div>}
        <button className="btn btn-primary" type="submit" disabled={busy || !email || !password}>{busy ? "Adding…" : "Add user"}</button>
      </form>
    </section>
  );
}
