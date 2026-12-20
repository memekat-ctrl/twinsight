import "./shellSticky.css";
import "./sidebarRail.css";
import "./topbarUpload.css";
import "./topbarFit.css";
import { useEffect, useRef, useState } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate, useSearchParams } from "react-router-dom";
import { disconnectGoogle, fetchGoogleLink, googleMessage, googleStartUrl, type GoogleLink } from "../auth/google";
import { useAuth } from "../auth/AuthContext";
import { useSnapshots } from "../auth/SnapshotContext";
import { MOBILE_QUERY, useMediaQuery, useSidebarCollapsed } from "../state/sidebar";
import { UploadProvider, useUpload } from "../state/upload";
import { AlertIcon, BellIcon, BookIcon, FileUpIcon, FlaskIcon, HomeIcon, InventoryIcon, NetworkIcon, ShieldIcon, SidebarCollapseIcon, SidebarExpandIcon, SignOutIcon, SparkIcon, UsersIcon } from "./Icons";
import { Logo } from "./Logo";

export const PAGES = [
  { to: "/", label: "Overview", icon: HomeIcon },
  { to: "/network", label: "Network", icon: NetworkIcon },
  { to: "/alerts", label: "Alerts", icon: AlertIcon },
  { to: "/inventory", label: "Inventory", icon: InventoryIcon },
  { to: "/compliance", label: "Compliance", icon: ShieldIcon },
  { to: "/analyst", label: "TwinSight AI", icon: SparkIcon },
];

const NETWORK_PAGES = [
  { to: "/network", label: "Network map", icon: NetworkIcon },
  { to: "/simulation", label: "Simulation Lab", icon: FlaskIcon },
  { to: "/versions", label: "Versions", icon: InventoryIcon },
];

/** The Network group. In the expanded sidebar its pages open inline below it; on the collapsed icon rail they open in
 * a flyout beside the rail, which closes on Escape, a click elsewhere or a page change. */
export function NetworkMenu({ rail = false }: { rail?: boolean }) {
  const { pathname } = useLocation();
  const active = NETWORK_PAGES.some(({ to }) => pathname === to || pathname.startsWith(`${to}/`));
  const [expanded, setExpanded] = useState(active);
  const [flyout, setFlyout] = useState(false);
  const group = useRef<HTMLDivElement>(null);
  const toggle = useRef<HTMLButtonElement>(null);
  useEffect(() => { if (active) setExpanded(true); }, [pathname, active]);
  useEffect(() => { setFlyout(false); }, [pathname, rail]);
  useEffect(() => {
    if (!flyout) return;
    const close = (event: MouseEvent) => { if (!group.current?.contains(event.target as Node)) setFlyout(false); };
    const escape = (event: KeyboardEvent) => { if (event.key === "Escape") { setFlyout(false); toggle.current?.focus(); } };
    document.addEventListener("mousedown", close);
    document.addEventListener("keydown", escape);
    return () => { document.removeEventListener("mousedown", close); document.removeEventListener("keydown", escape); };
  }, [flyout]);
  const open = rail ? flyout : expanded;
  return <div className="nav-group" ref={group}>
    <button type="button" ref={toggle} className={`nav-link nav-group-toggle${active ? " nav-group-active" : ""}`}
      aria-expanded={open} aria-controls="network-submenu" onClick={() => (rail ? setFlyout(!flyout) : setExpanded(!expanded))}
      {...(rail ? { "aria-label": "Network", title: "Network" } : {})}>
      <NetworkIcon /><span className="nav-label">Network</span>
      <svg className="nav-chevron" width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" aria-hidden="true">
        <path d={expanded ? "m4 10 4-4 4 4" : "m6 4 4 4-4 4"} strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    </button>
    <ul id="network-submenu" className={rail ? "nav-submenu nav-flyout" : "nav-submenu"} hidden={!open} aria-label={rail ? "Network" : undefined}>
      {NETWORK_PAGES.map(({ to, label }) => <li key={to}>
        <NavLink to={to} className="nav-link nav-child"><span className="nav-label">{label}</span></NavLink>
      </li>)}
    </ul>
  </div>;
}

/** Collapses the sidebar to an icon rail and back (wide screens only). It sits beside the logo, under it on the rail. */
function SidebarToggle({ collapsed, onToggle }: { collapsed: boolean; onToggle: () => void }) {
  const name = collapsed ? "Expand sidebar" : "Collapse sidebar";
  return (
    <button type="button" className="sidebar-toggle" aria-controls="app-sidebar" aria-expanded={!collapsed}
      aria-label={name} title={name} onClick={onToggle}>
      {collapsed ? <SidebarExpandIcon /> : <SidebarCollapseIcon />}
    </button>
  );
}

/** The working twin's active version and the state of ITS analysis (latest attempt only). */
function TwinBadge() {
  const { overview, reloadOverview } = useSnapshots();
  if (overview.status === "loading") return <span className="muted" role="status">Loading alerts…</span>;
  if (overview.status === "error") {
    return (
      <span className="inline-error" role="alert">
        Alert count unavailable
        <button className="btn btn-small" onClick={reloadOverview}>Retry</button>
      </span>
    );
  }
  if (overview.status !== "ready") return null;          // no snapshot selected
  const twin = overview.data.active_version;
  if (!twin) return null;
  const text = twin.state === "updating" ? "updating" : twin.state === "verification_unavailable" ? "verification unavailable"
    : twin.state === "not_analysed" ? "not analysed" : "analysed";
  const issues = twin.issues;
  return (
    <>
      <Link to="/versions" className={`twin-badge twin-${twin.state}`} aria-label={`Twin version ${twin.number}, ${text}`}
        title={`Version ${twin.number} · ${text}`}>
        <span className={`twin-state-dot${twin.state === "updating" ? " spinner" : ""}`} aria-hidden="true" />
        <strong>Version {twin.number}</strong>
      </Link>
      {issues && (
        <Link to="/alerts?view=alerts" className="alerts-bell"
          aria-label={`${issues.open === 0 ? "No open alerts" : `${issues.open} open alert${issues.open === 1 ? "" : "s"}`}${issues.projected > 0 ? `, ${issues.projected} projected` : ""}`}
          title={`${issues.open} open alerts${issues.projected > 0 ? ` · ${issues.projected} projected` : ""} · active version`}>
          <BellIcon />
          {issues.open > 0 && <span className="alerts-bell-count" aria-hidden="true">{issues.open > 99 ? "99+" : issues.open}</span>}
        </Link>)}
    </>
  );
}

function UserMenu() {
  const { user, signOut } = useAuth();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [google, setGoogle] = useState<GoogleLink | null>(null);
  const [googleBusy, setGoogleBusy] = useState(false);
  const [searchParams, setSearchParams] = useSearchParams();
  // the callback from Google lands on /?google=linked or /?error=google_…: show it once, then clear the address bar
  const [notice, setNotice] = useState<{ text: string; ok: boolean } | null>(() => {
    if (searchParams.get("google") === "linked") return { text: "Google account connected. You can now sign in with Google.", ok: true };
    const text = googleMessage(searchParams.get("error"));
    return text ? { text, ok: false } : null;
  });
  useEffect(() => {
    if (searchParams.has("google") || searchParams.has("error")) {
      const next = new URLSearchParams(searchParams); next.delete("google"); next.delete("error");
      setSearchParams(next, { replace: true });
    }
  }, [searchParams, setSearchParams]);
  useEffect(() => {
    if (!open) return;
    let live = true;
    fetchGoogleLink().then((g) => { if (live) setGoogle(g); }).catch(() => { if (live) setGoogle(null); });
    return () => { live = false; };
  }, [open]);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const close = (event: MouseEvent) => { if (!ref.current?.contains(event.target as Node)) setOpen(false); };
    const escape = (event: KeyboardEvent) => { if (event.key === "Escape") setOpen(false); };
    document.addEventListener("mousedown", close);
    document.addEventListener("keydown", escape);
    return () => { document.removeEventListener("mousedown", close); document.removeEventListener("keydown", escape); };
  }, []);
  if (!user) return null;

  async function handleSignOut() {
    setBusy(true);
    setError(null);
    try {
      await signOut(); // on success the app returns to the sign-in page
    } catch (err) {
      setError(`Sign-out did not complete: ${err instanceof Error ? err.message : "unknown error"} ` +
               "You are still signed in. Try again.");
      setBusy(false);
    }
  }

  return (
    <div className="user-menu" ref={ref}>
      {notice && (
        <div className={notice.ok ? "google-notice ok" : "google-notice"} role="status">
          <span>{notice.text}</span>
          <button type="button" aria-label="Dismiss" onClick={() => setNotice(null)}>×</button>
        </div>
      )}
      <button className="avatar" aria-haspopup="menu" aria-expanded={open} aria-label={`Account menu for ${user.email}`}
        onClick={() => setOpen((v) => !v)}>
        {user.email.slice(0, 1).toUpperCase()}
      </button>
      {open && (
        <div className="menu" role="menu">
          <div className="menu-info">
            {user.email}
            <small>{user.role === "admin" ? "Administrator" : "Analyst"}</small>
          </div>
          {error && <p className="menu-error" role="alert">{error}</p>}
          {google?.enabled && (
            <div className="menu-section" aria-label="Connected accounts">
              <small>Connected accounts</small>
              {google.linked ? (
                <>
                  <span className="menu-linked">Google: {google.email ?? "connected"}</span>
                  {google.can_disconnect !== false && <button role="menuitem" disabled={googleBusy} onClick={async () => {
                    setGoogleBusy(true); setError(null);
                    try { await disconnectGoogle(); setGoogle({ ...google, linked: false, email: null, linked_at: null }); }
                    catch (err) { setError(`Could not disconnect Google: ${err instanceof Error ? err.message : "unknown error"}`); }
                    finally { setGoogleBusy(false); }
                  }}>{googleBusy ? "Disconnecting…" : "Disconnect Google"}</button>}
                </>
              ) : (
                // a navigation, not a fetch: the backend sends the browser to Google and back here
                <a role="menuitem" className="menu-link" href={googleStartUrl("link")}>Connect Google account</a>
              )}
            </div>
          )}
          <Link role="menuitem" className="menu-link" to="/guide" onClick={() => setOpen(false)}>
            <BookIcon /> Guide
          </Link>
          {user.role === "admin" && (
            <Link role="menuitem" className="menu-link" to="/admin/users" onClick={() => setOpen(false)}>
              <UsersIcon /> Manage Users
            </Link>
          )}
          <button role="menuitem" onClick={handleSignOut} disabled={busy}>
            <SignOutIcon /> {busy ? "Signing out…" : error ? "Try signing out again" : "Sign out"}
          </button>
        </div>
      )}
    </div>
  );
}

const snapshotLabel = (s?: { name: string; company_label?: string | null }) =>
  s ? `${s.company_label ? `${s.company_label} · ` : ""}${s.name}` : undefined;

function SnapshotPicker() {
  const { list, snapshots, selectedId, select, reloadList } = useSnapshots();
  if (list.status === "loading") return <span className="muted" role="status">Loading snapshots…</span>;
  if (list.status === "error") {
    return (
      <span className="inline-error" role="alert">
        Could not load snapshots: {list.message}
        <button className="btn btn-small" onClick={reloadList}>Retry</button>
      </span>
    );
  }
  if (snapshots.length === 0) return <span className="muted">No snapshot uploaded yet</span>;
  return (
    <>
      <label className="visually-hidden" htmlFor="snapshot">Snapshot</label>
      {/* the full name stays in the tooltip when a narrow header cuts it short */}
      <select id="snapshot" className="snapshot-select" value={selectedId ?? ""} title={snapshotLabel(snapshots.find((s) => s.id === selectedId))}
        onChange={(e) => select(Number(e.target.value))}>
        {snapshots.map((s) => (
          <option key={s.id} value={s.id}>{snapshotLabel(s)}</option>
        ))}
      </select>
    </>
  );
}

/** Upload a package from any page once a snapshot exists (the empty Overview has its own big button instead). It opens
 *  the same .zip picker and runs the same upload and check; the progress strip and the result appear on the Overview,
 *  which is opened if another page is showing. A label on wide screens, the icon alone on narrow ones. */
function HeaderUpload() {
  const { snapshots } = useSnapshots();
  const { busy, chooseAndUpload } = useUpload();
  const picker = useRef<HTMLInputElement>(null);
  const navigate = useNavigate();
  const { pathname } = useLocation();
  if (snapshots.length === 0) return null;
  const name = busy ? "Uploading and checking…" : "Upload a network package";
  return (
    <>
      <button type="button" className="btn topbar-upload" onClick={() => picker.current?.click()} disabled={busy}
        aria-label={name} title={busy ? name : "Upload a network package (.zip)"}>
        <FileUpIcon /><span className="topbar-upload-label">{busy ? "Uploading…" : "Upload"}</span>
      </button>
      <input ref={picker} type="file" accept=".zip,application/zip" className="visually-hidden topbar-upload-input"
        tabIndex={-1} aria-hidden="true" aria-label="Choose network package" onChange={(e) => {
          const chosen = e.target.files?.[0];
          e.target.value = "";                      // choosing the same file again still counts
          if (!chosen) return;
          if (pathname !== "/") navigate("/");
          chooseAndUpload(chosen);
        }} />
    </>
  );
}

function TopBar() {
  return (
    <header className="topbar">
      <SnapshotPicker />
      <HeaderUpload />
      <span className="topbar-spacer" />
      <TwinBadge />
      <UserMenu />
    </header>
  );
}

export function AppShell() {
  const frame = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const root = frame.current;
    if (!root) return;
    const topbar = root.querySelector<HTMLElement>(".topbar")!;
    const sidebar = root.querySelector<HTMLElement>(".sidebar")!;
    const measure = () => {
      root.style.setProperty("--topbar-height", `${topbar.getBoundingClientRect().height}px`);
      root.style.setProperty("--nav-height", `${sidebar.getBoundingClientRect().height}px`);
    };
    measure();
    const observer = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(measure);
    observer?.observe(topbar); observer?.observe(sidebar);
    window.addEventListener("resize", measure);
    return () => { observer?.disconnect(); window.removeEventListener("resize", measure); };
  }, []);
  const [collapsed, setCollapsed] = useSidebarCollapsed(useAuth().user?.id);
  const mobile = useMediaQuery(MOBILE_QUERY);
  const rail = collapsed && !mobile;            // the phone layout is never collapsed
  const named = (label: string) => (rail ? { "aria-label": label, title: label } : {});
  return (
    <div className={rail ? "shell sidebar-collapsed" : "shell"} ref={frame}>
      <aside className="sidebar" id="app-sidebar">
        <div className="sidebar-head">
          <Logo size={30} />
          {!mobile && <SidebarToggle collapsed={collapsed} onToggle={() => setCollapsed(!collapsed)} />}
        </div>
        <nav aria-label="Main">
          <ul>
            {PAGES.map(({ to, label, icon: PageIcon }) => (
              <li key={to}>
                {to === "/network" ? <NetworkMenu rail={rail} />
                  : <NavLink to={to} end={to === "/"} className="nav-link" {...named(label)}><PageIcon /><span className="nav-label">{label}</span></NavLink>}
              </li>
            ))}
          </ul>
        </nav>
      </aside>
      <UploadProvider>
        <div className="main">
          <TopBar />
          <main><Outlet /></main>
        </div>
      </UploadProvider>
    </div>
  );
}
