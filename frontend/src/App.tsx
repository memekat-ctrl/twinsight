import { lazy, Suspense, type ReactNode } from "react";
import { Navigate, Outlet, Route, Routes, useLocation } from "react-router-dom";
import { useAuth } from "./auth/AuthContext";
import { SnapshotProvider } from "./auth/SnapshotContext";
import { AppShell } from "./components/AppShell";
import { LoginPage } from "./pages/LoginPage";
import { UsersPage } from "./pages/admin/UsersPage";
import { AlertsPage } from "./pages/alerts/AlertsPage";
import { FindingDetailPage } from "./pages/alerts/FindingDetailPage";
import { AnalystPage } from "./pages/analyst/AnalystPage";
import { VersionsPage } from "./pages/versions/VersionsPage";
import { HomePage } from "./pages/home/HomePage";
import { CompliancePage } from "./pages/compliance/CompliancePage";
import { InventoryPage } from "./pages/inventory/InventoryPage";
import { PublicGuideShell } from "./pages/guide/PublicGuideShell";

// Loaded on demand: only the Network page needs the map library.
const NetworkPage = lazy(() => import("./pages/network/NetworkPage").then((m) => ({ default: m.NetworkPage })));
const SimulationPage = lazy(() => import("./pages/simulation/SimulationPage").then((m) => ({ default: m.SimulationPage })));
// Only the guides need the Markdown renderer.
const GuidePage = lazy(() => import("./pages/guide/GuidePage").then((m) => ({ default: m.GuidePage })));
const pageLoading = <p className="page muted" role="status">Loading…</p>;

/** Admin-only routes: analysts are sent home. The backend refuses them anyway; this just avoids a page full of 403s. */
function RequireAdmin({ children }: { children: ReactNode }) {
  const { user } = useAuth();
  return user?.role === "admin" ? <>{children}</> : <Navigate to="/" replace />;
}

function RequireSignIn() {
  const { user, checking } = useAuth();
  const location = useLocation();
  if (checking) return <p className="page muted" role="status">Checking your session…</p>;
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  return <SnapshotProvider><AppShell /></SnapshotProvider>;
}

/** The guides are readable signed out (public shell) and signed in (inside AppShell, sidebar visible). */
function GuideLayout() {
  const { user, checking } = useAuth();
  if (checking) return <p className="page muted" role="status">Checking your session…</p>;
  if (!user) return <PublicGuideShell><Outlet /></PublicGuideShell>;
  return <SnapshotProvider><AppShell /></SnapshotProvider>;   // AppShell's Outlet shows the guide
}

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/guide" element={<GuideLayout />}>
        <Route index element={<Suspense fallback={pageLoading}><GuidePage guide="user" /></Suspense>} />
        <Route path="package" element={<Suspense fallback={pageLoading}><GuidePage guide="package" /></Suspense>} />
      </Route>
      <Route element={<RequireSignIn />}>
        <Route index element={<HomePage />} />
        <Route path="network" element={<Suspense fallback={pageLoading}><NetworkPage /></Suspense>} />
        <Route path="alerts" element={<AlertsPage />} />
        <Route path="alerts/:findingId" element={<FindingDetailPage />} />
        <Route path="simulation" element={<Suspense fallback={pageLoading}><SimulationPage /></Suspense>} />
        <Route path="inventory" element={<InventoryPage />} />
        <Route path="compliance" element={<CompliancePage />} />
        <Route path="analyst" element={<AnalystPage />} />
        <Route path="versions" element={<VersionsPage />} />
        <Route path="admin/users" element={<RequireAdmin><UsersPage /></RequireAdmin>} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}
