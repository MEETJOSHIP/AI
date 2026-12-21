import React, { lazy } from "react";
import { BrowserRouter, Routes, Route, Navigate, useLocation } from "react-router-dom";
import { AuthProvider } from "./contexts/AuthContext";
import { useAuth } from "./contexts/auth-context";
import ProtectedRoute from "./components/ProtectedRoute";
import Layout from "./components/Layout";
import { LoadingState } from "./components/ui";
import Login from "./pages/Login";
import Register from "./pages/Register";

// Pages load on demand so the login screen stays light (Recharts is large)
const Dashboard = lazy(() => import("./pages/Dashboard"));
const Incidents = lazy(() => import("./pages/Incidents"));
const Soc = lazy(() => import("./pages/Soc"));
const Noc = lazy(() => import("./pages/Noc"));
const CloudOps = lazy(() => import("./pages/CloudOps"));
const DevSecOps = lazy(() => import("./pages/DevSecOps"));
const Copilot = lazy(() => import("./pages/Copilot"));
const DigitalTwin = lazy(() => import("./pages/DigitalTwin"));
const Analytics = lazy(() => import("./pages/Analytics"));
const Reports = lazy(() => import("./pages/Reports"));
const Simulator = lazy(() => import("./pages/Simulator"));
const AdminUsers = lazy(() => import("./pages/AdminUsers"));
const AuditLog = lazy(() => import("./pages/AuditLog"));

/**
 * Login / register pages are pointless once signed in. Send the user to the page
 * they originally asked for (set by ProtectedRoute), or the dashboard.
 */
function GuestOnly({ children }) {
  const { status } = useAuth();
  const location = useLocation();
  if (status === "checking") return <LoadingState label="Checking session..." />;
  if (status !== "authenticated") return children;
  const from = location.state?.from;
  const target = from ? `${from.pathname}${from.search ?? ""}${from.hash ?? ""}` : "/";
  return <Navigate to={target} replace />;
}

/** Pages limited to some roles (the backend enforces this too). */
function RolesOnly({ roles, children }) {
  const { user } = useAuth();
  if (!user) return <LoadingState />;
  return roles.includes(user.role) ? children : <Navigate to="/" replace />;
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<GuestOnly><Login /></GuestOnly>} />
          <Route path="/register" element={<GuestOnly><Register /></GuestOnly>} />
          <Route
            element={
              <ProtectedRoute>
                <Layout />
              </ProtectedRoute>
            }
          >
            <Route index element={<Dashboard />} />
            <Route path="incidents" element={<Incidents />} />
            <Route path="soc" element={<Soc />} />
            <Route path="noc" element={<Noc />} />
            <Route path="cloud" element={<CloudOps />} />
            <Route path="devsecops" element={<DevSecOps />} />
            <Route path="copilot" element={<Copilot />} />
            <Route path="twin" element={<DigitalTwin />} />
            <Route path="analytics" element={<Analytics />} />
            <Route path="reports" element={<Reports />} />
            <Route path="simulator" element={<Simulator />} />
            <Route path="admin/users" element={<RolesOnly roles={["admin"]}><AdminUsers /></RolesOnly>} />
            <Route path="audit" element={<RolesOnly roles={["admin", "manager"]}><AuditLog /></RolesOnly>} />
          </Route>
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
