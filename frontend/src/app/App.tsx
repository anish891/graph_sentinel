import { MutationCache, QueryCache, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { lazy } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";

import { Spinner } from "../components/ui";
import { AuthProvider, useAuth } from "../hooks/useAuth";
import { ApiError } from "../lib/api";
import { LoginPage } from "../pages/LoginPage";
import { Layout } from "./Layout";

// Each page is its own chunk; Layout shows a spinner while one loads.
const AlertsPage = lazy(() => import("../pages/AlertsPage").then((p) => ({ default: p.AlertsPage })));
const ApprovalsPage = lazy(() => import("../pages/ApprovalsPage").then((p) => ({ default: p.ApprovalsPage })));
const AuditPage = lazy(() => import("../pages/AuditPage").then((p) => ({ default: p.AuditPage })));
const DashboardPage = lazy(() => import("../pages/DashboardPage").then((p) => ({ default: p.DashboardPage })));
const GraphExplorerPage = lazy(() => import("../pages/GraphExplorerPage").then((p) => ({ default: p.GraphExplorerPage })));
const HistoryPage = lazy(() => import("../pages/HistoryPage").then((p) => ({ default: p.HistoryPage })));
const InvestigationPage = lazy(() => import("../pages/InvestigationPage").then((p) => ({ default: p.InvestigationPage })));
const NewInvestigationPage = lazy(() => import("../pages/InvestigationPage").then((p) => ({ default: p.NewInvestigationPage })));
const SettingsPage = lazy(() => import("../pages/SettingsPage").then((p) => ({ default: p.SettingsPage })));

export function makeQueryClient() {
  // An expired session can surface on any request: drop the principal so the login page is shown.
  const onError = (err: unknown) => {
    if (err instanceof ApiError && err.status === 401) client.setQueryData(["me"], null);
  };
  const client: QueryClient = new QueryClient({
    queryCache: new QueryCache({ onError }),
    mutationCache: new MutationCache({ onError }),
    defaultOptions: {
      queries: {
        staleTime: 5_000,
        refetchOnWindowFocus: false,
        // Never retry client errors (401/403/404/422); retry transient failures twice.
        retry: (count, err) => !(err instanceof ApiError && err.status < 500) && count < 2,
      },
    },
  });
  return client;
}

function Gate() {
  const { me, loading } = useAuth();
  if (loading) return <Spinner label="Checking session" />;
  if (!me) return <LoginPage />;
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<DashboardPage />} />
        <Route path="alerts" element={<AlertsPage />} />
        <Route path="investigate" element={<NewInvestigationPage />} />
        <Route path="investigations" element={<HistoryPage />} />
        <Route path="investigations/:id" element={<InvestigationPage />} />
        <Route path="approvals" element={<ApprovalsPage />} />
        <Route path="graph" element={<GraphExplorerPage />} />
        <Route path="audit" element={<AuditPage />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}

export function App({ client = makeQueryClient() }: { client?: QueryClient }) {
  return (
    <QueryClientProvider client={client}>
      <BrowserRouter>
        <AuthProvider>
          <Gate />
        </AuthProvider>
      </BrowserRouter>
    </QueryClientProvider>
  );
}
