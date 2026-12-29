import "@/App.css";
import { lazy } from "react";
import { BrowserRouter, Routes, Route } from "react-router-dom";
import AuthGate from "@/components/AuthGate";
import Layout from "@/components/Layout";
import RouteBoundary from "@/components/RouteBoundary";
import { Toaster } from "@/components/ui/sonner";

// One chunk per page: a visitor to the dashboard does not download the scan views.
const Dashboard = lazy(() => import("@/pages/Dashboard"));
const AddRepository = lazy(() => import("@/pages/AddRepository"));
const Help = lazy(() => import("@/pages/Help"));
const Images = lazy(() => import("@/pages/Images"));
const MyTokens = lazy(() => import("@/pages/MyTokens"));
const RepositoryDetail = lazy(() => import("@/pages/RepositoryDetail"));
const ScanDetail = lazy(() => import("@/pages/ScanDetail"));
const Reviews = lazy(() => import("@/pages/Reviews"));
const TestReport = lazy(() => import("@/pages/TestReport"));
const SettingsPage = lazy(() => import("@/pages/SettingsPage"));
const Triage = lazy(() => import("@/pages/Triage"));
const NotFound = lazy(() => import("@/pages/NotFound"));

function App() {
  return (
    <div className="App">
      <Toaster position="top-right" />
      <AuthGate>
        <BrowserRouter>
          <Layout>
            <RouteBoundary>
              <Routes>
                <Route path="/" element={<Dashboard />} />
                <Route path="/add-repository" element={<AddRepository />} />
                <Route path="/repository/:repoId" element={<RepositoryDetail />} />
                <Route path="/repository/:repoId/triage" element={<Triage />} />
                <Route path="/repository/:repoId/images" element={<Images />} />
                <Route path="/scan/:scanId" element={<ScanDetail />} />
                <Route path="/scan/:scanId/report" element={<TestReport />} />
                <Route path="/reviews" element={<Reviews />} />
                <Route path="/help" element={<Help />} />
                <Route path="/my-tokens" element={<MyTokens />} />
                <Route path="/settings" element={<SettingsPage />} />
                <Route path="/settings/:section" element={<SettingsPage />} />
                <Route path="*" element={<NotFound />} />
              </Routes>
            </RouteBoundary>
          </Layout>
        </BrowserRouter>
      </AuthGate>
    </div>
  );
}

export default App;
