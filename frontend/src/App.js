import "@/App.css";
import { BrowserRouter, Routes, Route } from "react-router-dom";
import TriageDashboard from "@/components/TriageDashboard";
import CodeReviewView from "@/components/CodeReviewView";
import AuthGate from "@/components/AuthGate";
import Layout from "@/components/Layout";
import { Toaster } from "@/components/ui/sonner";
import Dashboard from "@/pages/Dashboard";
import AddRepository from "@/pages/AddRepository";
import Help from "@/pages/Help";
import RepositoryDetail from "@/pages/RepositoryDetail";
import ScanDetail from "@/pages/ScanDetail";
import SettingsPage from "@/pages/SettingsPage";

function App() {
  return (
    <div className="App">
      <Toaster position="top-right" />
      <AuthGate>
      <BrowserRouter>
        <Layout>
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/add-repository" element={<AddRepository />} />
            <Route path="/repository/:repoId" element={<RepositoryDetail />} />
            <Route path="/repository/:repoId/triage" element={<TriageDashboard />} />
            <Route path="/repository/:repoId/file" element={<CodeReviewView />} />
            <Route path="/scan/:scanId" element={<ScanDetail />} />
            <Route path="/help" element={<Help />} />
            <Route path="/settings" element={<SettingsPage />} />
          </Routes>
        </Layout>
      </BrowserRouter>
      </AuthGate>
    </div>
  );
}

export default App;
