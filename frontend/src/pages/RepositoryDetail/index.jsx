import { useEffect, useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { API } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";
import axios from "axios";
import { toast } from "sonner";
import LiveTestingTab from "./LiveTesting";
import PullRequestsTab from "./PullRequestsTab";
import RepositoryHeader from "./RepositoryHeader";
import RepositoryStats from "./RepositoryStats";
import ScanHistoryTab from "./ScanHistoryTab";
import ScanProgressBanner from "./ScanProgressBanner";
import SecurityAnalysisTab from "./SecurityAnalysisTab";

const RepositoryDetail = () => {
  const { repoId } = useParams();
  const [repository, setRepository] = useState(null);
  const [scans, setScans] = useState([]);
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);
  const navigate = useNavigate();

  useEffect(() => {
    fetchRepositoryData();
  }, [repoId]);

  useEffect(() => {
    if (repository?.scan_status === "scanning") {
      const interval = setInterval(() => {
        fetchRepositoryData();
      }, 5000);
      return () => clearInterval(interval);
    }
  }, [repository?.scan_status]);

  const fetchRepositoryData = async () => {
    try {
      const [repoRes, scansRes, statsRes] = await Promise.all([
        axios.get(`${API}/repositories/${repoId}`),
        axios.get(`${API}/scans/${repoId}`),
        axios.get(`${API}/stats/${repoId}`).catch(() => ({ data: null }))
      ]);
      setRepository(repoRes.data);
      setScans(scansRes.data);
      setStats(statsRes.data);

      // Reset scanning state when scan is no longer in progress
      if (repoRes.data.scan_status !== "scanning") {
        setScanning(false);
      }
    } catch (error) {
      console.error("Failed to fetch repository data:", error);
      toast.error(`Failed to fetch repository data: ${getErrorMessage(error)}`);
    } finally {
      setLoading(false);
    }
  };

  const startScan = async () => {
    setScanning(true);
    try {
      await axios.post(`${API}/scans/${repoId}`);
      toast.success("Scan started successfully!");
      // Don't set scanning to false here - let it be controlled by scan_status from backend
      setTimeout(fetchRepositoryData, 2000);
    } catch (error) {
      console.error("Failed to start scan:", error);
      toast.error(`Failed to start scan: ${getErrorMessage(error)}`);
      // Only set scanning to false if the scan failed to start
      setScanning(false);
    }
  };

  const deleteScan = async (e, scanId) => {
    e.stopPropagation();
    if (!window.confirm("Are you sure you want to delete this scan? This will also delete all associated vulnerabilities.")) {
      return;
    }
    try {
      await axios.delete(`${API}/scans/${scanId}`);
      toast.success("Scan deleted successfully!");
      fetchRepositoryData();
    } catch (error) {
      console.error("Failed to delete scan:", error);
      toast.error(`Failed to delete scan: ${getErrorMessage(error)}`);
    }
  };

  const getSeverityColor = (severity) => {
    switch (severity?.toLowerCase()) {
      case "critical": return "destructive";
      case "high": return "destructive";
      case "medium": return "default";
      case "low": return "secondary";
      default: return "outline";
    }
  };

  if (loading) {
    return <div className="flex items-center justify-center h-screen">Loading...</div>;
  }

  return (
    <div className="space-y-8">
      <RepositoryHeader
        navigate={navigate}
        repository={repository}
        scanning={scanning}
        startScan={startScan}
      />

      <ScanProgressBanner repository={repository} />

      <RepositoryStats stats={stats} />

      <Tabs defaultValue="scans" className="w-full">
        <TabsList className="grid w-full grid-cols-2 h-auto md:grid-cols-4">
          <TabsTrigger value="scans" data-testid="scans-tab">Scan History</TabsTrigger>
          <TabsTrigger value="pull-requests" data-testid="pull-requests-tab">
            {repository.provider === "gitlab" ? "Merge Requests" : "Pull Requests"}
          </TabsTrigger>
          <TabsTrigger value="live-testing" data-testid="live-testing-tab">Live Testing</TabsTrigger>
          <TabsTrigger value="analysis" data-testid="analysis-tab">Security Analysis</TabsTrigger>
        </TabsList>

        <ScanHistoryTab deleteScan={deleteScan} navigate={navigate} scans={scans} />

        <PullRequestsTab provider={repository.provider} repoId={repoId} />

        <LiveTestingTab repoId={repoId} />

        <SecurityAnalysisTab stats={stats} />
      </Tabs>
    </div>
  );
};

export default RepositoryDetail;
