import { useEffect, useState } from "react";
import axios from "axios";
import { toast } from "sonner";
import { API } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";
import { PROVIDER_DEFAULTS, PROVIDER_MODELS, readStoredModel } from "./constants";
import { exportToCSV as exportCsvFile, exportToJSON as exportJsonFile } from "./exportIssues";
import { filterIssues } from "./filterIssues";

export default function useScanDetail(scanId) {
  const [scan, setScan] = useState(null);
  const [vulnerabilities, setVulnerabilities] = useState([]);
  const [filteredVulns, setFilteredVulns] = useState([]);
  const [qualityIssues, setQualityIssues] = useState([]);
  const [complianceIssues, setComplianceIssues] = useState([]);
  const [activeTab, setActiveTab] = useState("security");
  const [loading, setLoading] = useState(true);
  const [selectedVuln, setSelectedVuln] = useState(null);
  const [aiRecommendation, setAiRecommendation] = useState("");
  const [loadingAI, setLoadingAI] = useState(false);
  const [selectedProvider, setSelectedProvider] = useState(() => {
    return localStorage.getItem("selectedProvider") || "anthropic";
  });
  const [selectedModel, setSelectedModel] = useState(readStoredModel);
  const [filterSeverity, setFilterSeverity] = useState(() => {
    return localStorage.getItem("filterSeverity") || "all";
  });
  const [filterOwasp, setFilterOwasp] = useState(() => {
    return localStorage.getItem("filterOwasp") || "all";
  });
  const [filterScanner, setFilterScanner] = useState(() => {
    const saved = localStorage.getItem("filterScanner");
    return saved ? JSON.parse(saved) : [];
  });

  useEffect(() => {
    fetchScanData();
  }, [scanId]);

  useEffect(() => {
    applyFilters();
  }, [vulnerabilities, qualityIssues, complianceIssues, filterSeverity, filterOwasp, filterScanner]);

  // Keep the model valid for the selected provider (see constants.js).
  useEffect(() => {
    localStorage.setItem("selectedProvider", selectedProvider);
    const allowed = PROVIDER_MODELS[selectedProvider] || [];
    if (!allowed.includes(selectedModel)) {
      setSelectedModel(PROVIDER_DEFAULTS[selectedProvider]);
    }
  }, [selectedProvider]);

  useEffect(() => {
    localStorage.setItem("selectedModel", selectedModel);
  }, [selectedModel]);

  useEffect(() => {
    localStorage.setItem("filterSeverity", filterSeverity);
  }, [filterSeverity]);

  useEffect(() => {
    localStorage.setItem("filterOwasp", filterOwasp);
  }, [filterOwasp]);

  useEffect(() => {
    localStorage.setItem("filterScanner", JSON.stringify(filterScanner));
  }, [filterScanner]);

  const fetchScanData = async () => {
    try {
      const [scanRes, vulnsRes, qualityRes, complianceRes] = await Promise.all([
        axios.get(`${API}/scans/detail/${scanId}`),
        axios.get(`${API}/vulnerabilities/${scanId}`),
        axios.get(`${API}/quality/${scanId}`).catch(() => ({ data: [] })),
        axios.get(`${API}/compliance/${scanId}`).catch(() => ({ data: [] }))
      ]);
      setScan(scanRes.data);
      setVulnerabilities(vulnsRes.data);
      setFilteredVulns(vulnsRes.data);
      setQualityIssues(qualityRes.data || []);
      setComplianceIssues(complianceRes.data || []);
    } catch (error) {
      console.error("Failed to fetch scan data:", error);
      toast.error(`Failed to fetch scan data: ${getErrorMessage(error)}`);
    } finally {
      setLoading(false);
    }
  };

  const applyFilters = () => {
    setFilteredVulns(filterIssues({
      vulnerabilities,
      qualityIssues,
      complianceIssues,
      filterSeverity,
      filterOwasp,
      filterScanner
    }));
  };

  const getAIRecommendation = async (vuln) => {
    setSelectedVuln(vuln);
    setLoadingAI(true);
    setAiRecommendation("");

    try {
      const response = await axios.post(`${API}/ai/fix-recommendation`, {
        vulnerability_id: vuln.id,
        provider: selectedProvider,
        model: selectedModel
      });
      setAiRecommendation(response.data.recommendation);
      toast.success("AI recommendation generated!");
    } catch (error) {
      console.error("Failed to generate AI recommendation:", error);
      toast.error(`Failed to generate AI recommendation: ${getErrorMessage(error)}`);
    } finally {
      setLoadingAI(false);
    }
  };

  const exportToCSV = () => exportCsvFile({ filteredVulns, scanId });

  const exportToJSON = () =>
    exportJsonFile({ filteredVulns, scanId, filterSeverity, filterOwasp, filterScanner });

  return {
    aiRecommendation,
    exportToCSV,
    exportToJSON,
    filterOwasp,
    filterScanner,
    filterSeverity,
    filteredVulns,
    getAIRecommendation,
    loading,
    loadingAI,
    qualityIssues,
    scan,
    selectedModel,
    selectedProvider,
    selectedVuln,
    setFilterOwasp,
    setFilterScanner,
    setFilterSeverity,
    setSelectedModel,
    setSelectedProvider,
  };
}
