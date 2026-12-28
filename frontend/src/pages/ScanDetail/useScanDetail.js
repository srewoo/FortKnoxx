import { useEffect, useState } from "react";
import axios from "axios";
import { toast } from "sonner";
import { API } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";
import { PROVIDER_DEFAULTS, PROVIDER_MODELS, readStoredModel } from "./constants";
import { exportToCSV as exportCsvFile, exportToJSON as exportJsonFile } from "./exportIssues";
import { countBy, filterIssues, issueType } from "./filterIssues";
import loadScan from "./loadScan";

export default function useScanDetail(scanId) {
  const [scan, setScan] = useState(null);
  const [vulnerabilities, setVulnerabilities] = useState([]);
  const [filteredVulns, setFilteredVulns] = useState([]);
  const [qualityIssues, setQualityIssues] = useState([]);
  const [complianceIssues, setComplianceIssues] = useState([]);
  const [activeTab, setActiveTab] = useState("security");
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [missing, setMissing] = useState([]);
  const [version, setVersion] = useState(0);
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
  const [filterType, setFilterType] = useState(() => {
    return localStorage.getItem("filterType") || "all";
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
  }, [vulnerabilities, qualityIssues, complianceIssues, filterSeverity, filterType, filterOwasp, filterScanner]);

  // Keep the model valid for the selected provider (see constants.js).
  useEffect(() => {
    localStorage.setItem("selectedProvider", selectedProvider);
    const allowed = PROVIDER_MODELS[selectedProvider] || [];
    if (!allowed.includes(selectedModel)) {
      // The custom endpoint has no list: the server uses their saved model.
      setSelectedModel(PROVIDER_DEFAULTS[selectedProvider] || "");
    }
  }, [selectedProvider]);

  useEffect(() => {
    localStorage.setItem("selectedModel", selectedModel);
  }, [selectedModel]);

  useEffect(() => {
    localStorage.setItem("filterSeverity", filterSeverity);
  }, [filterSeverity]);

  useEffect(() => {
    localStorage.setItem("filterType", filterType);
  }, [filterType]);

  useEffect(() => {
    localStorage.setItem("filterOwasp", filterOwasp);
  }, [filterOwasp]);

  useEffect(() => {
    localStorage.setItem("filterScanner", JSON.stringify(filterScanner));
  }, [filterScanner]);

  // After a decision: reload in place, without replacing the page by "Loading...".
  const refresh = async () => {
    await fetchScanData({ quiet: true });
    setVersion((v) => v + 1);
  };

  const fetchScanData = async ({ quiet = false } = {}) => {
    if (!quiet) setLoading(true);
    setLoadError("");
    try {
      const data = await loadScan(scanId);
      setScan(data.scan);
      setVulnerabilities(data.vulnerabilities);
      setFilteredVulns(data.vulnerabilities);
      setQualityIssues(data.quality);
      setComplianceIssues(data.compliance);
      setMissing(data.missing);
    } catch (error) {
      console.error("Failed to fetch scan data:", error);
      setLoadError(getErrorMessage(error));
    } finally {
      setLoading(false);
    }
  };

  const filterInput = {
    vulnerabilities, qualityIssues, complianceIssues, filterSeverity, filterType, filterOwasp, filterScanner
  };
  const applyFilters = () => setFilteredVulns(filterIssues(filterInput));

  // Each menu counts what the other filters leave, so a number is what choosing it will show.
  const filterCounts = {
    severity: countBy(filterIssues({ ...filterInput, filterSeverity: "all" }), (v) => v.severity),
    type: countBy(filterIssues({ ...filterInput, filterType: "all" }), issueType),
  };

  const clearFilters = () => {
    setFilterSeverity("all");
    setFilterType("all");
    setFilterOwasp("all");
    setFilterScanner([]);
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
    exportJsonFile({ filteredVulns, scanId, filterSeverity, filterType, filterOwasp, filterScanner });

  return {
    aiRecommendation,
    clearFilters,
    complianceIssues,
    exportToCSV,
    exportToJSON,
    fetchScanData,
    filterCounts,
    filterOwasp,
    filterScanner,
    filterSeverity,
    filterType,
    filteredVulns,
    getAIRecommendation,
    loadError,
    loading,
    loadingAI,
    missing,
    qualityIssues,
    refresh,
    scan,
    selectedModel,
    selectedProvider,
    selectedVuln,
    setFilterOwasp,
    setFilterScanner,
    setFilterSeverity,
    setFilterType,
    setSelectedModel,
    setSelectedProvider,
    totalIssues: vulnerabilities.length + qualityIssues.length + complianceIssues.length,
    vulnerabilities,
    version,
  };
}
