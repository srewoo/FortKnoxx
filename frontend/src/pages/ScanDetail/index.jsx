import { useNavigate, useParams } from "react-router-dom";
import ReviewFindingsPanel from "@/components/ReviewFindingsPanel";
import { Button } from "@/components/ui/button";
import FilterBar from "./FilterBar";
import IssuesCard from "./IssuesCard";
import ScanSummaryCards from "./ScanSummaryCards";
import ScannerResultsCard from "./ScannerResultsCard";
import useScanDetail from "./useScanDetail";

const ScanDetail = () => {
  const { scanId } = useParams();
  const navigate = useNavigate();
  const {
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
  } = useScanDetail(scanId);

  if (loading) {
    return <div className="flex items-center justify-center h-screen">Loading...</div>;
  }

  return (
    <div className="space-y-8">
      <div>
        <Button variant="ghost" onClick={() => navigate(-1)} className="mb-4" data-testid="back-to-repo-btn">
          ← Back
        </Button>
        <h1 className="text-4xl font-bold" data-testid="scan-detail-title">Scan Results</h1>
        <p className="text-muted-foreground mt-2">Detailed vulnerability analysis</p>
      </div>

      <ScanSummaryCards qualityIssues={qualityIssues} scan={scan} />

      <ScannerResultsCard filterScanner={filterScanner} scan={scan} setFilterScanner={setFilterScanner} />

      <FilterBar
        exportToCSV={exportToCSV}
        exportToJSON={exportToJSON}
        filterOwasp={filterOwasp}
        filterSeverity={filterSeverity}
        setFilterOwasp={setFilterOwasp}
        setFilterSeverity={setFilterSeverity}
      />

      <ReviewFindingsPanel scanId={scanId} />

      <IssuesCard
        aiRecommendation={aiRecommendation}
        filteredVulns={filteredVulns}
        getAIRecommendation={getAIRecommendation}
        loadingAI={loadingAI}
        selectedModel={selectedModel}
        selectedProvider={selectedProvider}
        selectedVuln={selectedVuln}
        setSelectedModel={setSelectedModel}
        setSelectedProvider={setSelectedProvider}
      />
    </div>
  );
};

export default ScanDetail;
