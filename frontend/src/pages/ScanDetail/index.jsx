import { useNavigate, useParams } from "react-router-dom";
import ReviewFindingsPanel from "@/components/ReviewFindingsPanel";
import { Button } from "@/components/ui/button";
import FilterBar from "./FilterBar";
import IssuesCard from "./IssuesCard";
import LoadProblem from "./LoadProblem";
import ScanSummaryCards from "./ScanSummaryCards";
import ScannerResultsCard from "./ScannerResultsCard";
import useScanDetail from "./useScanDetail";

const ScanDetail = () => {
  const { scanId } = useParams();
  const navigate = useNavigate();
  const {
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
    totalIssues,
    version,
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

      <LoadProblem error={loadError} missing={missing} onRetry={() => fetchScanData()} />

      {!loadError && (
        <>
          <ScanSummaryCards complianceIssues={complianceIssues} qualityIssues={qualityIssues} scan={scan} />

          <ScannerResultsCard filterScanner={filterScanner} scan={scan} setFilterScanner={setFilterScanner} />

          <ReviewFindingsPanel scanId={scanId} version={version} onDecided={refresh} />

          <IssuesCard
            aiRecommendation={aiRecommendation}
            filterBar={
              <FilterBar
                counts={filterCounts}
                exportToCSV={exportToCSV}
                exportToJSON={exportToJSON}
                filterOwasp={filterOwasp}
                filterSeverity={filterSeverity}
                filterType={filterType}
                setFilterOwasp={setFilterOwasp}
                setFilterSeverity={setFilterSeverity}
                setFilterType={setFilterType}
              />
            }
            clearFilters={clearFilters}
            filteredVulns={filteredVulns}
            getAIRecommendation={getAIRecommendation}
            onDecided={refresh}
            loadingAI={loadingAI}
            selectedModel={selectedModel}
            selectedProvider={selectedProvider}
            selectedVuln={selectedVuln}
            setSelectedModel={setSelectedModel}
            setSelectedProvider={setSelectedProvider}
            totalIssues={totalIssues}
          />
        </>
      )}
    </div>
  );
};

export default ScanDetail;
