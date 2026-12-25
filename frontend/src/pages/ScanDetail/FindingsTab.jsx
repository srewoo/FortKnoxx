import { useEffect } from "react";
import FilterBar from "./FilterBar";
import IssuesCard from "./IssuesCard";
import ScannerResultsCard from "./ScannerResultsCard";
import LeftOutLine from "./hidden/LeftOutLine";

/** The findings of a scan: per-scanner counts, a pointer to what was left out, and the filtered list. */
export default function FindingsTab({ detail }) {
  const d = detail;
  // The gate links here with #what-ran; the page renders too late for the browser's own jump.
  useEffect(() => {
    if (window.location.hash === "#what-ran") document.getElementById("what-ran")?.scrollIntoView();
  }, []);
  return (
    <div className="space-y-8">
      <div id="what-ran" className="scroll-mt-32">
        <ScannerResultsCard filterScanner={d.filterScanner} scan={d.scan} setFilterScanner={d.setFilterScanner} />
      </div>

      <LeftOutLine scan={d.scan} />

      <IssuesCard
        scanStatus={d.scan?.status}
        aiRecommendation={d.aiRecommendation}
        filterBar={
          <FilterBar
            counts={d.filterCounts}
            exportToCSV={d.exportToCSV}
            exportToJSON={d.exportToJSON}
            filterOwasp={d.filterOwasp}
            filterSeverity={d.filterSeverity}
            filterType={d.filterType}
            setFilterOwasp={d.setFilterOwasp}
            setFilterSeverity={d.setFilterSeverity}
            setFilterType={d.setFilterType}
          />
        }
        clearFilters={d.clearFilters}
        filteredVulns={d.filteredVulns}
        getAIRecommendation={d.getAIRecommendation}
        onDecided={d.refresh}
        loadingAI={d.loadingAI}
        selectedModel={d.selectedModel}
        selectedProvider={d.selectedProvider}
        selectedVuln={d.selectedVuln}
        setSelectedModel={d.setSelectedModel}
        setSelectedProvider={d.setSelectedProvider}
        totalIssues={d.totalIssues}
      />
    </div>
  );
}
