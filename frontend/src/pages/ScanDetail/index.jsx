import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { FileText } from "lucide-react";
import GateVerdict from "@/components/gate/GateVerdict";
import { LoadingState } from "@/components/states/PageState";
import { Button } from "@/components/ui/button";
import { Can } from "@/lib/auth";
import { scanKindName } from "@/lib/scanType";
import CrossFileCoverage from "./CrossFileCoverage";
import ExportMenu from "./ExportMenu";
import LoadProblem from "./LoadProblem";
import RunNotes from "./RunNotes";
import ScanStatusBanner from "./ScanStatusBanner";
import ScanSummaryCards from "./ScanSummaryCards";
import { pickTab, tabsFor } from "./scanTabs";
import NotificationsLine from "./tickets/NotificationsLine";
import { TicketsProvider } from "./tickets/ScanTickets";
import useScanDetail from "./useScanDetail";

const ScanDetail = () => {
  const { scanId } = useParams();
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const detail = useScanDetail(scanId);
  const { complianceIssues, fetchScanData, loadError, loading, missing, qualityIssues, scan } = detail;

  if (loading) return <LoadingState label="Loading the scan" />;

  const tabs = tabsFor(scan);
  const open = pickTab(tabs, params.get("tab"));
  return (
    <div className="space-y-8">
      <div>
        <Button variant="ghost" onClick={() => navigate(-1)} className="mb-4" data-testid="back-to-repo-btn">
          ← Back
        </Button>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="text-4xl font-bold" data-testid="scan-detail-title">Scan Results</h1>
            <p className="text-muted-foreground mt-2">{scan ? `${scanKindName(scan)}: what was found and how the checks ran` : "Detailed vulnerability analysis"}</p>
          </div>
          {scan && !loadError && (
            <div className="flex flex-wrap items-start gap-2">
              <Can permission="report:view">
                <Button asChild variant="outline" data-testid="scan-report-link">
                  <Link to={`/scan/${scan.id}/report`}><FileText className="mr-2 h-4 w-4" />Test report</Link>
                </Button>
              </Can>
              <ExportMenu scan={scan} />
            </div>
          )}
        </div>
      </div>

      <LoadProblem error={loadError} missing={missing} onRetry={() => fetchScanData()} />

      {!loadError && (
        <>
          <ScanStatusBanner scan={scan} />

          {scan && <GateVerdict key={`${scan.status}-${detail.version}`} scan={scan} />}

          {/* Live and agent scans say this, and more, in their Run tab. */}
          {!tabs.some((tab) => tab.id === "run") && <RunNotes scanId={scanId} />}

          <CrossFileCoverage scan={scan} />

          <ScanSummaryCards complianceIssues={complianceIssues} qualityIssues={qualityIssues} scan={scan} />

          {tabs.length > 1 && (
            <div role="tablist" aria-label="Views of this scan" className="flex flex-wrap gap-1 border-b" data-testid="scan-tabs">
              {tabs.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={tab.id === open.id}
                  className={`min-h-8 px-4 py-2 text-sm font-medium border-b-2 -mb-px ${tab.id === open.id ? "border-primary" : "border-transparent text-muted-foreground hover:text-foreground"}`}
                  onClick={() => setParams(tab.id === tabs[0].id ? {} : { tab: tab.id }, { replace: true })}
                  data-testid={`scan-tab-${tab.id}`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          )}

          {scan && <NotificationsLine scanId={scan.id} />}

          <TicketsProvider scanId={scan?.id}>
            <open.Component detail={detail} scan={scan} scanId={scanId} />
          </TicketsProvider>
        </>
      )}
    </div>
  );
};

export default ScanDetail;
