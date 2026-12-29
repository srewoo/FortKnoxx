import { Link } from "react-router-dom";
import GateVerdict from "@/components/gate/GateVerdict";
import { gateScan } from "@/components/gate/gateScan";
import { Button } from "@/components/ui/button";
import { Activity, Clock, Container, Search } from "lucide-react";
import { Can } from "@/lib/auth";

const startedAt = (scan) => {
  const date = new Date(scan.started_at ?? scan.created_at ?? "");
  return Number.isNaN(date.getTime()) ? "date not recorded" : date.toLocaleString();
};

/** `scans` is the repository's code scans, newest first; undefined while they could not be read. */
export default function RepositoryHeader({ navigate, repository, scanning, scans, startScan }) {
  const { scan: latest, newerRunning } = Array.isArray(scans) ? gateScan(scans) : { scan: undefined, newerRunning: false };
  return (
    <div className="flex flex-col items-start gap-4 md:flex-row md:justify-between">
      <div className="min-w-0 max-w-full">
        <Button variant="ghost" onClick={() => navigate("/")} className="mb-4" data-testid="back-btn">
          ← Back to Dashboard
        </Button>
        <h1 className="break-words text-4xl font-bold" data-testid="repo-detail-title">{repository.name}</h1>
        <p className="mt-2 break-words text-muted-foreground">{repository.url}</p>
        {latest !== undefined && (
          <div className="mt-3" data-testid="repo-gate">
            <GateVerdict
              key={`${latest?.id ?? "none"}-${latest?.status ?? ""}`}
              compact
              linkToScan
              newerRunning={newerRunning}
              scan={latest}
              scanLabel={latest ? `Release gate of the latest ${newerRunning ? "finished " : ""}code scan, started ${startedAt(latest)}` : undefined}
            />
          </div>
        )}
      </div>
      <div className="flex shrink-0 flex-wrap gap-3 md:justify-end">
        <Can permission="scan:start">
          <Button onClick={startScan} disabled={scanning || repository.scan_status === "scanning"} size="lg" data-testid="start-scan-btn">
            {scanning || repository.scan_status === "scanning" ? (
              <>
                <Clock className="mr-2 h-5 w-5 animate-spin" />
                Scanning...
              </>
            ) : (
              <>
                <Search className="mr-2 h-5 w-5" />
                Start Scan
              </>
            )}
          </Button>
        </Can>
        <Link to={`/repository/${repository.repo_id || repository.id}/images`}>
          <Button size="lg" variant="outline" data-testid="images-btn">
            <Container className="mr-2 h-5 w-5" />
            Images
          </Button>
        </Link>
        <Link to={`/repository/${repository.repo_id || repository.id}/triage`}>
          <Button size="lg" variant="outline" data-testid="triage-btn">
            <Activity className="mr-2 h-5 w-5" />
            Triage
          </Button>
        </Link>
      </div>
    </div>
  );
}
