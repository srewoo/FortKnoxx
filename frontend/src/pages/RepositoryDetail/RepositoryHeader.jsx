import { Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { Activity, Clock, Search } from "lucide-react";
import { Can } from "@/lib/auth";

export default function RepositoryHeader({ navigate, repository, scanning, startScan }) {
  return (
    <div className="flex justify-between items-start">
      <div>
        <Button variant="ghost" onClick={() => navigate("/")} className="mb-4" data-testid="back-btn">
          ← Back to Dashboard
        </Button>
        <h1 className="text-4xl font-bold" data-testid="repo-detail-title">{repository.name}</h1>
        <p className="text-muted-foreground mt-2">{repository.url}</p>
      </div>
      <div className="flex gap-3">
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
