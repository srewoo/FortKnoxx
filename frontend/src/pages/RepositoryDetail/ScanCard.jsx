import { Badge } from "@/components/ui/badge";
import { scoreTone } from "@/lib/score";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Activity, Clock, Trash2 } from "lucide-react";
import { Can } from "@/lib/auth";
import { hasHealthCards, scanKindName } from "@/lib/scanType";

/** A number the server did not send is "Not recorded", never 0. */
const Count = ({ className = "", value }) =>
  typeof value === "number"
    ? <div className={`text-2xl font-bold tabular-nums ${className}`}>{value}</div>
    : <div className="text-sm text-muted-foreground">Not recorded</div>;

export default function ScanCard({ deleteScan, navigate, scan }) {
  return (
    <Card className="cursor-pointer hover:border-primary transition-colors" onClick={() => navigate(`/scan/${scan.id}`)} data-testid={`scan-card-${scan.id}`}>
      <CardContent className="pt-6">
        <div className="flex items-center justify-between">
          <div className="flex-1">
            <div className="flex items-center gap-3 mb-2">
              <Activity className="h-5 w-5" />
              <span className="font-semibold">{scanKindName(scan)} {scan.id.slice(0, 8)}</span>
              <Badge variant={scan.status === "completed" ? "default" : ["running", "queued", "normalizing"].includes(scan.status) ? "outline" : "secondary"} data-testid={`scan-status-${scan.id}`}>
                {["running", "queued", "normalizing"].includes(scan.status) && <Clock className="h-3 w-3 mr-1 animate-spin" />}
                {scan.status}
              </Badge>
            </div>
            {scan.completed_at && (
              <div className="text-sm text-muted-foreground mb-3">
                <Clock className="h-3 w-3 inline mr-1" />
                Completed: {new Date(scan.completed_at).toLocaleString('en-US', {
                  month: 'short',
                  day: 'numeric',
                  year: 'numeric',
                  hour: '2-digit',
                  minute: '2-digit'
                })}
              </div>
            )}
            {!scan.completed_at && scan.started_at && (
              <div className="text-sm text-muted-foreground mb-3">
                <Clock className="h-3 w-3 inline mr-1" />
                Started: {new Date(scan.started_at).toLocaleString('en-US', {
                  month: 'short',
                  day: 'numeric',
                  year: 'numeric',
                  hour: '2-digit',
                  minute: '2-digit'
                })}
              </div>
            )}
            {scan.error_message && <p className="text-sm text-destructive" data-testid={`scan-error-${scan.id}`}>{scan.error_message}</p>}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mt-4">
              <div>
                <div className="text-sm text-muted-foreground">Total Issues</div>
                <Count value={scan.vulnerabilities_count} />
              </div>
              <div>
                <div className="text-sm text-muted-foreground">Critical</div>
                <Count className="text-red-500" value={scan.critical_count} />
              </div>
              <div>
                <div className="text-sm text-muted-foreground">High</div>
                <Count className="text-orange-500" value={scan.high_count} />
              </div>
              {hasHealthCards(scan) && (
              <div data-testid={`scan-score-${scan.id}`}>
                <div className="text-sm text-muted-foreground">Score</div>
                {scan.security_score === null || scan.security_score === undefined ? (
                  <div className="text-sm text-muted-foreground">Not recorded</div>
                ) : (
                  <div className={`text-2xl font-bold tabular-nums ${scoreTone(scan.security_score).text}`}>{scan.security_score}</div>
                )}
              </div>
              )}
            </div>
          </div>
          <Can permission="scan:delete">
            <Button
              variant="ghost"
              size="icon"
              className="text-muted-foreground hover:text-destructive"
              onClick={(e) => deleteScan(e, scan.id)}
              data-testid={`delete-scan-${scan.id}`}
            >
              <Trash2 className="h-5 w-5" />
            </Button>
          </Can>
        </div>
      </CardContent>
    </Card>
  );
}
