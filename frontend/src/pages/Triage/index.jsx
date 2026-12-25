import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ArrowLeft } from "lucide-react";
import GateVerdict from "@/components/gate/GateVerdict";
import { gateScan } from "@/components/gate/gateScan";
import PageState from "@/components/states/PageState";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { API } from "@/lib/api";
import useResource from "@/lib/useResource";
import TopRisk, { TOP_RISK_LIMIT } from "./TopRisk";
import TrendChart from "./TrendChart";

const PERIODS = [7, 30, 90];

const scanDate = (scan) => {
  const date = new Date(scan?.started_at ?? scan?.created_at ?? "");
  return Number.isNaN(date.getTime()) ? "date not recorded" : date.toLocaleString();
};

/** The gate needs the scan list: a failed list is an error, never "Not scanned". */
function LatestGate({ scans }) {
  return (
    <PageState resource={scans} what="The scan list" notClean="The release gate cannot be shown without it. This is not a pass.">
      {(list) => {
        const { scan: latest, newerRunning } = gateScan(list);
        return (
          <GateVerdict
            key={latest?.id ?? "none"}
            scan={latest}
            linkToScan
            newerRunning={newerRunning}
            scanLabel={latest ? `Latest ${newerRunning ? "finished " : ""}code scan, started ${scanDate(latest)}. Live tests and pull requests have their own gates.` : undefined}
          />
        );
      }}
    </PageState>
  );
}

export default function Triage() {
  const { repoId } = useParams();
  const [days, setDays] = useState(30);
  const repo = encodeURIComponent(repoId);
  const scans = useResource(`${API}/scans/${repo}`);
  const risk = useResource(`${API}/trends/top-risk?repo_id=${repo}&limit=${TOP_RISK_LIMIT}`);
  const trend = useResource(`${API}/trends/findings?repo_id=${repo}&days=${days}`);
  const latest = Array.isArray(scans.data) ? scans.data[0] : null;

  return (
    <div className="space-y-12" data-testid="triage-page">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <Button asChild variant="ghost" size="sm" className="mb-4">
            <Link to={`/repository/${repo}`}><ArrowLeft className="mr-1 h-4 w-4" />Back to repository</Link>
          </Button>
          <h1 className="text-4xl font-bold tracking-tight">Triage</h1>
          <p className="mt-2 text-muted-foreground">The release gate of the latest code scan, the riskiest findings, and when findings first appeared.</p>
        </div>
        {latest && (
          <Button asChild data-testid="open-latest-scan">
            <Link to={`/scan/${encodeURIComponent(latest.id)}`}>Open latest scan</Link>
          </Button>
        )}
      </div>

      <LatestGate scans={scans} />

      <Card>
        <CardHeader>
          <CardTitle>Top risk</CardTitle>
          <CardDescription>Ordered by the risk score the server stored for each finding.</CardDescription>
        </CardHeader>
        <CardContent>
          <PageState resource={risk} what="The top-risk list" notClean="This does not mean there are no risky findings.">
            {(findings) => <TopRisk findings={findings} />}
          </PageState>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-4">
          <div className="space-y-1.5">
            <CardTitle>Findings first seen per day</CardTitle>
            <CardDescription>A finding counts on the day the scan that first stored it ran.</CardDescription>
          </div>
          <label className="flex items-center gap-2 text-sm">
            Period
            <select className="min-h-8 rounded-md border bg-background px-2 py-1" value={days} onChange={(event) => setDays(Number(event.target.value))} data-testid="trend-period">
              {PERIODS.map((period) => <option key={period} value={period}>Last {period} days</option>)}
            </select>
          </label>
        </CardHeader>
        <CardContent>
          <PageState resource={trend} what="The trend" notClean="This does not mean nothing new was found.">
            {(data) => <TrendChart series={data?.series} />}
          </PageState>
        </CardContent>
      </Card>
    </div>
  );
}
