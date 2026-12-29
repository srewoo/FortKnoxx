import { useCallback, useEffect, useState } from "react";
import axios from "axios";
import { toast } from "sonner";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { TabsContent } from "@/components/ui/tabs";
import { API } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";
import FixPullRequestSwitch from "./FixPullRequestSwitch";
import PullRequestChecks from "./PullRequestChecks";
import PullRequestScans from "./PullRequestScans";

export default function PullRequestsTab({ provider, repoId }) {
  const [checks, setChecks] = useState(null);
  const [scans, setScans] = useState([]);
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState(false);
  const url = `${API}/repositories/${repoId}/pull-request-checks`;

  const load = useCallback(async () => {
    try {
      const [saved, found] = await Promise.all([
        axios.get(url),
        axios.get(`${API}/scans/${repoId}`, { params: { scan_type: "pull_request" } }),
      ]);
      setChecks(saved.data);
      setScans(found.data);
      setProblem("");
    } catch (error) {
      setProblem(getErrorMessage(error));
    }
  }, [repoId, url]);

  useEffect(() => {
    load();
  }, [load]);

  const change = async (request) => {
    setBusy(true);
    try {
      const { data } = await request();
      setChecks(data || { enabled: false });
    } catch (error) {
      toast.error(`Could not save: ${getErrorMessage(error)}`);
    } finally {
      setBusy(false);
    }
  };

  const disable = () => {
    if (!window.confirm("Switch the checks off? The webhook address stops working.")) return;
    change(() => axios.delete(url));
  };

  return (
    <TabsContent value="pull-requests" className="space-y-4">
      <Card>
        <CardHeader><CardTitle>{provider === "gitlab" ? "Merge request checks" : "Pull request checks"}</CardTitle></CardHeader>
        <CardContent className="space-y-8">
          {problem && <p role="alert" className="text-sm text-destructive">Could not load this page: {problem}</p>}
          {checks && (
            <PullRequestChecks
              busy={busy}
              checks={checks}
              onDisable={disable}
              onEnable={(scanOnPush) => change(() => axios.post(url, { scan_on_push: scanOnPush }))}
              provider={provider}
            />
          )}
          {checks && (checks.enabled || scans.length > 0) && <PullRequestScans scans={scans} />}
          <FixPullRequestSwitch repoId={repoId} />
        </CardContent>
      </Card>
    </TabsContent>
  );
}
