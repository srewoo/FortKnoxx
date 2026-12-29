import { useCallback, useEffect, useState } from "react";
import axios from "axios";
import { toast } from "sonner";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { API } from "@/lib/api";
import { Can, useAuth } from "@/lib/auth";
import { getErrorMessage } from "@/lib/errors";
import { ENDED } from "../firstRun";
import ControlProof from "./ControlProof";
import LiveTarget from "./LiveTarget";
import ExpectedAccess from "./policy/ExpectedAccess";
import UserRoles from "./policy/UserRoles";
import RunTab from "./RunTab";
import { runRequest } from "./runRequest";
import TestUsers from "./TestUsers";

const POLL_MS = 5000;

const Section = ({ children, title }) => (
  <Card>
    <CardHeader><CardTitle>{title}</CardTitle></CardHeader>
    <CardContent>{children}</CardContent>
  </Card>
);

export default function LiveTestingTab({ onLoaded, repoId, scans = [] }) {
  const { can } = useAuth();
  const canManage = can("identity:manage");
  const [data, setData] = useState(null);
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState(false);
  const [started, setStarted] = useState(null);
  const [approval, setApproval] = useState("");
  const [mayWrite, setMayWrite] = useState(false);
  const [mayAttack, setMayAttack] = useState(false);
  const [useBrowser, setUseBrowser] = useState(false);
  const [useScripts, setUseScripts] = useState(false);
  const [refusal, setRefusal] = useState("");
  const [section, setSection] = useState("target");
  const base = `${API}/repositories/${repoId}`;

  const load = useCallback(async () => {
    try {
      const [target, matrix, users] = await Promise.all([
        axios.get(`${base}/dast-target`),
        axios.get(`${base}/access-matrix`),
        canManage ? axios.get(`${base}/identities`) : { data: [] },
      ]);
      setData({ target: target.data, matrix: matrix.data, users: users.data });
      onLoaded?.({ target: target.data, users: users.data });
      setProblem("");
    } catch (error) {
      setProblem(getErrorMessage(error));
    }
  }, [base, canManage, onLoaded]);

  useEffect(() => {
    load();
  }, [load]);

  // A test started before this page was loaded is followed too.
  useEffect(() => {
    const running = scans.find((scan) => scan.scan_type === "dast" && !ENDED.includes(scan.status));
    if (running) setStarted((old) => old ?? { scan_id: running.id, status: running.status });
  }, [scans]);

  // Follow the running test, then show the access it found.
  useEffect(() => {
    if (!started || ENDED.includes(started.status)) return undefined;
    const timer = setTimeout(async () => {
      try {
        const { data: scan } = await axios.get(`${API}/scans/detail/${started.scan_id}`);
        if (ENDED.includes(scan.status)) await load();
        setStarted((old) => ({ ...old, status: scan.status, checked: Date.now() }));
      } catch {
        setStarted((old) => ({ ...old, checked: Date.now() })); // Try again: the server may be restarting.
      }
    }, POLL_MS);
    return () => clearTimeout(timer);
  }, [started, load]);

  const act = async (what, request) => {
    setBusy(true);
    try {
      const { data: answer } = await request();
      await load();
      return answer;
    } catch (error) {
      toast.error(`${what}: ${getErrorMessage(error)}`);
      return null;
    } finally {
      setBusy(false);
    }
  };

  // A refusal stays beside the button in the server's own words: the browser has no second rule set.
  const start = async () => {
    setBusy(true);
    setRefusal("");
    try {
      const body = runRequest({ approvalId: approval, isProduction, mayAttack, mayWrite, useBrowser, useScripts });
      const { data: answer } = await axios.post(`${API}/scans/${repoId}/dast`, body);
      setStarted(answer);
    } catch (error) {
      setRefusal(getErrorMessage(error));
    } finally {
      setBusy(false);
    }
  };

  // The server treats a target without a label as production.
  const isProduction = (data?.target.target_environment ?? "production") === "production";
  const isRunning = Boolean(started) && !ENDED.includes(started.status);
  const isReady = data?.target.target_url && data.users.filter((u) => u.role !== "admin").length >= 2;
  const usersShown = canManage && Boolean(data?.target.target_url);
  const lastLiveTest = data?.matrix?.latest?.scan_id ?? null; // the last test that ran the access checks
  return (
    <TabsContent value="live-testing" className="space-y-4">
      {problem && <p role="alert" className="text-sm text-destructive">Could not load this page: {problem}</p>}
      {data && (
        <Tabs value={section} onValueChange={setSection} data-testid="live-sections">
          <TabsList className="h-auto flex-wrap justify-start">
            <TabsTrigger value="target" data-testid="live-section-target">Target</TabsTrigger>
            {usersShown && <TabsTrigger value="users" data-testid="live-section-users">Test users</TabsTrigger>}
            <TabsTrigger value="expected" data-testid="live-section-expected">Expected access</TabsTrigger>
            <TabsTrigger value="run" data-testid="live-section-run">Run</TabsTrigger>
          </TabsList>
          <TabsContent value="target" className="space-y-4">
            <Section title="Application to test">
              <Can permission="repo:update" fallback={<p className="text-sm">{data.target.target_url ?? "Not set up yet."}</p>}>
                <LiveTarget busy={busy} target={data.target} onSave={(body) => act("Could not save", () => axios.put(`${base}/dast-target`, body))} />
              </Can>
            </Section>
            {data.target.target_url && (
              <Section title="Proof that you control this application">
                <ControlProof onChanged={load} url={`${base}/target-verification`} verification={data.target.verification ?? null} />
              </Section>
            )}
          </TabsContent>
          {usersShown && (
            <TabsContent value="users">
              <Section title="Test users">
                <TestUsers approvalId={isProduction ? approval : ""} browser={data.target.browser} onChanged={load} targetUrl={data.target.target_url} url={`${base}/identities`} users={data.users} />
              </Section>
            </TabsContent>
          )}
          <TabsContent value="expected" className="space-y-4">
            <Section title="Who should reach what">
              <ExpectedAccess repoId={repoId} latestScanId={lastLiveTest} />
            </Section>
            {canManage && (
              <Section title="Roles of the test users">
                <UserRoles onChanged={load} url={`${base}/identities`} users={data.users} />
              </Section>
            )}
          </TabsContent>
          <TabsContent value="run">
            <Section title="Who can reach what">
              <RunTab
                approval={approval}
                browser={data.target.browser}
                busy={busy}
                choices={{ mayAttack, mayWrite, setMayAttack, setMayWrite, setUseBrowser, setUseScripts, useBrowser, useScripts }}
                refusal={refusal}
                repoId={repoId}
                isProduction={isProduction}
                isReady={isReady}
                isRunning={isRunning}
                matrix={data.matrix}
                onApprove={(reason) => act("Could not approve", () => axios.post(`${base}/access-matrix/baseline`, { scan_id: data.matrix.latest.scan_id, reason }))}
                onStart={start}
                setApproval={setApproval}
                started={started}
              />
            </Section>
          </TabsContent>
        </Tabs>
      )}
    </TabsContent>
  );
}
