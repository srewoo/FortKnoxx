import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import axios from "axios";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { TabsContent } from "@/components/ui/tabs";
import { API } from "@/lib/api";
import { Can, useAuth } from "@/lib/auth";
import { getErrorMessage } from "@/lib/errors";
import AccessMatrix from "./AccessMatrix";
import LiveTarget from "./LiveTarget";
import TestUsers from "./TestUsers";

// Everything the server can prove with the saved users. It creates and deletes its own objects in the target.
const CHECKS = { use_saved_identities: true, enable_access_suite: true, enable_write_access: true, enable_nosql: true, enable_jwt_tampering: true };

const POLL_MS = 5000;
const ENDED = ["completed", "partial", "failed", "cancelled", "timed_out"];

const Section = ({ children, title }) => (
  <Card>
    <CardHeader><CardTitle>{title}</CardTitle></CardHeader>
    <CardContent>{children}</CardContent>
  </Card>
);

export default function LiveTestingTab({ repoId }) {
  const { can } = useAuth();
  const canManage = can("identity:manage");
  const [data, setData] = useState(null);
  const [problem, setProblem] = useState("");
  const [busy, setBusy] = useState(false);
  const [started, setStarted] = useState(null);
  const base = `${API}/repositories/${repoId}`;

  const load = useCallback(async () => {
    try {
      const [target, matrix, users] = await Promise.all([
        axios.get(`${base}/dast-target`),
        axios.get(`${base}/access-matrix`),
        canManage ? axios.get(`${base}/identities`) : { data: [] },
      ]);
      setData({ target: target.data, matrix: matrix.data, users: users.data });
      setProblem("");
    } catch (error) {
      setProblem(getErrorMessage(error));
    }
  }, [base, canManage]);

  useEffect(() => {
    load();
  }, [load]);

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

  const start = async () => {
    const body = { ...CHECKS, allow_private: data.target.allow_private_dast };
    setStarted(await act("Could not start the test", () => axios.post(`${API}/scans/${repoId}/dast`, body)));
  };

  const isRunning = Boolean(started) && !ENDED.includes(started.status);
  const isReady = data?.target.target_url && data.users.filter((u) => u.role !== "admin").length >= 2;
  return (
    <TabsContent value="live-testing" className="space-y-4">
      {problem && <p role="alert" className="text-sm text-destructive">Could not load this page: {problem}</p>}
      {data && (
        <>
          <Section title="Application to test">
            <Can permission="repo:update" fallback={<p className="text-sm">{data.target.target_url ?? "Not set up yet."}</p>}>
              <LiveTarget busy={busy} target={data.target} onSave={(body) => act("Could not save", () => axios.put(`${base}/dast-target`, body))} />
            </Can>
          </Section>
          {canManage && data.target.target_url && (
            <Section title="Test users">
              <TestUsers onChanged={load} targetUrl={data.target.target_url} url={`${base}/identities`} users={data.users} />
            </Section>
          )}
          <Section title="Who can reach what">
            <div className="space-y-6">
              <Can permission="scan:start">
                <div className="flex flex-wrap items-center gap-4">
                  <Button onClick={start} disabled={busy || isRunning || !isReady}>Test the application</Button>
                  <p className="text-sm text-muted-foreground" role="status">
                    {started
                      ? <>{isRunning ? "The test is running." : started.status === "failed" ? "The test failed." : "The test has finished."} <Link className="underline underline-offset-4 hover:no-underline" to={`/scan/${started.scan_id}`}>Open its results</Link></>
                      : isReady ? "Creates its own data in the application and deletes it again. Findings name anything the application would not let it delete." : "Needs the address and two normal test users."}
                  </p>
                </div>
              </Can>
              <AccessMatrix
                baseline={data.matrix.baseline}
                busy={busy}
                latest={data.matrix.latest}
                onApprove={(reason) => act("Could not approve", () => axios.post(`${base}/access-matrix/baseline`, { scan_id: data.matrix.latest.scan_id, reason }))}
              />
            </div>
          </Section>
        </>
      )}
    </TabsContent>
  );
}
