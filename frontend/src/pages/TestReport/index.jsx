import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { FilePlus2 } from "lucide-react";
import PageState, { EmptyState } from "@/components/states/PageState";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { API } from "@/lib/api";
import { Can } from "@/lib/auth";
import { downloadFile } from "@/lib/download";
import useResource from "@/lib/useResource";
import ReportVersions from "./ReportVersions";
import SignOffForm from "./SignOffForm";
import { createDraft, loadHtml, reasonsOf, reportsUrl, reportUrl } from "./reportApi";

/** The versions of a scan's test report: make a draft, read it, sign it. */
export default function TestReport() {
  const { scanId } = useParams();
  const scan = useResource(`${API}/scans/detail/${encodeURIComponent(scanId)}`);
  const repoId = scan.data?.repo_id;
  const reports = useResource(repoId ? reportsUrl(repoId, scanId) : null);
  const [busy, setBusy] = useState(false);
  const [problems, setProblems] = useState([]);
  const [made, setMade] = useState(null);
  const [preview, setPreview] = useState(null);
  const [signing, setSigning] = useState(null);
  const [signed, setSigned] = useState(null);

  const run = async (work) => {
    setBusy(true);
    setProblems([]);
    try {
      await work();
    } catch (error) {
      setProblems(error?.response ? reasonsOf(error) : [error.message]);
    } finally {
      setBusy(false);
    }
  };
  const generate = () => run(async () => {
    setMade((await createDraft(repoId, scanId, "full")).data);
    reports.reload();
  });
  const show = (row) => run(async () => setPreview({ version: row.version, html: await loadHtml(repoId, row.id) }));
  const download = (row, format) => run(() => downloadFile(reportUrl(repoId, row.id, format), `fortknoxx-report-v${row.version}.${format}`));

  return (
    <div className="space-y-6" data-testid="test-report-page">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <Link to={`/scan/${scanId}`} className="text-sm text-muted-foreground underline">Back to the scan</Link>
          <h1 className="mt-2 text-3xl font-bold tracking-tight">Test report</h1>
          <p className="mt-2 max-w-2xl text-muted-foreground">
            A record of what this one automated run did and saw. It is not a penetration test, and it does not show that the application is secure.
          </p>
        </div>
        <Can permission="report:generate">
          <Button type="button" onClick={generate} disabled={busy || !repoId} data-testid="report-generate">
            <FilePlus2 className="mr-2 h-4 w-4" />{busy ? "Working…" : "Generate draft"}
          </Button>
        </Can>
      </div>

      {problems.length > 0 && (
        <Alert variant="destructive" role="alert" data-testid="report-problems">
          <AlertTitle>That did not work</AlertTitle>
          <AlertDescription><ul className="list-disc pl-5">{problems.map((line) => <li key={line}>{line}</li>)}</ul></AlertDescription>
        </Alert>
      )}
      {made && (
        <Alert role="status" data-testid="report-made">
          <AlertTitle>Draft version {made.version} was made</AlertTitle>
          <AlertDescription>
            {(made.sign_blockers ?? []).length > 0 && (
              <>
                <p>It cannot be signed yet:</p>
                <ul className="list-disc pl-5">{made.sign_blockers.map((line) => <li key={line}>{line}</li>)}</ul>
              </>
            )}
            <p className="mt-1">What the report says it does not cover:</p>
            <ul className="list-disc pl-5">{(made.warnings ?? []).slice(0, 6).map((line) => <li key={line}>{line}</li>)}</ul>
          </AlertDescription>
        </Alert>
      )}

      {signed?.pdf_unavailable && (
        <Alert role="status" data-testid="report-signed-without-pdf">
          <AlertTitle>Version {signed.version} is signed, but no PDF was stored with it</AlertTitle>
          <AlertDescription>{signed.pdf_unavailable} The signed HTML is unchanged.</AlertDescription>
        </Alert>
      )}

      <PageState resource={scan} what="The scan" notClean="No report can be shown without it.">
        {() => (
          <PageState
            resource={reports}
            what="The report versions"
            notClean="This does not mean that no report exists. Test reports may be switched off on this server."
            isEmpty={(data) => (data?.data ?? []).length === 0}
            empty={<EmptyState title="No report has been made for this scan">A draft is built from what the scan stored. Nothing is sent to the tested application.</EmptyState>}
          >
            {(data) => (
              <ReportVersions rows={data.data ?? []} total={data.meta?.total} busy={busy} onPreview={show} onDownload={download} onSign={setSigning} />
            )}
          </PageState>
        )}
      </PageState>

      {signing && (
        <SignOffForm
          repoId={repoId}
          report={signing}
          onCancel={() => setSigning(null)}
          onSigned={(result) => {
            setSigned(result);
            setSigning(null);
            setMade(null);
            reports.reload();
          }}
        />
      )}
      {preview && (
        <section className="space-y-2" data-testid="report-preview">
          <h2 className="text-lg font-semibold">Preview of version {preview.version}</h2>
          {/* sandbox="" : no script, no form, no navigation. The report quotes the tested application. */}
          <iframe title={`Test report version ${preview.version}`} sandbox="" srcDoc={preview.html} className="h-[70vh] w-full rounded-lg border bg-white" />
        </section>
      )}
    </div>
  );
}
