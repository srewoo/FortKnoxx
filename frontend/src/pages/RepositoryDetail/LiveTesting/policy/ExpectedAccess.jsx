import { useEffect, useState } from "react";
import axios from "axios";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { ErrorState, LoadingState } from "@/components/states/PageState";
import { Can } from "@/lib/auth";
import { getErrorMessage } from "@/lib/errors";
import ActivateDraft from "./ActivateDraft";
import ExpectedResults from "./ExpectedResults";
import PolicyEditor from "./PolicyEditor";
import { EMPTY_DOCUMENT, draftLine, stateLine } from "./policyText";
import usePolicy from "./usePolicy";

/** Who should reach what: the declaration a team writes, and what the last live test saw against it. */
export default function ExpectedAccess({ latestScanId = null, repoId }) {
  const { error, loading, off, reload, url, view } = usePolicy(repoId);
  const [document, setDocument] = useState(null);
  const [suggestions, setSuggestions] = useState([]);
  const [state, setState] = useState({ busy: false, error: "" });

  // What is edited starts from the draft, else from the applied version, else from nothing.
  useEffect(() => {
    if (view) setDocument(view.draft?.document ?? view.active?.document ?? EMPTY_DOCUMENT);
  }, [view]);

  if (off) {
    return (
      <p className="text-sm" data-testid="policy-off">
        Declaring expected access is switched off on this server. Verdicts are inferred from the responses alone.
      </p>
    );
  }
  if (loading && !view) return <LoadingState label="Loading the declaration" rows={2} />;
  if (!view) return <ErrorState what="The declaration" error={error} notClean="This does not mean nothing is declared." onRetry={reload} />;

  const send = async (request, after) => {
    setState({ busy: true, error: "" });
    try {
      const { data } = await request();
      after?.(data);
      await reload();
      setState({ busy: false, error: "" });
    } catch (failure) {
      // A stale draft (409) or a rule the server will not hold (422) is shown as it was said.
      setState({ busy: false, error: getErrorMessage(failure) });
    }
  };
  const save = () => send(() => axios.put(`${url}/draft`, { document, revision: view.draft?.revision ?? 0 }), () => toast.success("Draft saved. It is not applied yet."));
  const build = () => send(() => axios.post(`${url}/draft/from-scan`, { scan_id: latestScanId }), (data) => setSuggestions(data.suggestions ?? []));
  const discard = () => send(() => axios.delete(`${url}/draft`), () => setSuggestions([]));

  return (
    <div className="space-y-6" data-testid="expected-access">
      <div className="space-y-1">
        <p className="text-sm font-medium" data-testid="policy-state">{stateLine(view)}</p>
        {view.draft && <p className="text-sm" data-testid="policy-draft">{draftLine(view)}</p>}
        {view.problems.map((problem) => <p key={problem} role="alert" className="text-sm text-destructive">{problem}</p>)}
      </div>
      <Can permission="repo:update" fallback={<p className="text-sm text-muted-foreground">You can read the declaration but not change it.</p>}>
        {document && <PolicyEditor document={document} onChange={setDocument} suggestions={suggestions} />}
        <div className="flex flex-wrap gap-2">
          <Button type="button" onClick={save} disabled={state.busy || !document}>Save draft</Button>
          {latestScanId && <Button type="button" variant="outline" onClick={build} disabled={state.busy}>Add routes from the last live test</Button>}
          {view.draft && <Button type="button" variant="ghost" onClick={discard} disabled={state.busy}>Discard draft</Button>}
        </div>
        {state.error && <p className="text-sm text-destructive" role="alert" data-testid="policy-error">{state.error}</p>}
      </Can>
      {view.draft && (
        <Can permission="approval:create" fallback={<p className="text-sm text-muted-foreground" data-testid="needs-approver">The draft is applied once someone who may approve does so.</p>}>
          <ActivateDraft loosens={view.loosens} revision={view.draft.revision} url={url} onDone={reload} />
        </Can>
      )}
      {latestScanId && (
        <section className="space-y-2">
          <h3 className="font-medium">What the last live test saw</h3>
          <ExpectedResults repoId={repoId} scanId={latestScanId} />
        </section>
      )}
    </div>
  );
}
