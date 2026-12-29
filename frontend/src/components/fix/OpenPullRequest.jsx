import { useEffect, useRef, useState } from "react";
import axios from "axios";
import { GitPullRequestDraft, Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { API } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { getErrorMessage } from "@/lib/errors";

function Made({ request }) {
  if (!request) return null;
  const name = `${request.draft ? "Draft pull request" : "Pull request"} #${request.number}`;
  // The address comes from the Git server: only an https one becomes a link.
  const linked = String(request.url).startsWith("https://");
  return (
    <p className="text-sm break-all" role="status" data-testid="open-pr-made">
      {linked ? <a className="font-medium underline" href={request.url} target="_blank" rel="noopener noreferrer">{name}</a> : name}
      {" "}on branch <code>{request.branch}</code>. It has not been merged.
    </p>
  );
}

function Offer({ finding, patchHash }) {
  const url = `${API}/findings/${finding.id}/pull-request`;
  const [state, setState] = useState(null);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const alive = useRef(true);

  useEffect(() => {
    alive.current = true;
    axios.get(url)
      .then(({ data }) => alive.current && setState(data))
      .catch((error) => alive.current && setProblem(getErrorMessage(error)));
    return () => { alive.current = false; };
  }, [url]);

  const open = async () => {
    setBusy(true);
    setProblem("");
    try {
      const { data } = await axios.post(url, { patch_hash: patchHash });
      if (alive.current) setState((now) => ({ ...now, pull_request: data }));
    } catch (error) {
      if (alive.current) setProblem(getErrorMessage(error));
    } finally {
      if (alive.current) setBusy(false);
    }
  };

  return (
    <div className="space-y-2" data-testid="open-pr">
      <Made request={state?.pull_request} />
      {state && !state.available && <p className="text-sm text-muted-foreground">{state.reason}</p>}
      {state?.available && (
        <>
          <Button type="button" variant="outline" size="sm" onClick={open} disabled={busy} data-testid="open-pr-btn">
            {busy ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <GitPullRequestDraft className="mr-2 h-4 w-4" />}
            Open a draft pull request with this patch
          </Button>
          <p className="text-xs text-muted-foreground">
            This writes a new branch to the repository. Anyone who can see the repository can read what the request says
            about the finding. Nothing is merged.
          </p>
        </>
      )}
      {problem && <p role="alert" className="text-sm text-destructive break-words" data-testid="open-pr-error">{problem}</p>}
    </div>
  );
}

/** Puts the shown patch in a pull request, for a caller who may. The server holds the patch; only its hash is sent. */
export default function OpenPullRequest({ finding, patchHash }) {
  return useAuth().can("fix:open_pr") ? <Offer finding={finding} patchHash={patchHash} /> : null;
}
