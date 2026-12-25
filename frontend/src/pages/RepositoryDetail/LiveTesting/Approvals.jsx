import { useState } from "react";
import axios from "axios";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { API } from "@/lib/api";
import { Can } from "@/lib/auth";
import { getErrorMessage } from "@/lib/errors";
import useResource from "@/lib/useResource";
import RevokeApproval from "./RevokeApproval";
import { APPROVAL_ACTIONS, actionLabel } from "./runRequest";

const when = (iso) => new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
const MIN_REASON = 10;

function NewApproval({ onCreated, repoId }) {
  const [actions, setActions] = useState(["dast"]);
  const [reason, setReason] = useState("");
  const [state, setState] = useState({ busy: false, error: "" });
  const toggle = (id) => setActions((old) => (old.includes(id) ? old.filter((a) => a !== id) : [...old, id]));

  const create = async (event) => {
    event.preventDefault();
    setState({ busy: true, error: "" });
    try {
      const { data } = await axios.post(`${API}/approvals`, { repo_id: repoId, environment: "production", actions, reason: reason.trim() });
      setReason("");
      setState({ busy: false, error: "" });
      onCreated(data);
    } catch (error) {
      setState({ busy: false, error: getErrorMessage(error) });
    }
  };

  return (
    <form onSubmit={create} className="space-y-3 rounded-md border p-4" aria-label="New approval" data-testid="approval-form">
      <p className="text-sm font-medium">New approval for this production application</p>
      <fieldset className="space-y-2">
        <legend className="text-sm text-muted-foreground">What it allows. It is valid for 24 hours.</legend>
        {APPROVAL_ACTIONS.map((action) => (
          <div key={action.id} className="flex items-center gap-3">
            <Checkbox id={`approve-${action.id}`} checked={actions.includes(action.id)} onCheckedChange={() => toggle(action.id)} data-testid={`approve-${action.id}`} />
            <Label htmlFor={`approve-${action.id}`} className="font-normal">{action.label}</Label>
          </div>
        ))}
      </fieldset>
      <div className="space-y-2">
        <Label htmlFor="approval-reason">Why this test is allowed</Label>
        <Input id="approval-reason" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1000} autoComplete="off" />
        {reason.trim().length > 0 && reason.trim().length < MIN_REASON && <p className="text-xs text-destructive">Give at least {MIN_REASON} characters.</p>}
      </div>
      <Button type="submit" variant="outline" disabled={state.busy || actions.length === 0 || reason.trim().length < MIN_REASON}>Create approval</Button>
      {state.error && <p className="text-sm text-destructive" role="alert" data-testid="approval-error">{state.error}</p>}
    </form>
  );
}

/** The repository's active approvals: pick one for the next test, create one, or revoke one. */
export default function Approvals({ onPick, picked, repoId }) {
  const resource = useResource(`${API}/approvals?repo_id=${encodeURIComponent(repoId)}`);
  const [error, setError] = useState("");
  const [asking, setAsking] = useState(null);
  const approvals = resource.data;

  const revoke = async (id) => {
    setError("");
    try {
      await axios.post(`${API}/approvals/${id}/revoke`);
      if (picked === id) onPick("");
      resource.reload();
    } catch (failure) {
      setError(getErrorMessage(failure));
    }
  };

  return (
    <div className="space-y-3" data-testid="approvals">
      <p className="text-sm font-medium">Approval for this production test</p>
      {resource.loading && !approvals && <p className="text-sm text-muted-foreground" role="status">Loading approvals</p>}
      {resource.error && <p className="text-sm text-destructive" role="alert">The approvals could not be loaded: {resource.error} This does not mean there are none.</p>}
      {approvals?.length === 0 && <p className="text-sm text-muted-foreground" data-testid="approvals-empty">No active approval. A production application is tested only with an approval that an approver created for this repository.</p>}
      {approvals?.length > 0 && (
        <ul className="space-y-2" role="radiogroup" aria-label="Approval to use">
          {approvals.map((approval) => (
            <li key={approval.id} className="flex flex-wrap items-start gap-3 rounded-md border p-3 text-sm" data-testid="approval-row">
              <input type="radio" name="approval" id={`pick-${approval.id}`} className="mt-1 h-4 w-4" checked={picked === approval.id} onChange={() => onPick(approval.id)} />
              <label htmlFor={`pick-${approval.id}`} className="min-w-0 flex-1 space-y-1">
                <span className="block">{approval.reason}</span>
                <span className="block text-muted-foreground">Allows: {(approval.scope?.actions ?? []).map(actionLabel).join("; ") || "nothing"}</span>
                <span className="block text-xs text-muted-foreground">By {approval.approver}, until {when(approval.expires_at)}</span>
              </label>
              <Can permission="approval:revoke">
                <Button type="button" variant="ghost" size="sm" onClick={() => setAsking(approval)} data-testid={`approval-revoke-${approval.id}`}>Revoke</Button>
              </Can>
            </li>
          ))}
        </ul>
      )}
      {error && <p className="text-sm text-destructive" role="alert">{error}</p>}
      <RevokeApproval approval={asking} onClose={() => setAsking(null)} onConfirm={revoke} />
      <Can permission="approval:create">
        <NewApproval repoId={repoId} onCreated={(created) => { resource.reload(); onPick(created.id); }} />
      </Can>
    </div>
  );
}
