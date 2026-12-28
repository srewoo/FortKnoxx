import { useState } from "react";
import axios from "axios";
import { ShieldAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { getErrorMessage } from "@/lib/errors";

const MIN_REASON = 10;

/** Approve the saved draft. What it newly lets through is listed first, in the server's sentences. */
export default function ActivateDraft({ loosens = [], onDone, revision, url }) {
  const [reason, setReason] = useState("");
  const [state, setState] = useState({ busy: false, error: "" });

  const approve = async (event) => {
    event.preventDefault();
    setState({ busy: true, error: "" });
    try {
      await axios.post(`${url}/activate`, { revision, reason: reason.trim() });
      setReason("");
      setState({ busy: false, error: "" });
      onDone();
    } catch (error) {
      // 403 (an editor approving a loosening) and 409 (the draft changed) are shown as the server said them.
      setState({ busy: false, error: getErrorMessage(error) });
    }
  };

  return (
    <form onSubmit={approve} className="space-y-3 rounded-md border p-4" aria-label="Approve this draft" data-testid="activate-form">
      <p className="text-sm font-medium">Approve this draft</p>
      {loosens.length > 0 ? (
        <div className="space-y-1" data-testid="loosens">
          <p className="flex items-center gap-2 text-sm font-medium"><ShieldAlert className="h-4 w-4" />This draft lets more people in. Someone who did not edit it must approve it.</p>
          <ul className="list-disc pl-6 text-sm">{loosens.map((line) => <li key={line}>{line}</li>)}</ul>
        </div>
      ) : (
        <p className="text-sm text-muted-foreground" data-testid="no-loosening">This draft lets nobody in who was refused before.</p>
      )}
      <div className="space-y-2">
        <Label htmlFor="policy-reason">Why this is right</Label>
        <Input id="policy-reason" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={1000} autoComplete="off" />
        {reason.trim().length > 0 && reason.trim().length < MIN_REASON && <p className="text-xs text-destructive">Give at least {MIN_REASON} characters.</p>}
      </div>
      <Button type="submit" disabled={state.busy || reason.trim().length < MIN_REASON}>Approve and apply</Button>
      {state.error && <p className="text-sm text-destructive" role="alert" data-testid="activate-error">{state.error}</p>}
    </form>
  );
}
