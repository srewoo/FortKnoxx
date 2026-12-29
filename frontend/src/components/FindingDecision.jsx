import { useState } from "react";
import axios from "axios";
import { Clock } from "lucide-react";
import DecideForm from "@/components/dismissal/DecideForm";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { API } from "@/lib/api";
import { Can, useAuth } from "@/lib/auth";
import { announceDismissalChange } from "@/lib/dismissalEvents";
import { getErrorMessage } from "@/lib/errors";

const MIN_REASON = 10;
const DECIDED = {
  false_positive: "Marked as not an issue.",
  confirmed: "Confirmed as a real issue.",
};

/** A dismissal that a second person has not decided yet. The finding still blocks the gate. */
function Waiting({ dismissal, finding, onDecided, onWithdraw, reviewActions, saving }) {
  const { can } = useAuth();
  const decide = reviewActions ?? ((f) => (can("vuln:dismiss_blocking") ? <DecideForm finding={f} onDecided={onDecided} /> : null));
  return (
    <div className="space-y-2 text-sm" data-testid={`dismissal-pending-${finding.id}`}>
      <p className="flex items-center gap-2 font-medium" role="status">
        <Clock className="h-4 w-4" aria-hidden="true" />
        Waiting for a second person. Still counts in the release gate.
      </p>
      {dismissal.reason && <p className="text-muted-foreground">Reason given: {dismissal.reason}</p>}
      {dismissal.identity === "token" && (
        <p className="text-muted-foreground">
          Requests here are told apart by API token only: approval shows a second token, not a second person.
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="outline" size="sm" disabled={saving} onClick={onWithdraw}>Withdraw</Button>
      </div>
      {decide(finding)}
    </div>
  );
}

/**
 * A person's verdict on a finding. The next scans of this repository remember
 * it for as long as the code around the finding stays the same.
 *
 * A pending dismissal offers approve / reject to holders of `vuln:dismiss_blocking`
 * (`reviewActions(finding)` replaces those controls); the server alone decides who may use them.
 */
export default function FindingDecision({ finding, onDecided, reviewActions }) {
  const { can } = useAuth();
  const [asking, setAsking] = useState(false);
  const [reason, setReason] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const inputId = `reason-${finding.id}`;
  const status = finding.triage_status;
  // Checked before the triage status: a pending request already carries the status it asks for.
  const dismissal = finding.dismissal ?? null;
  const isPending = dismissal?.state === "pending";
  const wasRejected = dismissal?.state === "rejected";

  const decide = async (next, why) => {
    setSaving(true);
    setError("");
    try {
      await axios.patch(`${API}/findings/${finding.id}`, { status: next, ...(why ? { reason: why } : {}) });
      setAsking(false);
      announceDismissalChange();
      await onDecided?.();
    } catch (err) {
      setError(getErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const submit = (event) => {
    event.preventDefault();
    if (reason.trim().length < MIN_REASON) {
      setError(`Give a short reason (at least ${MIN_REASON} characters).`);
      return;
    }
    decide("false_positive", reason.trim());
  };

  return (
    <Can permission="vuln:update">
      <div className="space-y-2" data-testid={`decision-${finding.id}`}>
        {isPending ? (
          <Waiting dismissal={dismissal} finding={finding} onDecided={onDecided} onWithdraw={() => decide("open")} reviewActions={reviewActions} saving={saving} />
        ) : !wasRejected && DECIDED[status] ? (
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <span>{DECIDED[status]}</span>
            {status === "false_positive" && (
              <Button type="button" variant="outline" size="sm" disabled={saving} onClick={() => decide("open")}>Undo</Button>
            )}
          </div>
        ) : asking ? (
          <form onSubmit={submit} className="space-y-2">
            <Label htmlFor={inputId}>Why is this not an issue?</Label>
            <div className="flex flex-wrap gap-2">
              <Input
                id={inputId}
                className="max-w-md"
                value={reason}
                maxLength={2000}
                onChange={(e) => setReason(e.target.value)}
                placeholder="For example: the input is a constant"
                autoFocus
              />
              <Button type="submit" size="sm" disabled={saving}>{saving ? "Saving…" : "Save"}</Button>
              <Button type="button" variant="ghost" size="sm" onClick={() => setAsking(false)}>Cancel</Button>
            </div>
          </form>
        ) : (
          <div className="space-y-2">
            {wasRejected && (
              <p className="text-sm" data-testid={`dismissal-rejected-${finding.id}`}>
                Dismissal rejected: {dismissal.decision_reason ?? "no reason recorded"}
              </p>
            )}
            <div className="flex flex-wrap gap-2">
              <Button type="button" variant="outline" size="sm" disabled={saving} onClick={() => decide("confirmed")}>
                Confirm issue
              </Button>
              <Button type="button" variant="outline" size="sm" disabled={saving} onClick={() => setAsking(true)}>
                Not an issue
              </Button>
            </div>
            {!can("vuln:dismiss_blocking") && (
              <p className="text-xs text-muted-foreground">If this finding blocks the release gate, a second person may have to approve the dismissal.</p>
            )}
          </div>
        )}
        {error && <p className="text-sm text-destructive" role="alert">{error}</p>}
      </div>
    </Can>
  );
}
