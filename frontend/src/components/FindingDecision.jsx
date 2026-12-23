import { useState } from "react";
import axios from "axios";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { API } from "@/lib/api";
import { Can } from "@/lib/auth";
import { getErrorMessage } from "@/lib/errors";

const MIN_REASON = 10;
const DECIDED = {
  false_positive: "Marked as not an issue.",
  confirmed: "Confirmed as a real issue.",
};

/**
 * A person's verdict on a finding. The next scans of this repository remember
 * it for as long as the code around the finding stays the same.
 */
export default function FindingDecision({ finding, onDecided }) {
  const [asking, setAsking] = useState(false);
  const [reason, setReason] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const inputId = `reason-${finding.id}`;
  const status = finding.triage_status;

  const decide = async (next, why) => {
    setSaving(true);
    setError("");
    try {
      await axios.patch(`${API}/findings/${finding.id}`, { status: next, ...(why ? { reason: why } : {}) });
      setAsking(false);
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
        {DECIDED[status] ? (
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
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="outline" size="sm" disabled={saving} onClick={() => decide("confirmed")}>
              Confirm issue
            </Button>
            <Button type="button" variant="outline" size="sm" disabled={saving} onClick={() => setAsking(true)}>
              Not an issue
            </Button>
          </div>
        )}
        {error && <p className="text-sm text-destructive" role="alert">{error}</p>}
      </div>
    </Can>
  );
}
