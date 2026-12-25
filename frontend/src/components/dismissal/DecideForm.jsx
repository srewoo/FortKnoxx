import { useState } from "react";
import axios from "axios";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { API } from "@/lib/api";
import { announceDismissalChange } from "@/lib/dismissalEvents";
import { getErrorMessage } from "@/lib/errors";

export const MIN_REJECT_REASON = 10;

/**
 * Approve or reject a dismissal that is waiting for a second person.
 * The browser does not check who asked: the server refuses a person deciding
 * their own request, and its message is shown as it came.
 */
export default function DecideForm({ finding, onDecided }) {
  const [rejecting, setRejecting] = useState(false);
  const [reason, setReason] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const inputId = `reject-reason-${finding.id}`;

  const send = async (decision, why) => {
    setSaving(true);
    setError("");
    try {
      await axios.post(`${API}/findings/${finding.id}/dismissal-review`, {
        request_id: finding.dismissal.id,
        decision,
        ...(why ? { reason: why } : {}),
      });
      setRejecting(false);
      announceDismissalChange();
      await onDecided?.();
    } catch (err) {
      setError(getErrorMessage(err));
      // 409: the request was withdrawn, replaced or already decided. Show what is true now.
      if (err.response?.status === 409) {
        announceDismissalChange();
        await onDecided?.();
      }
    } finally {
      setSaving(false);
    }
  };

  const reject = (event) => {
    event.preventDefault();
    if (reason.trim().length < MIN_REJECT_REASON) {
      setError(`Say why it is rejected (at least ${MIN_REJECT_REASON} characters).`);
      return;
    }
    send("reject", reason.trim());
  };

  return (
    <div className="w-full space-y-2" data-testid={`dismissal-decide-${finding.id}`}>
      {rejecting ? (
        <form onSubmit={reject} className="space-y-2">
          <Label htmlFor={inputId}>Why is this dismissal rejected?</Label>
          <div className="flex flex-wrap gap-2">
            <Input id={inputId} className="max-w-md" value={reason} maxLength={2000} onChange={(e) => setReason(e.target.value)} autoFocus />
            <Button type="submit" size="sm" variant="destructive" disabled={saving}>{saving ? "Saving…" : "Reject dismissal"}</Button>
            <Button type="button" size="sm" variant="ghost" onClick={() => setRejecting(false)}>Cancel</Button>
          </div>
        </form>
      ) : (
        <div className="flex flex-wrap gap-2">
          <Button type="button" size="sm" disabled={saving} onClick={() => send("approve")}>Approve dismissal</Button>
          <Button type="button" size="sm" variant="outline" disabled={saving} onClick={() => setRejecting(true)}>Reject</Button>
        </div>
      )}
      {error && <p className="text-sm text-destructive" role="alert">{error}</p>}
    </div>
  );
}
