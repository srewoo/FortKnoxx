import { useState } from "react";
import axios from "axios";
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription,
  AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { API } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { getErrorMessage } from "@/lib/errors";
import useResource from "@/lib/useResource";

/** Where the findings would go, in the words of what the server has saved. */
export function destinationSentence({ canRead, error, loading, saved }) {
  if (!canRead) return "The findings go to the DefectDojo engagement saved in Settings. You cannot see which one from this account.";
  if (loading) return "Reading where the findings would go.";
  if (error || !saved) return "The saved DefectDojo destination could not be read. Sending may still work, to whatever is saved in Settings.";
  if (!saved.configured) return "DefectDojo is not set up. Set it up in Settings first.";
  return `The findings go to ${saved.base_url}, engagement ${saved.engagement_id}.`;
}

/** Asks before anything leaves: sending writes to another system. */
export default function SendToDefectDojo({ onClose, onSent, open, scanId }) {
  const { can } = useAuth();
  const canRead = can("settings:view");
  const settings = useResource(open && canRead ? `${API}/settings/defectdojo` : null);
  const [sending, setSending] = useState(false);
  const [problem, setProblem] = useState("");
  const notSetUp = canRead && settings.data?.configured === false;

  const send = async (event) => {
    event.preventDefault();
    setSending(true);
    setProblem("");
    try {
      const { data } = await axios.post(`${API}/scans/${encodeURIComponent(scanId)}/exports/defectdojo`);
      onSent(typeof data?.sent === "number" ? `Sent ${data.sent} findings to DefectDojo.` : "Sent to DefectDojo.");
      onClose();
    } catch (error) {
      setProblem(getErrorMessage(error));
    } finally {
      setSending(false);
    }
  };

  return (
    <AlertDialog open={open} onOpenChange={(next) => !next && onClose()}>
      <AlertDialogContent data-testid="defectdojo-confirm">
        <AlertDialogHeader>
          <AlertDialogTitle>Send this scan to DefectDojo?</AlertDialogTitle>
          <AlertDialogDescription data-testid="defectdojo-destination">
            {destinationSentence({ canRead, error: settings.error, loading: settings.loading, saved: settings.data })}
          </AlertDialogDescription>
        </AlertDialogHeader>
        {problem && <p role="alert" className="text-sm text-destructive" data-testid="defectdojo-problem">Nothing was confirmed as sent. {problem}</p>}
        <AlertDialogFooter>
          <AlertDialogCancel disabled={sending}>Cancel</AlertDialogCancel>
          <AlertDialogAction onClick={send} disabled={sending || notSetUp} data-testid="defectdojo-send">
            {sending ? "Sending" : "Send findings"}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
