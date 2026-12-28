import { useState } from "react";
import axios from "axios";
import { AlertTriangle, CheckCircle2, CircleSlash } from "lucide-react";
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription,
  AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { API } from "@/lib/api";
import { Can } from "@/lib/auth";
import { getErrorMessage } from "@/lib/errors";
import { kindOf, probeText, when } from "./notifyText";

const URL = `${API}/notifications/destinations`;

function Health({ destination }) {
  if (!destination.enabled) return <span className="inline-flex items-center gap-1 text-muted-foreground"><CircleSlash className="h-4 w-4" />Switched off</span>;
  if (destination.state === "ok") return <span className="inline-flex items-center gap-1"><CheckCircle2 className="h-4 w-4" />Working</span>;
  if (destination.state === "broken") return <span className="inline-flex items-center gap-1 text-destructive"><AlertTriangle className="h-4 w-4" />Broken</span>;
  return <span>{destination.state}</span>;
}

/** One destination: its health, a test send, and the way to change or delete it. */
export default function DestinationRow({ destination, onChanged, onEdit }) {
  const [said, setSaid] = useState({ error: "", text: "" });
  const [busy, setBusy] = useState(false);
  const [asking, setAsking] = useState(false);
  const rules = destination.rules ?? [];
  const target = destination.config?.url_host ?? destination.config?.host ?? destination.config?.api_base ?? destination.config?.url ?? "";

  const run = async (request, done) => {
    setBusy(true);
    setSaid({ error: "", text: "" });
    try {
      const { data } = await request();
      setSaid({ error: "", text: done(data) });
    } catch (error) {
      setSaid({ error: getErrorMessage(error), text: "" });
    }
    setBusy(false);
  };
  const remove = () => run(() => axios.delete(`${URL}/${destination.id}`), () => "").then(onChanged);

  return (
    <li className="space-y-2 rounded-md border p-4" data-testid={`destination-${destination.id}`}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 space-y-1 text-sm">
          <div className="font-medium break-words">{destination.name} <span className="font-normal text-muted-foreground">· {kindOf(destination.kind).label}</span></div>
          {target && <div className="font-mono text-xs break-all text-muted-foreground">{target}</div>}
          <div className="flex flex-wrap gap-x-4 gap-y-1">
            <Health destination={destination} />
            <span>Last accepted: {when(destination.last_success_at)}</span>
            <span>{rules.length} rule{rules.length === 1 ? "" : "s"}</span>
            <span>Secret: {destination.has_secret ? "stored, never shown" : "none"}</span>
          </div>
          {destination.dead_count > 0 && <div className="text-destructive">{destination.dead_count} message{destination.dead_count === 1 ? "" : "s"} could not be delivered. See the delivery log.</div>}
          {destination.last_error && <div className="text-muted-foreground">Last problem: <span className="font-mono">{destination.last_error.code ?? JSON.stringify(destination.last_error)}</span></div>}
        </div>
        <Can permission="secrets:update">
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => run(() => axios.post(`${URL}/${destination.id}/test`), probeText)}>Send test</Button>
            <Button type="button" variant="outline" size="sm" disabled={busy} onClick={onEdit}>Change</Button>
            <Button type="button" variant="ghost" size="sm" disabled={busy} onClick={() => setAsking(true)}>Delete</Button>
          </div>
        </Can>
      </div>
      {said.text && <p className="text-sm" role="status" data-testid="probe-answer">{said.text}</p>}
      {said.error && <p className="text-sm text-destructive" role="alert" data-testid="row-error">{said.error}</p>}
      <AlertDialog open={asking} onOpenChange={setAsking}>
        <AlertDialogContent data-testid="delete-destination-confirm">
          <AlertDialogHeader>
            <AlertDialogTitle>Delete {destination.name}?</AlertDialogTitle>
            <AlertDialogDescription>Its stored secret is removed and messages still waiting for it are not sent. This cannot be undone.</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Keep it</AlertDialogCancel>
            <AlertDialogAction onClick={remove} data-testid="delete-destination-confirmed">Delete destination</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </li>
  );
}
