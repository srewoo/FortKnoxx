import { createContext, useContext, useState } from "react";
import axios from "axios";
import { AlertTriangle, Ticket } from "lucide-react";
import { Button } from "@/components/ui/button";
import { API } from "@/lib/api";
import { Can } from "@/lib/auth";
import { getErrorMessage } from "@/lib/errors";
import useResource from "@/lib/useResource";

const Tickets = createContext(null);

/** Loads the Jira issues of a scan's findings once; findings read them from context. */
export function TicketsProvider({ children, scanId }) {
  const resource = useResource(scanId ? `${API}/scans/detail/${scanId}/tickets` : null);
  return <Tickets.Provider value={{ ...resource, off: resource.status === 404 }}>{children}</Tickets.Provider>;
}

const STATES = { creating: "being created", open: "open", missing: "no longer found in Jira", error: "could not be checked" };
const safeLink = (url) => (/^https?:\/\//i.test(url ?? "") ? url : null);

function Chip({ findingId, onChanged, ticket }) {
  const [error, setError] = useState("");
  const link = safeLink(ticket.url);
  const closedButSeen = ticket.status_category === "done" && ticket.still_detected;
  const unlink = async () => {
    setError("");
    try {
      await axios.delete(`${API}/findings/${findingId}/ticket/${ticket.link_id}`);
      onChanged();
    } catch (failure) {
      setError(getErrorMessage(failure));
    }
  };
  return (
    <li className="space-y-1 text-sm" data-testid={`ticket-${ticket.link_id}`}>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className="inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-xs">
          <Ticket className="h-3.5 w-3.5" />
          {link ? <a href={link} target="_blank" rel="noreferrer noopener" className="underline">{ticket.issue_key}</a> : (ticket.issue_key ?? "no key yet")}
        </span>
        <span>{ticket.status_name ?? STATES[ticket.state] ?? ticket.state}</span>
        <span className="text-muted-foreground">in {ticket.destination_name}</span>
        <span className="text-muted-foreground">{ticket.synced_at ? `checked ${new Date(ticket.synced_at).toLocaleString()}` : "not checked yet"}</span>
        <Can permission="ticket:write"><Button type="button" variant="ghost" size="sm" onClick={unlink}>Unlink</Button></Can>
      </div>
      {closedButSeen && (
        <p className="flex items-center gap-1 text-destructive"><AlertTriangle className="h-4 w-4" />Done in Jira, but the latest scan still reports this finding.</p>
      )}
      {ticket.sync_error && <p className="text-muted-foreground">Jira could not be read: <span className="font-mono">{ticket.sync_error}</span></p>}
      {error && <p className="text-destructive" role="alert">{error}</p>}
    </li>
  );
}

function Create({ destinations, findingId, onChanged }) {
  const [destination, setDestination] = useState(destinations[0]?.id ?? "");
  const [state, setState] = useState({ busy: false, error: "", said: "" });
  const create = async () => {
    setState({ busy: true, error: "", said: "" });
    try {
      await axios.post(`${API}/findings/${findingId}/ticket`, destination ? { destination_id: destination } : {});
      setState({ busy: false, error: "", said: "Queued. The issue appears here once Jira has created it." });
      onChanged();
    } catch (failure) {
      setState({ busy: false, error: getErrorMessage(failure), said: "" });
    }
  };
  return (
    <div className="space-y-1">
      <div className="flex flex-wrap items-center gap-2">
        {destinations.length > 1 && (
          <select aria-label="Jira project" className="h-8 rounded-md border border-input bg-background px-2 text-sm" value={destination} onChange={(e) => setDestination(e.target.value)}>
            {destinations.map((d) => <option key={d.id} value={d.id}>{d.name} ({d.project_key})</option>)}
          </select>
        )}
        <Button type="button" variant="outline" size="sm" disabled={state.busy} onClick={create} data-testid="create-ticket">
          <Ticket className="mr-2 h-4 w-4" />Create ticket{destinations.length === 1 ? ` in ${destinations[0].project_key}` : ""}
        </Button>
      </div>
      {state.said && <p className="text-sm" role="status">{state.said}</p>}
      {state.error && <p className="text-sm text-destructive" role="alert" data-testid="ticket-error">{state.error}</p>}
    </div>
  );
}

/** The Jira issues of one finding. A ticket never changes the finding or the release gate. */
export function FindingTickets({ findingId }) {
  const tickets = useContext(Tickets);
  if (!tickets || tickets.off || (!tickets.data && !tickets.error)) return null;
  if (!tickets.data) return <p className="text-sm text-muted-foreground" role="alert">Tickets could not be loaded. This does not mean that there are none. {tickets.error}</p>;
  const { data, meta } = tickets.data;
  if (!data || !meta) return null; // not the shape this server documents: show nothing rather than guess
  const mine = data[findingId] ?? [];
  const queued = (meta.queued ?? []).includes(findingId);
  if (mine.length === 0 && !queued && !meta.can_create) return null;
  return (
    <div className="space-y-2" data-testid="finding-tickets">
      <div className="text-sm font-semibold">Tickets</div>
      {mine.length > 0 && <ul className="space-y-2">{mine.map((ticket) => <Chip key={ticket.link_id} findingId={findingId} onChanged={tickets.reload} ticket={ticket} />)}</ul>}
      {queued && <p className="text-sm" role="status">A ticket is queued for this finding.</p>}
      {mine.length === 0 && !queued && meta.can_create && <Create destinations={meta.destinations ?? []} findingId={findingId} onChanged={tickets.reload} />}
    </div>
  );
}
