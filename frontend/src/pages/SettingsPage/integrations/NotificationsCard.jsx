import { useState } from "react";
import { AlertTriangle, Plus } from "lucide-react";
import PageState, { EmptyState } from "@/components/states/PageState";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { API } from "@/lib/api";
import { Can } from "@/lib/auth";
import useResource from "@/lib/useResource";
import DeliveryLog from "./DeliveryLog";
import DestinationForm from "./DestinationForm";
import DestinationRow from "./DestinationRow";

function Warnings({ meta }) {
  if (meta.worker_running && meta.public_url_set) return null;
  return (
    <ul className="space-y-1 text-sm" data-testid="notify-warnings">
      {!meta.worker_running && (
        <li className="flex items-start gap-2"><AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />The sender is not running: messages are queued and nothing is sent until it starts.</li>
      )}
      {!meta.public_url_set && (
        <li className="flex items-start gap-2"><AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />No public address is set for FortKnoxx, so messages carry no link back to the scan.</li>
      )}
    </ul>
  );
}

function Destinations({ listing, onChanged, repositories }) {
  const [editing, setEditing] = useState(null); // null, "new" or a destination id
  const { data: rows, meta } = listing;
  const saved = () => { setEditing(null); onChanged(); };
  const form = (destination) => (
    <DestinationForm key={destination?.id ?? "new"} available={meta.events_available} destination={destination}
      repositories={repositories} onClose={() => setEditing(null)} onSaved={saved} />
  );
  return (
    <>
      <Warnings meta={meta} />
      {rows.length === 0 && editing !== "new" && (
        <EmptyState title="No destination yet">Add a Slack or Teams channel, a mailbox, a webhook or a Jira site, then say with rules which repositories and events reach it.</EmptyState>
      )}
      <ul className="space-y-3">
        {rows.map((destination) => (editing === destination.id
          ? <li key={destination.id}>{form(destination)}</li>
          : <DestinationRow key={destination.id} destination={destination} onChanged={onChanged} onEdit={() => setEditing(destination.id)} />))}
      </ul>
      <Can permission="secrets:update" fallback={<p className="text-sm text-muted-foreground">Your role can see these destinations but not change them.</p>}>
        {editing === "new" ? form(null) : (
          <Button type="button" variant="outline" onClick={() => setEditing("new")} data-testid="add-destination"><Plus className="mr-2 h-4 w-4" />Add a destination</Button>
        )}
      </Can>
      <Can permission="webhook:manage">
        <DeliveryLog names={Object.fromEntries(rows.map((row) => [row.id, row.name]))} />
      </Can>
    </>
  );
}

/** Where FortKnoxx tells people about scans, and where it opens Jira issues (ADR-031). */
export default function NotificationsCard() {
  const resource = useResource(`${API}/notifications/destinations`);
  const repos = useResource(`${API}/repositories`);
  const off = resource.status === 404;
  return (
    <Card data-testid="notifications-card">
      <CardHeader>
        <CardTitle>Notifications and tickets</CardTitle>
        <CardDescription>Messages to Slack, Teams, e-mail and webhooks, and issues in Jira. A message that fails never changes a scan or its gate.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {off ? (
          <p className="text-sm" data-testid="notify-off">
            Switched off on this server. An operator turns it on by adding <span className="font-mono">notifications</span> to <span className="font-mono">FORTKNOXX_EXPERIMENTAL</span>. Until then nothing is sent and no ticket is opened.
          </p>
        ) : (
          <PageState resource={resource} what="The destinations" notClean="This does not mean that none is set up.">
            {(listing) => (!Array.isArray(listing?.data) || !listing.meta
              ? <p className="text-sm" role="alert">The server answered in a form this page does not know. This does not mean that none is set up.</p>
              : <Destinations listing={listing} onChanged={resource.reload} repositories={Array.isArray(repos.data) ? repos.data : []} />)}
          </PageState>
        )}
      </CardContent>
    </Card>
  );
}
