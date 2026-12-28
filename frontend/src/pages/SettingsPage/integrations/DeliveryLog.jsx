import { useEffect, useState } from "react";
import axios from "axios";
import { ErrorState, LoadingState } from "@/components/states/PageState";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { API } from "@/lib/api";
import { Can } from "@/lib/auth";
import { getErrorMessage } from "@/lib/errors";
import { eventLabel, when } from "./notifyText";
import { SELECT } from "./RulesEditor";

const URL = `${API}/notifications/deliveries`;
const STATES = [["", "Every state"], ["dead", "Could not be delivered"], ["pending", "Waiting"], ["delivered", "Accepted"], ["skipped", "Skipped"]];
// "Accepted": the other side took the message, which is not proof that anyone saw it.
const STATE_WORDS = { delivered: "accepted", dead: "could not be delivered", pending: "waiting", sending: "being sent", skipped: "skipped" };

/** What was sent, what is waiting and what failed. Message contents are not served. */
export default function DeliveryLog({ names }) {
  const [state, setState] = useState("");
  const [log, setLog] = useState({ rows: [], cursor: null, error: "", loading: true });
  const [said, setSaid] = useState("");

  const load = async (cursor = null, earlier = []) => {
    setLog((old) => ({ ...old, error: "", loading: true }));
    try {
      const { data } = await axios.get(URL, { params: { limit: 25, ...(state && { state }), ...(cursor && { cursor }) } });
      setLog({ rows: [...earlier, ...data.data], cursor: data.meta?.next_cursor ?? null, error: "", loading: false });
    } catch (error) {
      setLog({ rows: earlier, cursor: null, error: getErrorMessage(error), loading: false });
    }
  };
  // Reloads from the top when the state filter changes; `load` reads `state` at call time.
  useEffect(() => { load(); }, [state]);

  const retry = async (id) => {
    setSaid("");
    try {
      await axios.post(`${URL}/${id}/retry`);
      setSaid("Queued again.");
      load();
    } catch (error) {
      setSaid(getErrorMessage(error));
    }
  };

  return (
    <div className="space-y-3" data-testid="delivery-log">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h3 className="text-sm font-semibold">Delivery log</h3>
        <label className="flex items-center gap-2 text-sm">
          Show
          <select className={`${SELECT} w-auto`} value={state} onChange={(e) => setState(e.target.value)} data-testid="delivery-state">
            {STATES.map(([value, text]) => <option key={value} value={value}>{text}</option>)}
          </select>
        </label>
      </div>
      {log.error && <ErrorState error={log.error} what="The delivery log" notClean="This does not mean that nothing failed." onRetry={() => load()} />}
      {log.loading && log.rows.length === 0 && <LoadingState label="Loading deliveries" rows={1} />}
      {!log.loading && !log.error && log.rows.length === 0 && <p className="text-sm text-muted-foreground">No message {state ? "in this state" : "has been queued yet"}.</p>}
      {log.rows.length > 0 && (
        <Table>
          <TableHeader>
            <TableRow><TableHead>Queued</TableHead><TableHead>Destination</TableHead><TableHead>About</TableHead><TableHead>State</TableHead><TableHead className="text-right">Tries</TableHead><TableHead /></TableRow>
          </TableHeader>
          <TableBody>
            {log.rows.map((row) => (
              <TableRow key={row.id} data-testid={`delivery-${row.id}`}>
                <TableCell className="whitespace-nowrap">{when(row.created_at)}</TableCell>
                <TableCell className="break-words">{names[row.destination_id] ?? "deleted destination"}</TableCell>
                <TableCell>{(row.events ?? []).map(eventLabel).join("; ") || row.op}</TableCell>
                <TableCell>
                  {STATE_WORDS[row.state] ?? row.state}
                  {row.skipped_reason && <span className="text-muted-foreground"> ({row.skipped_reason})</span>}
                  {row.last_error && <div className="font-mono text-xs text-muted-foreground">{row.last_error.code ?? JSON.stringify(row.last_error)}</div>}
                </TableCell>
                <TableCell className="text-right tabular-nums">{row.attempts}</TableCell>
                <TableCell>
                  {row.state === "dead" && (
                    <Can permission="secrets:update"><Button type="button" variant="outline" size="sm" onClick={() => retry(row.id)}>Try again</Button></Can>
                  )}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {said && <p className="text-sm" role="status" data-testid="delivery-said">{said}</p>}
      {log.cursor && <Button type="button" variant="outline" size="sm" disabled={log.loading} onClick={() => load(log.cursor, log.rows)}>Older</Button>}
    </div>
  );
}
