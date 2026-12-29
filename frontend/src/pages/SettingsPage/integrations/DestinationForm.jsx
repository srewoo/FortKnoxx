import { useState } from "react";
import axios from "axios";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { API } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";
import { draftOf, emptyDraft, kindOf, KINDS, requestOf } from "./notifyText";
import RulesEditor, { SELECT } from "./RulesEditor";

const URL = `${API}/notifications/destinations`;

function Field({ draft, label, name, set, ...rest }) {
  return (
    <div className="space-y-1">
      <Label htmlFor={`dest-${name}`}>{label}</Label>
      <Input id={`dest-${name}`} value={draft[name]} onChange={(e) => set({ [name]: e.target.value })} data-testid={`dest-${name}`} {...rest} />
    </div>
  );
}

function Choice({ draft, label, name, options, set }) {
  return (
    <div className="space-y-1">
      <Label htmlFor={`dest-${name}`}>{label}</Label>
      <select id={`dest-${name}`} className={SELECT} value={draft[name]} onChange={(e) => set({ [name]: e.target.value })} data-testid={`dest-${name}`}>
        {options.map(([value, text]) => <option key={value} value={value}>{text}</option>)}
      </select>
    </div>
  );
}

function KindFields({ draft, set }) {
  const common = { draft, set };
  if (draft.kind === "webhook") return <Field {...common} name="url" label="Address that receives the messages" type="url" placeholder="https://example.com/hooks/fortknoxx" />;
  if (draft.kind === "email") {
    return (
      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        <Field {...common} name="host" label="SMTP server" placeholder="smtp.example.com" />
        <Field {...common} name="port" label="Port" inputMode="numeric" className="font-mono" />
        <Choice {...common} name="security" label="Connection security" options={[["starttls", "STARTTLS"], ["tls", "TLS"], ["none", "None (not encrypted)"]]} />
        <Field {...common} name="username" label="User name (optional)" autoComplete="off" />
        <Field {...common} name="from_addr" label="From address" type="email" />
        <Field {...common} name="to" label="To (comma separated)" />
      </div>
    );
  }
  if (draft.kind === "jira") {
    return (
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <Choice {...common} name="flavour" label="Jira product" options={[["cloud", "Jira Cloud"], ["datacenter", "Jira Data Center"]]} />
        <Field {...common} name="email" label="Account e-mail (Cloud)" type="email" />
        <Field {...common} name="api_base" label="API address" type="url" placeholder="https://your-site.atlassian.net" />
        <Field {...common} name="browse_url" label="Address people open issues at" type="url" placeholder="https://your-site.atlassian.net" />
      </div>
    );
  }
  return null;
}

/** Create or change one destination. The secret box is always empty: the server never returns a secret. */
export default function DestinationForm({ available, destination, onClose, onSaved, repositories }) {
  const [draft, setDraft] = useState(() => (destination ? draftOf(destination) : emptyDraft()));
  const [state, setState] = useState({ busy: false, error: "" });
  const set = (patch) => setDraft((old) => ({ ...old, ...patch }));
  const kind = kindOf(draft.kind);

  const save = async (event) => {
    event.preventDefault();
    setState({ busy: true, error: "" });
    try {
      const body = requestOf(draft);
      await (draft.id ? axios.put(`${URL}/${draft.id}`, body) : axios.post(URL, body));
      set({ secret: "" });
      onSaved();
    } catch (error) {
      setState({ busy: false, error: getErrorMessage(error) });
    }
  };

  return (
    <form onSubmit={save} className="space-y-4 rounded-md border p-4" aria-label={draft.id ? "Change destination" : "New destination"} data-testid="destination-form">
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <Field draft={draft} set={set} name="name" label="Name" required maxLength={80} />
        {draft.id
          ? <div className="space-y-1"><div className="text-sm font-medium">Kind</div><p className="text-sm">{kind.label} (cannot be changed)</p></div>
          : <Choice draft={draft} set={set} name="kind" label="Kind" options={KINDS.map((k) => [k.id, k.label])} />}
      </div>
      <KindFields draft={draft} set={set} />
      <div className="space-y-1">
        <Label htmlFor="dest-secret">{kind.secret}</Label>
        <Input id="dest-secret" type="password" autoComplete="off" value={draft.secret} onChange={(e) => set({ secret: e.target.value })} data-testid="dest-secret" />
        <p className="text-xs text-muted-foreground">
          {kind.help} {destination?.has_secret ? "One is stored and is never shown. Leave this empty to keep it; the server asks for it again when the connection settings change." : "Stored encrypted and never shown again."}
        </p>
      </div>
      <label className="flex min-h-8 items-center gap-2 text-sm">
        <input type="checkbox" className="h-4 w-4" checked={draft.enabled} onChange={(e) => set({ enabled: e.target.checked })} data-testid="dest-enabled" />
        Switched on
      </label>
      <RulesEditor available={available} kind={draft.kind} repositories={repositories} rules={draft.rules} onChange={(rules) => set({ rules })} />
      <div className="flex flex-wrap items-center gap-3">
        <Button type="submit" disabled={state.busy || !draft.name.trim()}>{draft.id ? "Save changes" : "Add destination"}</Button>
        <Button type="button" variant="ghost" onClick={onClose}>Cancel</Button>
      </div>
      {state.error && <p className="text-sm text-destructive" role="alert" data-testid="destination-error">{state.error}</p>}
    </form>
  );
}
