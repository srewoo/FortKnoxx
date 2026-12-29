import { useState } from "react";
import axios from "axios";
import PageState from "@/components/states/PageState";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { API } from "@/lib/api";
import { Can } from "@/lib/auth";
import { getErrorMessage } from "@/lib/errors";
import useResource from "@/lib/useResource";

const URL = `${API}/settings/defectdojo`;

/** What the form sends. The token is typed every time: the server never returns it and needs it on each save. */
export function dojoRequest({ baseUrl, engagement, token }) {
  return { base_url: baseUrl.trim(), api_token: token.trim(), engagement_id: Number(engagement) };
}

function DojoForm({ onSaved, saved }) {
  const [baseUrl, setBaseUrl] = useState(saved.base_url ?? "");
  const [engagement, setEngagement] = useState(saved.engagement_id ? String(saved.engagement_id) : "");
  const [token, setToken] = useState("");
  const [state, setState] = useState({ busy: false, error: "", said: "" });
  const isValid = baseUrl.trim().length >= 8 && token.trim().length >= 8 && Number.isInteger(Number(engagement)) && Number(engagement) >= 1;

  const run = async (request, said) => {
    setState({ busy: true, error: "", said: "" });
    try {
      await request();
      setToken("");
      setState({ busy: false, error: "", said });
      onSaved();
    } catch (error) {
      setState({ busy: false, error: getErrorMessage(error), said: "" });
    }
  };
  const save = (event) => {
    event.preventDefault();
    run(() => axios.put(URL, dojoRequest({ baseUrl, engagement, token })), "Saved.");
  };

  return (
    <form onSubmit={save} className="space-y-4" aria-label="DefectDojo connection">
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="space-y-2">
          <Label htmlFor="dojo-url">Address of DefectDojo</Label>
          <Input id="dojo-url" type="url" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} placeholder="https://defectdojo.example.com" required />
        </div>
        <div className="space-y-2">
          <Label htmlFor="dojo-engagement">Engagement number</Label>
          <Input id="dojo-engagement" inputMode="numeric" value={engagement} onChange={(e) => setEngagement(e.target.value)} className="font-mono" required />
        </div>
      </div>
      <div className="space-y-2">
        <Label htmlFor="dojo-token">API token</Label>
        <Input id="dojo-token" type="password" value={token} onChange={(e) => setToken(e.target.value)} autoComplete="off" required data-testid="dojo-token" />
        <p className="text-xs text-muted-foreground">Needed on every save, also when only the address changes. The stored token is never shown here.</p>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <Button type="submit" variant="outline" disabled={state.busy || !isValid}>Save</Button>
        {saved.configured && (
          <Button type="button" variant="ghost" disabled={state.busy} onClick={() => run(() => axios.delete(URL), "Removed.")}>Remove connection</Button>
        )}
        {state.said && <p className="text-sm" role="status">{state.said}</p>}
      </div>
      {state.error && <p className="text-sm text-destructive" role="alert" data-testid="dojo-error">{state.error}</p>}
    </form>
  );
}

/** Where "Send to DefectDojo" on a scan delivers its findings. */
export default function DefectDojoCard() {
  const resource = useResource(URL);
  return (
    <Card data-testid="defectdojo-card">
      <CardHeader>
        <CardTitle>DefectDojo</CardTitle>
        <CardDescription>Findings of a scan are sent to one engagement in DefectDojo, when someone chooses to send them.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <PageState resource={resource} what="The DefectDojo connection" notClean="This does not mean that none is set up.">
          {(saved) => (
            <>
              <p className="text-sm" data-testid="dojo-state">
                {saved.configured ? <>Connected to <span className="font-mono break-all">{saved.base_url}</span>, engagement <span className="font-mono">{saved.engagement_id}</span>.</> : "Not connected."}
              </p>
              <Can permission="secrets:update" fallback={<p className="text-sm text-muted-foreground">Your role can see this connection but not change it.</p>}>
                <DojoForm key={`${saved.base_url}-${saved.engagement_id}`} onSaved={resource.reload} saved={saved} />
              </Can>
            </>
          )}
        </PageState>
      </CardContent>
    </Card>
  );
}
