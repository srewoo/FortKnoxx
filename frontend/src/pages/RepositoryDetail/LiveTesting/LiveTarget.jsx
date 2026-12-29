import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Checkbox } from "@/components/ui/checkbox";

const ENVIRONMENTS = [
  { id: "development", label: "Development" },
  { id: "staging", label: "Staging" },
  { id: "production", label: "Production (needs an approval for every test)" },
];

/**
 * What the form sends. The environment and the private-address switch go only when the
 * person changed them: the server keeps what is stored and treats a new, unlabelled
 * target as production, so the browser never states a label nobody chose.
 */
export function targetRequest({ environment, isPrivate, target, touched, url }) {
  return {
    target_url: url.trim(),
    openapi_url: target.openapi_url,
    ...(touched.environment ? { environment } : {}),
    ...(touched.isPrivate ? { allow_private: isPrivate } : {}),
  };
}

export default function LiveTarget({ busy, onSave, target }) {
  const [url, setUrl] = useState(target.target_url ?? "");
  // Unlabelled reads as production, which is how the server treats it.
  const [environment, setEnvironment] = useState(target.target_environment ?? "production");
  const [isPrivate, setIsPrivate] = useState(Boolean(target.allow_private_dast));
  const [touched, setTouched] = useState({ environment: false, isPrivate: false });
  const isNew = !target.target_url;

  const submit = (event) => {
    event.preventDefault();
    onSave(targetRequest({ environment, isPrivate, target, touched, url }));
  };

  return (
    <form onSubmit={submit} className="space-y-4" aria-label="Application to test">
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="space-y-2">
          <Label htmlFor="live-url">Address of the running application</Label>
          <Input id="live-url" type="url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://staging.example.com" required />
        </div>
        <div className="space-y-2">
          <Label htmlFor="live-environment">Environment</Label>
          <Select
            value={environment}
            onValueChange={(value) => {
              setEnvironment(value);
              setTouched((old) => ({ ...old, environment: true }));
            }}
          >
            <SelectTrigger id="live-environment" data-testid="live-environment" data-environment={environment}><SelectValue /></SelectTrigger>
            <SelectContent>
              {ENVIRONMENTS.map((e) => <SelectItem key={e.id} value={e.id}>{e.label}</SelectItem>)}
            </SelectContent>
          </Select>
          {isNew && !touched.environment && (
            <p className="text-xs text-muted-foreground" data-testid="live-environment-note">
              A new application is treated as production until you say otherwise.
            </p>
          )}
        </div>
      </div>
      <div className="space-y-1">
        <div className="flex items-center gap-3">
          <Checkbox
            id="live-private"
            checked={isPrivate}
            onCheckedChange={(value) => {
              setIsPrivate(value === true);
              setTouched((old) => ({ ...old, isPrivate: true }));
            }}
            data-testid="live-private"
          />
          <Label htmlFor="live-private">It runs on a private network address</Label>
        </div>
        <p className="text-xs text-muted-foreground">Lets live tests reach addresses inside your network. Saved with the form; the server may refuse it for your role.</p>
      </div>
      <Button type="submit" variant="outline" disabled={busy}>Save</Button>
    </form>
  );
}
