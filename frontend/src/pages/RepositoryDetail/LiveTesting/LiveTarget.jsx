import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";

const ENVIRONMENTS = [
  { id: "development", label: "Development" },
  { id: "staging", label: "Staging" },
  { id: "production", label: "Production (needs an approval for every test)" },
];

export default function LiveTarget({ busy, onSave, target }) {
  const [url, setUrl] = useState(target.target_url ?? "");
  const [environment, setEnvironment] = useState(target.target_environment ?? "staging");
  const [isPrivate, setIsPrivate] = useState(target.allow_private_dast);

  const submit = (event) => {
    event.preventDefault();
    onSave({ target_url: url.trim(), environment, allow_private: isPrivate, openapi_url: target.openapi_url });
  };

  return (
    <form onSubmit={submit} className="space-y-4" aria-label="Application to test">
      <div className="grid gap-4 md:grid-cols-2">
        <div className="space-y-2">
          <Label htmlFor="live-url">Address of the running application</Label>
          <Input id="live-url" type="url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://staging.example.com" required />
        </div>
        <div className="space-y-2">
          <Label htmlFor="live-environment">Environment</Label>
          <Select value={environment} onValueChange={setEnvironment}>
            <SelectTrigger id="live-environment"><SelectValue /></SelectTrigger>
            <SelectContent>
              {ENVIRONMENTS.map((e) => <SelectItem key={e.id} value={e.id}>{e.label}</SelectItem>)}
            </SelectContent>
          </Select>
        </div>
      </div>
      <div className="flex items-center gap-3">
        <Switch id="live-private" checked={isPrivate} onCheckedChange={setIsPrivate} />
        <Label htmlFor="live-private">It runs on a private network address</Label>
      </div>
      <Button type="submit" variant="outline" disabled={busy}>Save</Button>
    </form>
  );
}
