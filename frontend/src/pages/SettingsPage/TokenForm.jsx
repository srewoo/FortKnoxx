import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";

const ROLES = [
  { id: "auditor", label: "Auditor: read only, chosen repositories" },
  { id: "developer", label: "Developer: scan and triage chosen repositories" },
  { id: "security_lead", label: "Security lead: all repositories, approvals" },
  { id: "admin", label: "Admin: everything in this tenant" },
];
const NEEDS_REPOS = new Set(["auditor", "developer"]);

export default function TokenForm({ busy, onCreate, repositories, roles }) {
  const [name, setName] = useState("");
  const offered = roles ? ROLES.filter((r) => roles.includes(r.id)) : ROLES;
  const [role, setRole] = useState(() => (offered.some((r) => r.id === "developer") ? "developer" : offered[0]?.id));
  const [repoIds, setRepoIds] = useState([]);
  const needsRepos = NEEDS_REPOS.has(role);

  const toggle = (id) => setRepoIds((ids) => (ids.includes(id) ? ids.filter((x) => x !== id) : [...ids, id]));

  const submit = async (event) => {
    event.preventDefault();
    const created = await onCreate({ name: name.trim(), role, repo_ids: needsRepos ? repoIds : [] });
    if (created) {
      setName("");
      setRepoIds([]);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-4">
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <div className="space-y-2">
          <Label htmlFor="token-name">Name</Label>
          <Input id="token-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="CI pipeline" maxLength={100} required />
        </div>
        <div className="space-y-2">
          <Label htmlFor="token-role">Role</Label>
          <Select value={role} onValueChange={setRole}>
            <SelectTrigger id="token-role"><SelectValue /></SelectTrigger>
            <SelectContent>
              {offered.map((r) => <SelectItem key={r.id} value={r.id}>{r.label}</SelectItem>)}
            </SelectContent>
          </Select>
        </div>
      </div>
      {needsRepos && (
        <fieldset className="space-y-2">
          <legend className="text-sm font-medium">Repositories this token can see</legend>
          {repositories.length === 0 && <p className="text-sm text-muted-foreground">Add a repository first.</p>}
          {repositories.map((repo) => (
            <label key={repo.id} className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={repoIds.includes(repo.id)} onChange={() => toggle(repo.id)} />
              {repo.name}
            </label>
          ))}
        </fieldset>
      )}
      <Button type="submit" disabled={busy || !name.trim() || (needsRepos && repoIds.length === 0)}>
        {busy ? "Creating…" : "Create token"}
      </Button>
    </form>
  );
}
