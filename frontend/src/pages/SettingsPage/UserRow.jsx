import axios from "axios";
import { Button } from "@/components/ui/button";
import { TableCell, TableRow } from "@/components/ui/table";
import { API } from "@/lib/api";

const ROLES = ["admin", "security_lead", "developer", "auditor"];
const RESTRICTED = new Set(["developer", "auditor"]);
const day = (iso) => (iso ? new Date(iso).toLocaleDateString() : "never");
const roleName = (role) => (role ? role.replace("_", " ") : "no access");

function Repositories({ user, repositories, editable, onChange }) {
  if (!RESTRICTED.has(user.role)) return user.role ? "All" : "None";
  const held = user.repo_ids ?? [];
  const names = repositories.filter((r) => held.includes(r.id)).map((r) => r.name).join(", ") || "None";
  if (!editable) return names;
  const toggle = (id) => onChange(held.includes(id) ? held.filter((x) => x !== id) : [...held, id]);
  return (
    <details>
      <summary className="cursor-pointer py-1">{names}</summary>
      {repositories.map((repo) => (
        <label key={repo.id} className="flex items-center gap-2 py-1 text-sm">
          <input type="checkbox" checked={held.includes(repo.id)} onChange={() => toggle(repo.id)} />
          {repo.name}
        </label>
      ))}
    </details>
  );
}

function Role({ user, editable, onChange }) {
  if (!editable) return roleName(user.role);
  return (
    <select
      aria-label={`Role of ${user.name || user.email || user.id}`}
      className="h-8 rounded-md border bg-background px-2 text-sm"
      value={user.role ?? ""}
      onChange={(e) => onChange(e.target.value)}
    >
      {!user.role && <option value="">no access</option>}
      {ROLES.map((role) => <option key={role} value={role}>{roleName(role)}</option>)}
    </select>
  );
}

export default function UserRow({ user, repositories, can, change }) {
  const url = `${API}/users/${user.id}`;
  const patch = (body) => change(() => axios.patch(url, body));
  const remove = () => {
    const question = "Delete this user? Their name and e-mail are erased and their sessions and tokens end.";
    if (window.confirm(question)) change(() => axios.delete(url));
  };

  return (
    <TableRow>
      <TableCell>
        <div className="font-medium">{user.name || "Erased user"}</div>
        <div className="text-muted-foreground">{user.email}</div>
        {user.disabled_at && <div className="text-destructive">Disabled</div>}
      </TableCell>
      <TableCell><Role user={user} editable={can("user:update")} onChange={(role) => patch({ role })} /></TableCell>
      <TableCell>
        <Repositories user={user} repositories={repositories} editable={can("user:update")} onChange={(ids) => patch({ repo_ids: ids })} />
      </TableCell>
      <TableCell>{day(user.last_login_at)}</TableCell>
      <TableCell className="text-right space-x-2">
        {can("user:update") && (
          <Button variant="outline" size="sm" onClick={() => patch({ disabled: !user.disabled_at })}>
            {user.disabled_at ? "Enable" : "Disable"}
          </Button>
        )}
        {can("user:delete") && <Button variant="ghost" size="sm" onClick={remove}>Delete</Button>}
      </TableCell>
    </TableRow>
  );
}
