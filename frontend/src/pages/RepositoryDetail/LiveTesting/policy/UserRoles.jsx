import { useState } from "react";
import axios from "axios";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { getErrorMessage } from "@/lib/errors";

function UserRole({ onChanged, url, user }) {
  const [role, setRole] = useState(user.role ?? "user");
  const [tenant, setTenant] = useState(user.app_tenant ?? "");
  const [state, setState] = useState({ busy: false, error: "" });
  const changed = role !== (user.role ?? "user") || tenant !== (user.app_tenant ?? "");

  const save = async () => {
    setState({ busy: true, error: "" });
    try {
      await axios.patch(`${url}/${user.id}`, { role: role.trim(), app_tenant: tenant.trim() || null });
      setState({ busy: false, error: "" });
      onChanged();
    } catch (error) {
      setState({ busy: false, error: getErrorMessage(error) });
    }
  };

  return (
    <li className="flex flex-wrap items-center gap-2" data-testid={`user-role-${user.id}`}>
      <span className="w-32 truncate text-sm font-medium">{user.name}</span>
      <Input aria-label={`Role of ${user.name}`} className="w-36" value={role} maxLength={40} onChange={(e) => setRole(e.target.value.toLowerCase())} />
      <Input aria-label={`Tenant of ${user.name} in your application`} className="w-36" placeholder="Tenant (optional)" value={tenant} maxLength={64} onChange={(e) => setTenant(e.target.value)} />
      <Button type="button" variant="outline" size="sm" disabled={!changed || state.busy || !role.trim()} onClick={save}>Save</Button>
      {state.error && <span className="text-sm text-destructive" role="alert">{state.error}</span>}
    </li>
  );
}

/** A test user's role and tenant decide what the declaration expects of them. */
export default function UserRoles({ onChanged, url, users }) {
  if (users.length === 0) return <p className="text-sm text-muted-foreground">Add test users first, under Test users.</p>;
  return (
    <div className="space-y-2" data-testid="user-roles">
      <p className="text-xs text-muted-foreground">The two users compared with each other must have the same role and tenant. A change takes effect at the next test.</p>
      <ul className="space-y-2">{users.map((user) => <UserRole key={user.id} user={user} url={url} onChanged={onChanged} />)}</ul>
    </div>
  );
}
