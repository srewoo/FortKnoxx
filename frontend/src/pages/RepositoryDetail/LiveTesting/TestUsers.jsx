import { useState } from "react";
import axios from "axios";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { getErrorMessage } from "@/lib/errors";
import { KINDS } from "./recipe";
import TestUserForm from "./TestUserForm";

const ROLE_NAMES = { admin: "Administrator", user: "Normal user" };
const kindOf = (user) => KINDS.find((k) => k.id === user.recipe?.kind)?.label ?? user.recipe?.kind;

function UserRow({ onDelete, onTest, result, user }) {
  return (
    <TableRow>
      <TableCell className="font-medium">{user.name}</TableCell>
      <TableCell>{ROLE_NAMES[user.role] ?? user.role}{user.app_tenant ? ` · tenant ${user.app_tenant}` : ""}</TableCell>
      <TableCell>{kindOf(user)}{user.recipe?.totp_secret && ", two-factor"}</TableCell>
      <TableCell role="status" className={result && !result.ok && !result.busy ? "text-destructive" : ""}>
        {result?.busy ? "Signing in…" : result ? (result.ok ? "Works" : result.error) : ""}
      </TableCell>
      <TableCell className="space-x-2 text-right">
        <Button size="sm" variant="outline" onClick={() => onTest(user)} aria-label={`Try the login of ${user.name}`}>Try login</Button>
        <Button size="sm" variant="outline" onClick={() => onDelete(user)} aria-label={`Delete ${user.name}`}>Delete</Button>
      </TableCell>
    </TableRow>
  );
}

// ``onChanged`` reloads the list after a change.
export default function TestUsers({ onChanged, targetUrl, url, users }) {
  const [busy, setBusy] = useState(false);
  const [results, setResults] = useState({});

  const create = async (body) => {
    setBusy(true);
    try {
      await axios.post(url, body);
      await onChanged();
      return true;
    } catch (error) {
      toast.error(`Could not add the test user: ${getErrorMessage(error)}`);
      return false;
    } finally {
      setBusy(false);
    }
  };

  const test = async (user) => {
    const show = (result) => setResults((all) => ({ ...all, [user.id]: result }));
    show({ busy: true });
    try {
      show((await axios.post(`${url}/${user.id}/test`)).data);
    } catch (error) {
      show({ ok: false, error: getErrorMessage(error) });
    }
  };

  const remove = async (user) => {
    if (!window.confirm(`Delete the test user ${user.name}?`)) return;
    try {
      await axios.delete(`${url}/${user.id}`);
      await onChanged();
    } catch (error) {
      toast.error(`Could not delete the test user: ${getErrorMessage(error)}`);
    }
  };

  return (
    <div className="space-y-6">
      <p className="text-sm text-muted-foreground">
        Add at least two normal users, each with some data of their own. The test checks whether one can reach what belongs
        to the other. With an administrator it also checks admin functions. Use accounts made for testing, never real ones.
      </p>
      {users.length > 0 && (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Name</TableHead><TableHead>Role</TableHead><TableHead>Signs in with</TableHead>
              <TableHead>Login</TableHead><TableHead><span className="sr-only">Actions</span></TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {users.map((u) => <UserRow key={u.id} user={u} result={results[u.id]} onDelete={remove} onTest={test} />)}
          </TableBody>
        </Table>
      )}
      <TestUserForm busy={busy} onCreate={create} targetUrl={targetUrl} />
    </div>
  );
}
