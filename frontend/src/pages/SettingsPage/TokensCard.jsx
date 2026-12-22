import { useCallback, useEffect, useState } from "react";
import axios from "axios";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { API } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";
import TokenForm from "./TokenForm";

const day = (iso) => (iso ? new Date(iso).toLocaleDateString() : "never");

function TokenRow({ onRevoke, repoNames, token }) {
  const repos = token.repo_ids?.length ? token.repo_ids.map((id) => repoNames[id] ?? id).join(", ") : "All";
  return (
    <TableRow>
      <TableCell className="font-medium">{token.name}</TableCell>
      <TableCell>{token.role.replace("_", " ")}</TableCell>
      <TableCell>{repos}</TableCell>
      <TableCell>{token.revoked_at ? "Revoked" : `Expires ${day(token.expires_at)}`}</TableCell>
      <TableCell className="text-right">
        {!token.revoked_at && (
          <Button variant="outline" size="sm" onClick={() => onRevoke(token)} data-testid={`revoke-token-${token.id}`}>
            Revoke
          </Button>
        )}
      </TableCell>
    </TableRow>
  );
}

function NewSecret({ onDismiss, secret }) {
  return (
    <div className="rounded-md border p-4 space-y-2" role="status">
      <p className="text-sm font-medium">Copy this token now. It won&apos;t be shown again.</p>
      <code className="block break-all text-sm" data-testid="new-token-secret">{secret}</code>
      <Button size="sm" variant="outline" onClick={onDismiss}>I&apos;ve copied it</Button>
    </div>
  );
}

export default function TokensCard() {
  const [tokens, setTokens] = useState([]);
  const [repositories, setRepositories] = useState([]);
  const [secret, setSecret] = useState("");
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const [t, r] = await Promise.all([axios.get(`${API}/tokens`), axios.get(`${API}/repositories`)]);
      setTokens(t.data.data ?? []);
      setRepositories(Array.isArray(r.data) ? r.data : []);
    } catch (error) {
      toast.error(`Could not load tokens: ${getErrorMessage(error)}`);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const create = async (body) => {
    setBusy(true);
    try {
      const { data } = await axios.post(`${API}/tokens`, body);
      setSecret(data.token);
      await load();
      return true;
    } catch (error) {
      toast.error(`Could not create the token: ${getErrorMessage(error)}`);
      return false;
    } finally {
      setBusy(false);
    }
  };

  const revoke = async (token) => {
    if (!window.confirm(`Revoke "${token.name}"? Anything using it stops working immediately.`)) return;
    try {
      await axios.post(`${API}/tokens/${token.id}/revoke`);
      await load();
    } catch (error) {
      toast.error(`Could not revoke the token: ${getErrorMessage(error)}`);
    }
  };

  const repoNames = Object.fromEntries(repositories.map((r) => [r.id, r.name]));
  return (
    <Card data-testid="tokens-card">
      <CardHeader>
        <CardTitle>Access tokens</CardTitle>
        <CardDescription>Give people, pipelines and agents their own token with only the access they need.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-6">
        {secret && <NewSecret secret={secret} onDismiss={() => setSecret("")} />}
        <TokenForm busy={busy} onCreate={create} repositories={repositories} />
        {tokens.length === 0 ? (
          <p className="text-sm text-muted-foreground">No tokens issued yet.</p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead><TableHead>Role</TableHead><TableHead>Repositories</TableHead>
                <TableHead>Status</TableHead><TableHead><span className="sr-only">Actions</span></TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {tokens.map((t) => <TokenRow key={t.id} token={t} repoNames={repoNames} onRevoke={revoke} />)}
            </TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}
