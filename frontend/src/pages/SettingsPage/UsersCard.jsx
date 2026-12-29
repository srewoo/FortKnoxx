import { useCallback, useEffect, useState } from "react";
import axios from "axios";
import { toast } from "sonner";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { API } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { getErrorMessage } from "@/lib/errors";
import UserRow from "./UserRow";

export default function UsersCard() {
  const { can } = useAuth();
  const [users, setUsers] = useState([]);
  const [repositories, setRepositories] = useState([]);
  const [more, setMore] = useState(false);

  const load = useCallback(async () => {
    try {
      const [u, r] = await Promise.all([axios.get(`${API}/users`), axios.get(`${API}/repositories`)]);
      setUsers(u.data.data ?? []);
      setMore(Boolean(u.data.meta?.next_cursor));
      setRepositories(Array.isArray(r.data) ? r.data : []);
    } catch (error) {
      toast.error(`Could not load users: ${getErrorMessage(error)}`);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  const change = async (request) => {
    try {
      await request();
    } catch (error) {
      toast.error(`Could not change the user: ${getErrorMessage(error)}`);
    }
    await load();
  };

  return (
    <Card data-testid="users-card">
      <CardHeader>
        <CardTitle>Users</CardTitle>
        <CardDescription>
          People appear here after their first single sign-on. Removing someone at your provider does not end an
          open session here: disable them to stop their access at once.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {users.length === 0 ? (
          <p className="text-sm text-muted-foreground">No one has signed in with single sign-on yet.</p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Person</TableHead><TableHead>Role</TableHead><TableHead>Repositories</TableHead>
                <TableHead>Last sign-in</TableHead><TableHead><span className="sr-only">Actions</span></TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {users.map((user) => (
                <UserRow key={user.id} user={user} repositories={repositories} can={can} change={change} />
              ))}
            </TableBody>
          </Table>
        )}
        {more && <p className="text-sm text-muted-foreground">Only the first 50 users are shown; the API pages the rest.</p>}
      </CardContent>
    </Card>
  );
}
