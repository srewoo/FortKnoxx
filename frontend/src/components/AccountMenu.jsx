import { Link } from "react-router-dom";
import axios from "axios";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { API } from "@/lib/api";
import { useAuth } from "@/lib/auth";

const goTo = (path) => window.location.assign(path);

/** Who is signed in, their own tokens, and the way out. */
export default function AccountMenu({ leave = goTo }) {
  const { auth_method: method, role, user, can } = useAuth();
  // Nothing to sign out of when authentication is switched off.
  if (method !== "sso" && method !== "token") return null;

  const signOut = async () => {
    try {
      await axios.delete(`${API}/auth/session`);
      leave("/?signed_out=1");
    } catch {
      toast.error("Could not sign out: the server did not confirm it. Try again.");
    }
  };

  return (
    <div className="flex flex-wrap items-center gap-3 text-sm" data-testid="account-menu">
      <span className="text-muted-foreground">
        {user && <span className="font-medium text-foreground">{user.name || user.email} </span>}
        {role?.replace("_", " ")}
      </span>
      {user && can("token:self") && (
        <Link to="/my-tokens" className="inline-flex min-h-8 items-center font-medium hover:text-primary">
          My tokens
        </Link>
      )}
      <Button variant="outline" size="sm" onClick={signOut}>Sign out</Button>
    </div>
  );
}
