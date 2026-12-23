import { Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { isRepositoryUrl } from "@/lib/gitConnections";

const PROVIDER_NAMES = { github: "GitHub", gitlab: "GitLab" };

function SavedToken({ connection, onUseOther }) {
  const provider = PROVIDER_NAMES[connection.provider] || connection.provider;
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2" data-testid="saved-git-token">
      <p className="text-sm">
        Using the {provider} token saved in Settings
        {connection.username && <span className="text-muted-foreground"> ({connection.username})</span>}
      </p>
      <Button type="button" variant="ghost" size="sm" onClick={onUseOther} data-testid="use-other-token-btn">
        Use a different token
      </Button>
    </div>
  );
}

/** Asks for a token only when Settings has none for this repository's host. */
export default function AccessTokenField({ connection, connections, formData, setFormData }) {
  if (connections === null) return null;
  if (connection && !formData.use_other_token) {
    return <SavedToken connection={connection} onUseOther={() => setFormData({ ...formData, use_other_token: true })} />;
  }
  if (connections.length > 0 && !isRepositoryUrl(formData.url)) {
    return (
      <p className="text-sm text-muted-foreground" data-testid="saved-git-token-hint">
        Private repositories use the token saved in Settings, if there is one for that Git server.
      </p>
    );
  }
  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between gap-2">
        <Label htmlFor="token">Access Token</Label>
        {connection && (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={() => setFormData({ ...formData, use_other_token: false, access_token: "" })}
            data-testid="use-saved-token-btn"
          >
            Use the saved token
          </Button>
        )}
      </div>
      <Input
        id="token"
        data-testid="repo-token-input"
        type="password"
        // Stops browsers filling in an unrelated saved password.
        autoComplete="new-password"
        placeholder="ghp_xxxxxxxxxxxx or glpat-xxxxxxxxxxxx"
        value={formData.access_token}
        onChange={(e) => setFormData({ ...formData, access_token: e.target.value })}
        required
      />
      <p className="text-xs text-muted-foreground">
        {connection ? (
          "Used for this repository only, instead of the saved token."
        ) : (
          <>
            Used for this repository only. To enter it once for all repositories, add it in{" "}
            <Link to="/settings" className="underline">Settings</Link> under Git Integrations.
          </>
        )}
      </p>
    </div>
  );
}
