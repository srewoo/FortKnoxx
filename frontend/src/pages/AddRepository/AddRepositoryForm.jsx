import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

export default function AddRepositoryForm({ formData, handleSubmit, loading, navigate, setFormData }) {
  return (
    <Card>
      <CardContent className="pt-6">
        <form onSubmit={handleSubmit} className="space-y-6">
          <div className="space-y-2">
            <Label htmlFor="url">Repository URL</Label>
            <Input
              id="url"
              data-testid="repo-url-input"
              placeholder="https://github.com/username/repository"
              value={formData.url}
              onChange={(e) => setFormData({ ...formData, url: e.target.value })}
              required
            />
            <p className="text-xs text-muted-foreground">
              Enter the full URL of your GitHub or GitLab repository
            </p>
          </div>

          <div className="flex items-center space-x-2">
            <input
              type="checkbox"
              id="is_public"
              data-testid="is-public-checkbox"
              checked={formData.is_public}
              onChange={(e) => setFormData({ ...formData, is_public: e.target.checked, access_token: e.target.checked ? "" : formData.access_token })}
              className="w-4 h-4 rounded border-gray-300"
            />
            <Label htmlFor="is_public" className="cursor-pointer font-normal">
              This is a public repository (no access token required)
            </Label>
          </div>

          {!formData.is_public && (
            <div className="space-y-2">
              <Label htmlFor="token">Access Token</Label>
              <Input
                id="token"
                data-testid="repo-token-input"
                type="password"
                placeholder="ghp_xxxxxxxxxxxx or glpat-xxxxxxxxxxxx"
                value={formData.access_token}
                onChange={(e) => setFormData({ ...formData, access_token: e.target.value })}
                required={!formData.is_public}
              />
              <p className="text-xs text-muted-foreground">
                Personal Access Token with repo access (required for private repositories)
              </p>
            </div>
          )}

          <div className="space-y-2">
            <Label htmlFor="branch">Branch (Optional)</Label>
            <Input
              id="branch"
              data-testid="repo-branch-input"
              placeholder="main"
              value={formData.branch}
              onChange={(e) => setFormData({ ...formData, branch: e.target.value })}
            />
            <p className="text-xs text-muted-foreground">
              Leave empty to use the default branch
            </p>
          </div>

          <div className="flex gap-4">
            <Button type="submit" className="flex-1" disabled={loading} data-testid="submit-repo-btn">
              {loading ? "Adding..." : "Add Repository"}
            </Button>
            <Button type="button" variant="outline" onClick={() => navigate("/")} data-testid="cancel-btn">
              Cancel
            </Button>
          </div>
        </form>
      </CardContent>
    </Card>
  );
}
