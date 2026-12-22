import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Separator } from "@/components/ui/separator";
import { CheckCircle, Trash2, XCircle } from "lucide-react";

export default function ScannerTokenFields({ apiKeyStatus, apiKeys, deleteApiKey, setApiKeys }) {
  return (
    <>
      <Separator className="my-4" />
      <div className="font-semibold text-sm text-muted-foreground">Scanner Tokens</div>

      <div className="space-y-2">
        <Label htmlFor="github">GitHub Token</Label>
        <div className="flex gap-2">
          <Input
            id="github"
            type="password"
            placeholder={apiKeyStatus.github_token ? "••••••••••••••••" : "ghp_..."}
            value={apiKeys.github_token}
            onChange={(e) => setApiKeys({ ...apiKeys, github_token: e.target.value })}
            className="flex-1"
          />
          {apiKeyStatus.github_token && (
            <Button variant="destructive" size="icon" onClick={() => deleteApiKey("github_token")}>
              <Trash2 className="h-4 w-4" />
            </Button>
          )}
        </div>
        <div className="flex items-center gap-2 text-sm">
          {apiKeyStatus.github_token ? (
            <><CheckCircle className="h-4 w-4 text-green-500" /> Configured</>
          ) : (
            <><XCircle className="h-4 w-4 text-gray-400" /> Optional - higher rate limits for GitHub API</>
          )}
        </div>
      </div>

      <div className="space-y-2">
        <Label htmlFor="snyk">Snyk Token</Label>
        <div className="flex gap-2">
          <Input
            id="snyk"
            type="password"
            placeholder={apiKeyStatus.snyk_token ? "••••••••••••••••" : "Enter Snyk token..."}
            value={apiKeys.snyk_token}
            onChange={(e) => setApiKeys({ ...apiKeys, snyk_token: e.target.value })}
            className="flex-1"
          />
          {apiKeyStatus.snyk_token && (
            <Button variant="destructive" size="icon" onClick={() => deleteApiKey("snyk_token")}>
              <Trash2 className="h-4 w-4" />
            </Button>
          )}
        </div>
        <div className="flex items-center gap-2 text-sm">
          {apiKeyStatus.snyk_token ? (
            <><CheckCircle className="h-4 w-4 text-green-500" /> Configured</>
          ) : (
            <><XCircle className="h-4 w-4 text-gray-400" /> Optional - for Snyk scanner</>
          )}
        </div>
      </div>
    </>
  );
}
