import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { BACKEND_URL } from "@/lib/api";
import { Can } from "@/lib/auth";

function CopyValue({ label, value }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
    } catch {
      setCopied(false); // The value stays visible to select by hand.
    }
  };
  return (
    <div className="space-y-1">
      <div className="text-sm font-medium">{label}</div>
      <div className="flex items-center gap-2">
        <code className="block flex-1 break-all rounded-md border px-3 py-2 text-sm">{value}</code>
        <Button size="sm" variant="outline" onClick={copy} aria-label={`Copy ${label}`}>{copied ? "Copied" : "Copy"}</Button>
      </div>
    </div>
  );
}

function Instructions({ provider }) {
  return provider === "gitlab" ? (
    <p className="text-sm text-muted-foreground">
      In GitLab, open Settings, Webhooks. Add the address as URL and the secret as Secret token, then tick Merge request
      events and Push events.
    </p>
  ) : (
    <p className="text-sm text-muted-foreground">
      In GitHub, open Settings, Webhooks, Add webhook. Add the address as Payload URL and the secret, choose the content
      type application/json, then select Pull requests and Pushes.
    </p>
  );
}

// Setup of the webhook that starts a scan for every pull request.
export default function PullRequestChecks({ busy, checks, onDisable, onEnable, provider }) {
  const [scanOnPush, setScanOnPush] = useState(false);
  const kind = provider === "gitlab" ? "merge request" : "pull request";
  if (checks.enabled) {
    return (
      <div className="space-y-4">
        <CopyValue label="Webhook address" value={`${BACKEND_URL}${checks.path}`} />
        {checks.secret && (
          <div role="status" className="space-y-1">
            <CopyValue label="Secret" value={checks.secret} />
            <p className="text-sm">Copy the secret now. It won&apos;t be shown again.</p>
          </div>
        )}
        <Instructions provider={provider} />
        <Can permission="webhook:manage">
          <Button variant="outline" onClick={onDisable} disabled={busy}>Switch off</Button>
        </Can>
      </div>
    );
  }
  return (
    <div className="space-y-4">
      <p className="text-sm text-muted-foreground">
        Every {kind} is scanned, and only problems it adds are reported. High and critical ones fail the check. The
        repository&apos;s Git token needs permission to write commit statuses and comments.
      </p>
      <Can permission="webhook:manage" fallback={<p className="text-sm">Ask a security lead to switch this on.</p>}>
        <div className="flex items-center gap-3">
          <Switch id="scan-on-push" checked={scanOnPush} onCheckedChange={setScanOnPush} />
          <Label htmlFor="scan-on-push">Also scan the whole repository after each push to its branch</Label>
        </div>
        <Button onClick={() => onEnable(scanOnPush)} disabled={busy}>Switch on {kind} checks</Button>
      </Can>
    </div>
  );
}
