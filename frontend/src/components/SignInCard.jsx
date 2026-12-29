import { useState } from "react";
import { Lock } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { API } from "@/lib/api";
import TokenSignInForm from "./TokenSignInForm";

// The server only ever sends one of these codes; anything else gets the general line.
const REFUSALS = {
  provider_unreachable: "The sign-in provider could not be reached. Try again.",
  provider_refused: "The sign-in provider did not sign you in.",
  state_mismatch: "That sign-in had expired or was started in another browser. Try again.",
  invalid_token: "The sign-in provider's answer could not be verified. Ask your administrator to check the logs.",
  mfa_required: "Multi-factor authentication is required. Turn it on at your sign-in provider, then try again.",
  no_role: "Your account has no access to FortKnoxx yet. Ask an administrator to give you a role.",
  disabled: "Your FortKnoxx account is disabled. Ask an administrator.",
  group_overage: "Your provider sends too many groups to read. An administrator should use app roles instead.",
  multiple_tenants: "Your groups belong to more than one tenant. Ask an administrator to fix them.",
  rate_limited: "Too many sign-in attempts. Wait a minute and try again.",
};

function SsoButton({ sso }) {
  if (sso.status === "unreachable") {
    return (
      <p className="text-sm text-destructive" role="status">
        {sso.name} cannot be reached right now. Reload to try again.
      </p>
    );
  }
  const next = encodeURIComponent(`${window.location.pathname}${window.location.search}`);
  return (
    <Button asChild className="w-full">
      {/* A full page load: the provider's pages replace ours and send the browser back. */}
      <a href={`${API}/auth/oidc/login?next=${next}`} data-testid="sso-sign-in">Sign in with {sso.name}</a>
    </Button>
  );
}

export default function SignInCard({ config, signinError, signedOut, error, onToken }) {
  const [disclosed, setDisclosed] = useState(false);
  const sso = config?.sso?.enabled ? config.sso : null;
  const tokens = config?.token_login !== false;
  const refusal = signinError ? REFUSALS[signinError] ?? "Sign-in failed. Try again." : null;
  const form = <TokenSignInForm onToken={onToken} error={error} />;

  return (
    <div className="min-h-screen flex items-center justify-center bg-background px-4">
      <Card className="w-full max-w-md">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Lock className="h-5 w-5" aria-hidden="true" /> Sign in to FortKnoxx
          </CardTitle>
          {!sso && (
            <CardDescription>
              Paste an API token. On a fresh install the server writes one to{" "}
              <code>backend/.fortknoxx_admin_token</code>.
            </CardDescription>
          )}
        </CardHeader>
        <CardContent className="space-y-4">
          {refusal && <p className="text-sm text-destructive" role="alert">{refusal}</p>}
          {signedOut && sso && (
            <p className="text-sm text-muted-foreground">
              You are signed out of FortKnoxx. {sso.name} may still be signed in, so signing in again may not
              ask for your password.
            </p>
          )}
          {sso && <SsoButton sso={sso} />}
          {sso && config.mfa_required_for_sso && (
            <p className="text-sm text-muted-foreground">Multi-factor authentication is required for single sign-on.</p>
          )}
          {tokens && !sso && form}
          {tokens && sso && (
            <details onToggle={(e) => setDisclosed(e.currentTarget.open)} open={disclosed || Boolean(error)}>
              <summary className="cursor-pointer py-2 text-sm font-medium">Use an API token instead</summary>
              <div className="pt-2">{form}</div>
            </details>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
