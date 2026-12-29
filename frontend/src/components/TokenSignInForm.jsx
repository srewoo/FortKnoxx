import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

/** `onToken` resolves true when the token was accepted. */
export default function TokenSignInForm({ onToken, error }) {
  const [token, setToken] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const submit = async (event) => {
    event.preventDefault();
    setSubmitting(true);
    try {
      if (await onToken(token.trim())) setToken("");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-4">
      <div className="space-y-2">
        <Label htmlFor="api-token">API token</Label>
        <Input
          id="api-token"
          type="password"
          autoComplete="current-password"
          value={token}
          onChange={(e) => setToken(e.target.value)}
          aria-invalid={Boolean(error)}
          aria-describedby={error ? "api-token-error" : undefined}
          required
          minLength={16}
        />
        {error && (
          <p id="api-token-error" className="text-sm text-destructive" role="alert">
            {error}
          </p>
        )}
      </div>
      <Button type="submit" className="w-full" disabled={submitting || token.trim().length < 16}>
        {submitting ? "Signing in…" : "Sign in"}
      </Button>
    </form>
  );
}
