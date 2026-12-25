import React, { useCallback, useEffect, useState } from "react";
import axios from "axios";
import { Lock } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { AuthContext } from "@/lib/auth";

const API = `${process.env.REACT_APP_BACKEND_URL}/api`;

// Session lives in an HttpOnly cookie set by the backend; the browser must
// send it on every cross-origin API call. The token itself is never stored
// in JS-readable storage.
axios.defaults.withCredentials = true;

// The server's message says how long to wait.
const throttled = (err) => (err?.response?.status === 429 ? err.response.data?.detail : null);

/**
 * Blocks the app until the backend confirms an authenticated session.
 * A 401 from any later request drops back to the sign-in form.
 */
export default function AuthGate({ children }) {
  const [state, setState] = useState("checking"); // checking | signed-in | signed-out
  const [me, setMe] = useState({ permissions: [] });
  const [token, setToken] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const check = useCallback(async () => {
    try {
      const { data } = await axios.get(`${API}/auth/me`);
      setMe(data);
      setState("signed-in");
    } catch (err) {
      // No answer at all is not "signed out": say so, or the form reads as a rejected session.
      const unreachable = err?.response ? "" : "Could not reach the FortKnoxx API. Check that the server is running, then sign in.";
      setError(throttled(err) || unreachable);
      setState("signed-out");
    }
  }, []);

  useEffect(() => {
    check();
    const id = axios.interceptors.response.use(
      (resp) => resp,
      (err) => {
        const url = err?.config?.url || "";
        if (err?.response?.status === 401 && !url.endsWith("/auth/session")) {
          setState("signed-out");
        }
        return Promise.reject(err);
      },
    );
    return () => axios.interceptors.response.eject(id);
  }, [check]);

  const submit = async (event) => {
    event.preventDefault();
    setSubmitting(true);
    setError("");
    try {
      await axios.post(`${API}/auth/session`, { token: token.trim() });
      setToken("");
      await check(); // loads role and permissions
    } catch (err) {
      const rejected = err?.response?.status === 401 ? "That token was not accepted." : null;
      setError(throttled(err) || rejected || "Could not reach the FortKnoxx API.");
    } finally {
      setSubmitting(false);
    }
  };

  if (state === "signed-in") return <AuthContext.Provider value={me}>{children}</AuthContext.Provider>;
  if (state === "checking") {
    return (
      <div className="min-h-screen flex items-center justify-center text-muted-foreground" role="status">
        Connecting to FortKnoxx…
      </div>
    );
  }

  return (
    <div className="min-h-screen flex items-center justify-center bg-background px-4">
      <Card className="w-full max-w-md">
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Lock className="h-5 w-5" aria-hidden="true" /> Sign in to FortKnoxx
          </CardTitle>
          <CardDescription>
            Paste an API token. On a fresh install the server writes one to{" "}
            <code>backend/.fortknoxx_admin_token</code>.
          </CardDescription>
        </CardHeader>
        <CardContent>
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
        </CardContent>
      </Card>
    </div>
  );
}
