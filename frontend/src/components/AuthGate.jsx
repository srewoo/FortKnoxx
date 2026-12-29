import React, { useCallback, useEffect, useState } from "react";
import axios from "axios";
import { AuthContext } from "@/lib/auth";
import { API } from "@/lib/api";
import { rememberCsrf, retryAfterCsrf } from "@/lib/session";
import SignInCard from "./SignInCard";

// Session lives in an HttpOnly cookie set by the backend; the browser must
// send it on every cross-origin API call. The token itself is never stored
// in JS-readable storage.
axios.defaults.withCredentials = true;

// The server's message says how long to wait.
const throttled = (err) => (err?.response?.status === 429 ? err.response.data?.detail : null);

/** What the address bar says about a sign-in that came back, removed once read. */
function takeSignInResult() {
  const url = new URL(window.location.href);
  const result = { signinError: url.searchParams.get("signin_error"), signedOut: url.searchParams.has("signed_out") };
  if (result.signinError || result.signedOut) {
    url.searchParams.delete("signin_error");
    url.searchParams.delete("signed_out");
    window.history.replaceState(null, "", `${url.pathname}${url.search}`);
  }
  return result;
}

/**
 * Blocks the app until the backend confirms an authenticated session.
 * A 401 from any later request drops back to the sign-in form.
 */
export default function AuthGate({ children }) {
  const [state, setState] = useState("checking"); // checking | signed-in | signed-out
  const [me, setMe] = useState({ permissions: [] });
  const [config, setConfig] = useState(null);
  const [error, setError] = useState("");
  const [result] = useState(takeSignInResult);

  const check = useCallback(async () => {
    try {
      const { data } = await axios.get(`${API}/auth/me`);
      rememberCsrf(data.csrf_token);
      setMe(data);
      setState("signed-in");
    } catch (err) {
      // No answer at all is not "signed out": say so, or the form reads as a rejected session.
      const unreachable = err?.response ? "" : "Could not reach the FortKnoxx API. Check that the server is running, then sign in.";
      setError(throttled(err) || unreachable);
      setState("signed-out");
    }
  }, []);

  // Asked only when a form is about to be shown. Without an answer the token form is
  // offered, which every version of the server accepts.
  useEffect(() => {
    if (state !== "signed-out") return;
    axios.get(`${API}/auth/config`).then(
      (resp) => setConfig(resp.data),
      () => setConfig(null),
    );
  }, [state]);

  useEffect(() => {
    check();
    const id = axios.interceptors.response.use(
      (resp) => resp,
      (err) => {
        const url = err?.config?.url || "";
        if (err?.response?.status === 401 && !url.endsWith("/auth/session")) {
          rememberCsrf(null);
          setState("signed-out");
        }
        return err?.response?.status === 403 ? retryAfterCsrf(err) : Promise.reject(err);
      },
    );
    return () => axios.interceptors.response.eject(id);
  }, [check]);

  const signInWithToken = async (token) => {
    setError("");
    try {
      await axios.post(`${API}/auth/session`, { token });
      await check(); // loads role and permissions
      return true;
    } catch (err) {
      const rejected = err?.response?.status === 401 ? "That token was not accepted." : null;
      setError(throttled(err) || rejected || "Could not reach the FortKnoxx API.");
      return false;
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
  return <SignInCard config={config} error={error} onToken={signInWithToken} {...result} />;
}
