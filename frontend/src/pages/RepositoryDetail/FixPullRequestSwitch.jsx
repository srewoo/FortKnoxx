import { useEffect, useState } from "react";
import axios from "axios";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { API } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { getErrorMessage } from "@/lib/errors";

/** Per repository: may a person open a pull request from a proposed patch. Off until switched on. */
export default function FixPullRequestSwitch({ repoId }) {
  const url = `${API}/repositories/${repoId}/fix-pull-requests`;
  const [state, setState] = useState(null);
  const [problem, setProblem] = useState("");
  const { can } = useAuth();

  useEffect(() => {
    let alive = true;
    axios.get(url)
      .then(({ data }) => alive && setState(data))
      .catch((error) => alive && setProblem(getErrorMessage(error)));
    return () => { alive = false; };
  }, [url]);

  const change = async (enabled) => {
    setProblem("");
    try {
      setState((await axios.put(url, { enabled })).data);
    } catch (error) {
      setProblem(getErrorMessage(error));
    }
  };

  return (
    <div className="space-y-2" data-testid="fix-pr-switch">
      <h3 className="font-medium">Pull requests with proposed fixes (experimental)</h3>
      {state && !state.installed && (
        <p className="text-sm text-muted-foreground">
          Off for this installation. An operator switches it on with FORTKNOXX_EXPERIMENTAL=fix_pull_requests.
        </p>
      )}
      {state?.installed && (
        <div className="flex items-center gap-3">
          <Switch id="fix-pr" checked={Boolean(state.enabled)} onCheckedChange={change} disabled={!can("fix:configure")} />
          <Label htmlFor="fix-pr">
            Let an admin or security lead open a draft pull request from a patch the scanner no longer reports
          </Label>
        </div>
      )}
      {problem && <p role="alert" className="text-sm text-destructive">{problem}</p>}
    </div>
  );
}
