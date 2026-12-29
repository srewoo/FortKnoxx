import { useEffect, useRef, useState } from "react";
import axios from "axios";
import { AlertTriangle, Copy, Download, Loader2, Wrench } from "lucide-react";
import { Button } from "@/components/ui/button";
import { API } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";
import DiffView from "./DiffView";
import OpenPullRequest from "./OpenPullRequest";
import { headline, patchName, TONES } from "./fixText";
import VerificationSteps from "./VerificationSteps";

function savePatch(diff, name) {
  const url = URL.createObjectURL(new Blob([diff], { type: "text/x-diff" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function Warnings({ warnings }) {
  if (!Array.isArray(warnings) || warnings.length === 0) return null;
  return (
    <div role="alert" className="rounded-md border border-amber-500/50 p-3 text-sm" data-testid="fix-warnings">
      <p className="flex items-center gap-2 font-medium"><AlertTriangle className="h-4 w-4" />Read these lines before using the patch</p>
      <ul className="mt-1 list-disc pl-5">
        {warnings.map((warning, index) => (
          <li key={index} className="break-all">
            {String(warning?.rule ?? "unnamed rule")}{warning?.line ? `, line ${warning.line}` : ""}: <code>{String(warning?.match ?? "")}</code>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** What came back for one finding: the verdict sentence, the steps, the warnings, the patch. */
export function FixResult({ finding, result }) {
  const [copied, setCopied] = useState("");
  const top = headline(result);
  const Icon = top.icon;
  const diff = typeof result.diff === "string" ? result.diff : "";
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(diff);
      setCopied("Copied.");
    } catch {
      setCopied("Could not copy. Select the text or download the patch.");
    }
  };
  return (
    <div className="space-y-3 rounded-lg border p-4" data-testid="fix-result">
      <div>
        <p className={`flex items-start gap-2 font-semibold ${TONES[top.tone]}`} data-testid="fix-headline">
          <Icon className="mt-0.5 h-5 w-5 shrink-0" /><span>{top.text}</span>
        </p>
        {top.detail && <p className="mt-1 text-sm break-words" data-testid="fix-reason">{top.detail}</p>}
        <p className="mt-1 text-xs text-muted-foreground">
          Written by {result.provider || "a model"}{result.model ? ` (${result.model})` : ""}{result.cached ? ", reused from an earlier request" : ""}. A person must read it before it is used.
        </p>
      </div>
      <VerificationSteps verification={result.verification} />
      <Warnings warnings={result.safety_warnings} />
      {diff ? (
        <>
          <DiffView diff={diff} />
          <div className="flex flex-wrap items-center gap-2">
            <Button type="button" variant="outline" size="sm" onClick={copy} data-testid="fix-copy"><Copy className="mr-2 h-4 w-4" />Copy patch</Button>
            <Button type="button" variant="outline" size="sm" onClick={() => savePatch(diff, patchName(finding))} data-testid="fix-download"><Download className="mr-2 h-4 w-4" />Download .patch</Button>
            <span role="status" className="text-sm text-muted-foreground">{copied}</span>
          </div>
        </>
      ) : (
        <p className="text-sm text-muted-foreground" data-testid="fix-no-diff">No patch was returned.</p>
      )}
      {diff && result.patch_hash && <OpenPullRequest finding={finding} patchHash={result.patch_hash} />}
    </div>
  );
}

/**
 * Asks the server for a patch and shows what it checked about it. There is no
 * "apply": a person reads the patch, and may copy it, download it or open a pull request with it.
 */
export default function ProposedFix({ finding, model, provider, providerLabel }) {
  const [state, setState] = useState({ phase: "idle" });
  const alive = useRef(true);
  useEffect(() => () => { alive.current = false; }, []);

  const propose = async () => {
    setState({ phase: "running" });
    try {
      const response = await axios.post(`${API}/autofix`, { vulnerability_id: finding.id, provider, model: model || null });
      if (alive.current) setState({ phase: "done", result: response.data ?? {} });
    } catch (error) {
      if (alive.current) setState({ phase: "error", error: getErrorMessage(error) });
    }
  };

  const running = state.phase === "running";
  return (
    <div className="space-y-3" data-testid="proposed-fix">
      <div className="flex flex-wrap items-center gap-3">
        <Button type="button" variant="outline" onClick={propose} disabled={running} data-testid={`propose-fix-btn-${finding.id}`}>
          {running ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Wrench className="mr-2 h-4 w-4" />}
          Propose a fix (sends this code to {providerLabel || provider || "the AI provider"})
        </Button>
        {running && <span role="status" className="text-sm text-muted-foreground">Cloning and asking the model. This can take a few minutes.</span>}
      </div>
      {state.phase === "error" && (
        <p role="alert" className="text-sm text-destructive break-words" data-testid="fix-error">No fix was proposed. {state.error}</p>
      )}
      {state.phase === "done" && <FixResult finding={finding} result={state.result} />}
    </div>
  );
}
