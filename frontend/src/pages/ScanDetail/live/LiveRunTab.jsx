import { useState } from "react";
import axios from "axios";
import PageState from "@/components/states/PageState";
import { Button } from "@/components/ui/button";
import { API } from "@/lib/api";
import { Can } from "@/lib/auth";
import { getErrorMessage } from "@/lib/errors";
import { scanKind } from "@/lib/scanType";
import useResource from "@/lib/useResource";
import AccessTests from "./AccessTests";
import AgentRun from "./AgentRun";
import BrowserWork from "./BrowserWork";
import Checks from "./Checks";
import DataLeft from "./DataLeft";
import InjectionProofs from "./InjectionProofs";
import { Block, NOT_RECORDED } from "./parts";
import SignIns from "./SignIns";

const POLL_MS = 5000;

const COMPLETENESS = {
  COMPLETE: "Every check this run asked for ran to its end.",
  PARTIAL: "Some checks did not run to their end. The results are incomplete.",
};

/** What a cancel did, in the server's terms: marking a scan cancelled is not the same as stopping its traffic. */
export function cancelSentence(answer) {
  if (!answer) return "";
  if (answer.changed === false) return "The scan had already ended.";
  return answer.traffic_stopped
    ? "Cancelled. Requests to the application have stopped."
    : "Marked cancelled. The worker stops at its next checkpoint, so a few more requests may still be sent.";
}

function Cancel({ onDone, scanId }) {
  const [state, setState] = useState({ busy: false, said: "", error: "" });
  const cancel = async () => {
    setState({ busy: true, said: "", error: "" });
    try {
      const { data } = await axios.post(`${API}/scans/${scanId}/cancel`);
      setState({ busy: false, said: cancelSentence(data), error: "" });
      onDone();
    } catch (error) {
      setState({ busy: false, said: "", error: getErrorMessage(error) });
    }
  };
  return (
    <div className="flex flex-wrap items-center gap-3">
      <Button type="button" variant="outline" onClick={cancel} disabled={busyOrDone(state)} data-testid="run-cancel">Cancel this test</Button>
      {state.said && <p className="text-sm" role="status">{state.said}</p>}
      {state.error && <p className="text-sm text-destructive" role="alert">Could not cancel: {state.error}</p>}
    </div>
  );
}

const busyOrDone = (state) => state.busy || Boolean(state.said);

export function RunView({ ledger, onChanged, scan, scanId }) {
  const warnings = ledger.warnings;
  return (
    <div className="space-y-6" data-testid="live-run">
      {ledger.final ? (
        <p className="text-sm" role="status" data-testid="run-completeness">{COMPLETENESS[ledger.scan_completeness] ?? `Completeness: ${ledger.scan_completeness ?? NOT_RECORDED}`}</p>
      ) : (
        <div className="space-y-3">
          <p className="text-sm font-medium" role="status" data-testid="run-not-final">Not final: the test is still running. Nothing below is a result yet.</p>
          <Can permission="scan:stop"><Cancel onDone={onChanged} scanId={scanId} /></Can>
        </div>
      )}
      <DataLeft access={ledger.access} />
      {scanKind(scan) === "live" && <SignIns access={ledger.access} />}
      <Checks ledger={ledger} />
      {scanKind(scan) === "live" && <AccessTests access={ledger.access} />}
      <BrowserWork ledger={ledger} />
      <InjectionProofs injection={ledger.injection} />
      <AgentRun agent={ledger.agent} />
      <Block testId="run-warnings" title="Warnings">
        {warnings === null || warnings === undefined ? (
          <p className="text-sm text-muted-foreground">{NOT_RECORDED} for this scan.</p>
        ) : warnings.length === 0 ? (
          <p className="text-sm text-muted-foreground">The run recorded no warnings.</p>
        ) : (
          <ul className="list-disc pl-5 text-sm">{warnings.map((warning, index) => <li key={`${index}-${warning}`}>{warning}</li>)}</ul>
        )}
      </Block>
    </div>
  );
}

/** How a live or agent test ran: what it left behind, who was signed in, and what it did not do. */
export default function LiveRunTab({ scan, scanId }) {
  const resource = useResource(`${API}/scans/detail/${scanId}/coverage`, { pollMs: POLL_MS, poll: (data) => data?.final === false });
  return (
    <PageState resource={resource} what="How this test ran" notClean="This does not mean the test ran cleanly.">
      {(ledger) => <RunView ledger={ledger} onChanged={resource.reload} scan={scan} scanId={scanId} />}
    </PageState>
  );
}
