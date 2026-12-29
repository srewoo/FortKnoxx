import { Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Can } from "@/lib/auth";
import { liveTestSentence } from "@/lib/status";
import AccessMatrix from "./AccessMatrix";
import Approvals from "./Approvals";

/** What the line beside the Run button says. Only a completed test reads as finished. */
export function runSentence({ isProduction = false, isReady, isRunning, mayAttack = false, mayWrite = false, started }) {
  if (started) return isRunning ? "The test is running." : liveTestSentence(started.status);
  if (!isReady) return "Needs the address and two normal test users.";
  if (!isProduction || mayWrite) {
    return "Creates its own data in the application and deletes it again. Findings name anything the application would not let it delete.";
  }
  return mayAttack
    ? "Creates no data, but sends attack requests to the application."
    : "Only reads: it creates no data and sends no attack requests. Checks that need either are listed as not run.";
}

function ProductionChoices({ mayAttack, mayWrite, setMayAttack, setMayWrite }) {
  return (
    <fieldset className="space-y-2" data-testid="production-choices">
      <legend className="text-sm font-medium">On this production application, the test</legend>
      <div className="flex items-center gap-3">
        <Checkbox id="live-may-write" checked={mayWrite} onCheckedChange={(value) => setMayWrite(value === true)} data-testid="live-may-write" />
        <Label htmlFor="live-may-write" className="font-normal">may create and delete test data</Label>
      </div>
      <div className="flex items-center gap-3">
        <Checkbox id="live-may-attack" checked={mayAttack} onCheckedChange={(value) => setMayAttack(value === true)} data-testid="live-may-attack" />
        <Label htmlFor="live-may-attack" className="font-normal">may send attack requests</Label>
      </div>
      <p className="text-xs text-muted-foreground">Both are off unless you turn them on. The approval you pick must allow what you turn on, or the server refuses the test.</p>
    </fieldset>
  );
}

/** Extra steps in a real browser. Shown only when the server has them switched on. */
function BrowserChoices({ browser, isProduction, setUseBrowser, setUseScripts, useBrowser, useScripts }) {
  if (!browser?.crawl) return null;
  return (
    <fieldset className="mb-6 max-w-2xl space-y-2" data-testid="browser-choices">
      <legend className="text-sm font-medium">Use a browser as well (experimental)</legend>
      <div className="flex items-center gap-3">
        <Checkbox id="live-use-browser" checked={useBrowser} onCheckedChange={(value) => setUseBrowser(value === true)} data-testid="live-use-browser" />
        <Label htmlFor="live-use-browser" className="font-normal">Open the pages in a browser to find what only their scripts ask for</Label>
      </div>
      {browser.script_proof && !isProduction && (
        <div className="flex items-center gap-3">
          <Checkbox id="live-use-scripts" checked={useBrowser && useScripts} disabled={!useBrowser} onCheckedChange={(value) => setUseScripts(value === true)} data-testid="live-use-scripts" />
          <Label htmlFor="live-use-scripts" className="font-normal">Try to run a harmless script through the addresses it finds</Label>
        </div>
      )}
      <p className="text-xs text-muted-foreground">
        The browser sends nothing that writes{isProduction ? " and clicks nothing on a production application" : ""}. It adds up to ten minutes.
      </p>
    </fieldset>
  );
}

export default function RunTab({ approval, browser, busy, choices, isProduction, isReady, isRunning, matrix, onApprove, onStart, refusal, repoId, setApproval, started }) {
  const { mayAttack, mayWrite } = choices;
  return (
    <div className="space-y-6">
      <Can permission="scan:start">
        {isProduction && (
          <div className="max-w-2xl space-y-6">
            <Approvals onPick={setApproval} picked={approval} repoId={repoId} />
            <ProductionChoices {...choices} />
          </div>
        )}
        <BrowserChoices {...choices} browser={browser} isProduction={isProduction} />
        <div className="flex flex-wrap items-center gap-4">
          <Button onClick={onStart} disabled={busy || isRunning || !isReady || (isProduction && !approval)}>Test the application</Button>
          <p className="text-sm text-muted-foreground" role="status" data-testid="live-run-status">
            {runSentence({ isProduction, isReady, isRunning, mayAttack, mayWrite, started })}
            {started && <> <Link className="underline underline-offset-4 hover:no-underline" to={`/scan/${started.scan_id}?tab=run`}>Open its results</Link></>}
          </p>
        </div>
        {refusal && <p className="text-sm text-destructive" role="alert" data-testid="live-run-refusal">The server refused to start the test: {refusal}</p>}
      </Can>
      <AccessMatrix baseline={matrix.baseline} busy={busy} latest={matrix.latest} onApprove={onApprove} />
    </div>
  );
}
