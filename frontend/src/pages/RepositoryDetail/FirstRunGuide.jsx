import { useState } from "react";
import { Check, Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { currentStep, firstRunSteps } from "./firstRun";

const hiddenKey = (repoId) => `fkx-first-run-hidden-${repoId}`;

const isHidden = (repoId) => {
  try {
    return window.localStorage.getItem(hiddenKey(repoId)) === "1";
  } catch {
    return false; // Storage is blocked: show the guide.
  }
};

const Marker = ({ index, step }) => {
  if (step.done) return <Check className="h-4 w-4 text-foreground" aria-hidden="true" />;
  if (step.busy) return <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" aria-hidden="true" />;
  return <span className="font-mono text-xs tabular-nums text-muted-foreground" aria-hidden="true">{index + 1}</span>;
};

const stateText = (step) => (step.done ? "Done" : step.busy ? "Running" : "To do");

/** Five steps from a new repository to a first proven finding; one action at a time. */
export default function FirstRunGuide({ canManage, live, onNavigate, onOpenLiveTesting, onStartScan, repoId, scanning, scans }) {
  const [hidden, setHidden] = useState(() => isHidden(repoId));
  if (hidden || !live) return null;
  const steps = firstRunSteps({ scans, live, canManage, scanning });
  const next = currentStep(steps);
  const run = { code: onStartScan, target: onOpenLiveTesting, users: onOpenLiveTesting, live: onOpenLiveTesting, results: () => onNavigate(next.to) }[next.id];
  const hide = () => {
    try {
      window.localStorage.setItem(hiddenKey(repoId), "1");
    } catch {
      // Storage is blocked: it is hidden until the page is loaded again.
    }
    setHidden(true);
  };

  return (
    <Card data-testid="first-run-guide">
      <CardHeader className="flex flex-row items-start justify-between gap-4 space-y-0">
        <div className="space-y-1.5">
          <CardTitle>Get to a first proven finding</CardTitle>
          <CardDescription>Scanning the code and testing the running application are separate. Only the live test proves who can reach what.</CardDescription>
        </div>
        <Button type="button" variant="ghost" size="sm" onClick={hide} data-testid="first-run-hide">Hide this guide</Button>
      </CardHeader>
      <CardContent>
        <ol className="divide-y divide-border">
          {steps.map((step, index) => (
            <li key={step.id} className="flex items-start gap-4 py-3" data-testid={`first-run-${step.id}`} aria-current={step === next ? "step" : undefined}>
              <span className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full border border-border"><Marker index={index} step={step} /></span>
              <div className="min-w-0 flex-1">
                <p className={step.done ? "text-sm text-muted-foreground" : "text-sm font-medium"}>
                  {step.title} <span className="sr-only">({stateText(step)})</span>
                </p>
                {step === next && <p className="mt-1 text-sm text-muted-foreground">{step.detail}</p>}
              </div>
              {step === next && step.action && (
                <Button type="button" size="sm" onClick={run} disabled={Boolean(step.busy) || (step.id === "results" && !step.to)} data-testid="first-run-action">
                  {step.busy ? "Running" : step.action}
                </Button>
              )}
            </li>
          ))}
        </ol>
      </CardContent>
    </Card>
  );
}
