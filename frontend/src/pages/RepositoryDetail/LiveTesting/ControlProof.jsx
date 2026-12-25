import { useState } from "react";
import axios from "axios";
import { CheckCircle2, CircleDashed, ShieldQuestion } from "lucide-react";
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle, AlertDialogTrigger } from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Can } from "@/lib/auth";
import { getErrorMessage } from "@/lib/errors";

const day = (iso) => (iso ? new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "");

/** One line for the stored state. An unknown state is printed as the server sent it. */
export function proofSentence(verification) {
  if (!verification) return { icon: CircleDashed, text: "Save the application's address first." };
  const { status } = verification;
  if (status === "verified") return { icon: CheckCircle2, text: `Proven for ${verification.host}. Valid until ${day(verification.expires_at)}.` };
  if (status === "exempt_private") return { icon: CheckCircle2, text: "Not needed: this address is only reachable inside your network." };
  if (status === "unverified") {
    return { icon: ShieldQuestion, text: verification.pending
      ? "Not proven yet. A challenge was issued and has not been checked."
      : "Not proven. Tests that write or attack, and agent tests, are refused until it is." };
  }
  return { icon: CircleDashed, text: String(status) };
}

/**
 * Proof that the operator controls the application. Nothing here happens by itself:
 * issuing and checking are both explicit clicks, and the server decides the outcome.
 */
export default function ControlProof({ onChanged, url, verification }) {
  const [state, setState] = useState({ busy: false, challenge: null, said: "", error: "" });
  const { icon: Icon, text } = proofSentence(verification);

  const call = async (path, onDone) => {
    setState((old) => ({ ...old, busy: true, said: "", error: "" }));
    try {
      const { data } = await axios.post(`${url}${path}`);
      setState((old) => ({ ...old, busy: false, ...onDone(data) }));
      onChanged?.();
    } catch (error) {
      setState((old) => ({ ...old, busy: false, error: getErrorMessage(error) })); // the server's refusal, as it is
    }
  };
  const issue = () => call("", (data) => ({ challenge: data }));
  const check = () => call("/check", (data) => ({ challenge: null, said: `Proven for ${data.host}.` }));

  const canCheck = Boolean(state.challenge) || Boolean(verification?.pending);
  const publishAt = state.challenge?.publish_at ?? verification?.publish_at;
  return (
    <div className="space-y-3" data-testid="control-proof">
      <p className="flex items-start gap-2 text-sm" data-testid="control-proof-status"><Icon className="mt-0.5 h-4 w-4 shrink-0" />{text}</p>
      {verification && verification.status !== "exempt_private" && (
        <Can permission="repo:update">
          {state.challenge && (
            <div className="space-y-1 rounded-md border p-3 text-sm" data-testid="control-proof-challenge">
              <p>Publish a file at this address with exactly this content, then choose Check now. The content is shown only once.</p>
              <p className="font-mono break-all">{state.challenge.publish_at}</p>
              <pre className="whitespace-pre-wrap break-all rounded bg-muted p-2 font-mono">{state.challenge.with_content}</pre>
            </div>
          )}
          {!state.challenge && verification.pending && publishAt && (
            <p className="text-sm text-muted-foreground">The file belongs at <span className="font-mono break-all">{publishAt}</span>. If you no longer have its content, issue a new challenge.</p>
          )}
          <div className="flex flex-wrap gap-3">
            <AlertDialog>
              <AlertDialogTrigger asChild>
                <Button type="button" variant="outline" disabled={state.busy} data-testid="control-proof-issue">Issue challenge</Button>
              </AlertDialogTrigger>
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>Issue a new challenge?</AlertDialogTitle>
                  <AlertDialogDescription>Any earlier proof for this repository is dropped. Until the new one is checked, tests that write or attack are refused.</AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel>Keep the current state</AlertDialogCancel>
                  <AlertDialogAction onClick={issue} data-testid="control-proof-issue-confirm">Issue challenge</AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
            <Button type="button" variant="outline" onClick={check} disabled={state.busy || !canCheck} data-testid="control-proof-check">Check now</Button>
          </div>
        </Can>
      )}
      {state.said && <p className="text-sm" role="status">{state.said}</p>}
      {state.error && <p className="text-sm text-destructive" role="alert" data-testid="control-proof-error">{state.error}</p>}
    </div>
  );
}
