import { Block, said } from "./parts";

const STOPS = {
  finished: "The agent said it was done.",
  budget: "It reached its turn, token or cost limit.",
  cancelled: "It was cancelled.",
  timed_out: "It ran out of time.",
  not_started: "It did not start.",
  error: "It failed.",
};

/** Why an agent test stopped and what it wrote. The summary is the model's text, shown as text. */
export default function AgentRun({ agent }) {
  if (!agent) return null;
  return (
    <Block testId="run-agent" title="Agent run" description="Written by the AI agent. Findings are listed only where a test proved them.">
      <p className="text-sm"><span className="font-medium">Why it stopped: </span>{STOPS[agent.stop_reason] ?? said(agent.stop_reason)}</p>
      {agent.limits_reached?.length > 0 && (
        <ul className="list-disc pl-5 text-sm text-muted-foreground">{agent.limits_reached.map((limit) => <li key={limit}>{limit}</li>)}</ul>
      )}
      {agent.narrative_caveat && <p className="text-sm" role="note">{agent.narrative_caveat}</p>}
      <pre className="whitespace-pre-wrap rounded-md border bg-muted/40 p-3 text-sm font-sans" data-testid="run-agent-narrative">{said(agent.narrative)}</pre>
    </Block>
  );
}
