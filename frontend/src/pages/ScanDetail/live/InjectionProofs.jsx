import { describeStatus, shownCount } from "@/lib/status";
import { Block, said } from "./parts";

const NAMES = {
  sqli: "SQL injection", cmd: "Command injection", ssrf: "Server-side request forgery", xxe: "XML external entities",
  ssti: "Template injection", path_traversal: "Path traversal", open_redirect: "Open redirect", xss: "Reflected XSS",
};

const COUNTS = [
  { key: "inputs", label: "Inputs that fit" },
  { key: "confirmed", label: "Proven" },
  { key: "likely", label: "Need review" },
  { key: "refused", label: "Tried, not reproduced" },
  { key: "undecided", label: "Could not decide" },
  { key: "not_started", label: "Not started" },
];

/** A class that ran to its end reads "Ran"; every other word is the server's own status. */
const statusOf = (value) => (value === "ran" ? { ...describeStatus("completed"), label: "Ran" } : describeStatus(value));

function ClassRow({ name, row }) {
  const status = statusOf(row.status);
  const Icon = status.icon;
  return (
    <li className="space-y-1 text-sm" data-testid="run-injection-class">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className="font-medium">{NAMES[name] ?? name}</span>
        <span className={`inline-flex items-center gap-1 ${status.className}`}><Icon className="h-4 w-4" />{status.label}</span>
      </div>
      {row.reason && <p>{row.reason}</p>}
      {row.status !== "not_run" && (
        <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-muted-foreground md:grid-cols-6">
          {COUNTS.map((count) => (
            <div key={count.key}>
              <dt className="text-xs">{count.label}</dt>
              <dd className="font-mono tabular-nums text-foreground">{shownCount(row[count.key])}</dd>
            </div>
          ))}
        </dl>
      )}
    </li>
  );
}

/** What the injection proofs did, class by class. Shown only when the scan asked for them. */
export default function InjectionProofs({ injection }) {
  if (!injection) return null;
  const classes = Object.entries(injection.classes ?? {});
  const undecided = injection.undecided ?? [];
  return (
    <Block testId="run-injection" title="Injection proofs" description="Attack requests that prove a flaw or leave it undecided. A class that did not run says why.">
      {injection.reason && <p className="text-sm" data-testid="run-injection-reason">{injection.reason}</p>}
      {classes.length > 0 && <ul className="space-y-4">{classes.map(([name, row]) => <ClassRow key={name} name={name} row={row} />)}</ul>}
      {undecided.length > 0 && (
        <div className="text-sm" data-testid="run-injection-undecided">
          <p className="font-medium">Could not decide either way ({undecided.length})</p>
          <ul className="list-disc pl-5 text-muted-foreground">
            {undecided.map((item, index) => (
              <li key={`${index}-${item.test_id}-${item.target}`}><span className="font-mono">{said(item.test_id)} {said(item.target)} {said(item.parameter)}</span>: {said(item.reason)}</li>
            ))}
          </ul>
        </div>
      )}
      {classes.length > 0 && (
        <p className="text-sm text-muted-foreground" data-testid="run-injection-requests">
          {shownCount(injection.requests_sent)} of {shownCount(injection.request_allowance)} allowed requests sent.
          {injection.allowance_used_up === true && " The allowance was used up, so the classes after that point did not run."}
          {injection.bodies_sent === false && " No request with a body was sent, because this is a production target."}
          {injection.callbacks ? ` Callback listener: ${injection.callbacks}.` : ""}
        </p>
      )}
      <p className="text-xs text-muted-foreground">Tried and not reproduced is not the same as safe: a proof can show a flaw, it cannot show there is none.</p>
    </Block>
  );
}
