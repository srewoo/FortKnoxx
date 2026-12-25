import { stepName, word } from "./fixText";

const ORDER = ["applies", "finding_gone", "tests_passed"];

/** Each thing the server looked at, with its own word and reason. Reasons are text. */
export default function VerificationSteps({ verification }) {
  const steps = verification?.steps;
  if (!steps || typeof steps !== "object") return null;
  const keys = [...ORDER.filter((key) => key in steps), ...Object.keys(steps).filter((key) => !ORDER.includes(key))];
  return (
    <div data-testid="fix-steps">
      <p className="text-sm font-medium">What was checked</p>
      <ul className="mt-1 space-y-1 text-sm">
        {keys.map((key) => {
          const step = steps[key] ?? {};
          const shown = word(step.status);
          const Icon = shown.icon;
          return (
            <li key={key} className="flex flex-wrap items-start gap-x-2" data-testid={`fix-step-${key}`}>
              <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${shown.className}`} />
              <span className="font-medium">{stepName(key)}:</span>
              <span className={shown.className}>{shown.label}</span>
              {typeof step.reason === "string" && step.reason && <span className="w-full pl-6 text-muted-foreground break-words">{step.reason}</span>}
            </li>
          );
        })}
      </ul>
      {verification.checked_at && <p className="mt-1 text-xs text-muted-foreground">Checked {new Date(verification.checked_at).toLocaleString()}.</p>}
    </div>
  );
}
