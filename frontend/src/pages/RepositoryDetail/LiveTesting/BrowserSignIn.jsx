import { useId } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Choice, Field } from "./fields";
import { MAX_STEPS, STEP_ACTIONS } from "./recipe";

const NEW_STEP = { action: "click", selector: "", value: "" };

function StepInput({ label, onChange, value, ...props }) {
  const id = useId();
  return (
    <div className="space-y-2">
      <Label htmlFor={id}>{label}</Label>
      <Input id={id} value={value} onChange={(e) => onChange(e.target.value)} autoComplete="off" {...props} />
    </div>
  );
}

function Step({ index, onChange, onRemove, step }) {
  const optional = step.action === "press_enter";
  return (
    <li className="grid items-end gap-3 md:grid-cols-[14rem_1fr_auto]" data-testid="login-step">
      <Choice label={`Step ${index + 1}`} value={step.action} options={STEP_ACTIONS} onChange={(action) => onChange({ ...step, action })} />
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <StepInput label="CSS selector" value={step.selector} maxLength={500} required={!optional}
          placeholder={optional ? "Optional" : "#sign-in"} onChange={(selector) => onChange({ ...step, selector })} />
        {step.action === "fill" && (
          <StepInput label="Text (never a password)" value={step.value} maxLength={500} required onChange={(value) => onChange({ ...step, value })} />
        )}
      </div>
      <Button type="button" variant="outline" onClick={onRemove} aria-label={`Remove step ${index + 1}`}>Remove</Button>
    </li>
  );
}

function Steps({ set, steps }) {
  const replace = (index, step) => set("steps", steps.map((old, i) => (i === index ? step : old)));
  return (
    <details className="md:col-span-2">
      <summary className="cursor-pointer text-sm font-medium">The login has more than one screen</summary>
      <div className="mt-4 space-y-4">
        <p className="text-sm text-muted-foreground">Without steps, the browser fills the one screen that has a password field and presses Enter.</p>
        <ol className="space-y-4">
          {/* A step has no name of its own; its position is what it is. */}
          {steps.map((step, index) => (
            <Step key={index} index={index} step={step} onChange={(next) => replace(index, next)}
              onRemove={() => set("steps", steps.filter((_, i) => i !== index))} />
          ))}
        </ol>
        <Button type="button" variant="outline" disabled={steps.length >= MAX_STEPS} onClick={() => set("steps", [...steps, NEW_STEP])}>Add a step</Button>
      </div>
    </details>
  );
}

function OtherHosts({ common }) {
  return (
    <details className="md:col-span-2">
      <summary className="cursor-pointer text-sm font-medium">The login uses other servers</summary>
      <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
        <Field {...common} name="identity_hosts" label="Sign-in servers" placeholder="login.example.com"
          hint="They receive the user name and password. Whoever runs FortKnoxx must also allow them" />
        <Field {...common} name="resource_hosts" label="Servers for scripts and styles" placeholder="cdn.example.com"
          hint="Nothing is ever sent to them. Separate several with commas" />
      </div>
    </details>
  );
}

/** A login that runs in a real browser. It counts only once the check page tells the user from a visitor. */
export default function BrowserSignIn({ common, targetUrl }) {
  return (
    <>
      <Field {...common} name="login_url" label="Login page" type="url" placeholder={`${targetUrl}/login`} required />
      <Field {...common} name="check_url" label="Page only signed-in users can open" type="url" placeholder={`${targetUrl}/api/me`} required
        hint="Must refuse a visitor. It proves the login worked" />
      <Field {...common} name="username" label="User name or e-mail" required />
      <Field {...common} name="password" label="Password" type="password" autoComplete="new-password" required />
      <Field {...common} name="totp_secret" label="Two-factor secret" type="password" autoComplete="new-password"
        hint="Only for codes from an authenticator app. Codes by SMS or e-mail, passkeys and CAPTCHAs are not supported" />
      <div />
      <Steps set={common.set} steps={common.form.steps} />
      <OtherHosts common={common} />
    </>
  );
}
