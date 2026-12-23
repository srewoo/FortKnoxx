import { useId, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { EMPTY, KINDS, signsIn, toRequest } from "./recipe";

const ROLES = [{ id: "user", label: "Normal user" }, { id: "admin", label: "Administrator" }];

function Field({ form, hint, label, name, set, ...props }) {
  const id = useId();
  return (
    <div className="space-y-2">
      <Label htmlFor={id}>{label}</Label>
      <Input id={id} value={form[name]} onChange={(e) => set(name, e.target.value)} autoComplete="off" {...props} />
      {hint && <p className="text-sm text-muted-foreground">{hint}</p>}
    </div>
  );
}

function Choice({ label, onChange, options, value }) {
  const id = useId();
  return (
    <div className="space-y-2">
      <Label htmlFor={id}>{label}</Label>
      <Select value={value} onValueChange={onChange}>
        <SelectTrigger id={id}><SelectValue /></SelectTrigger>
        <SelectContent>
          {options.map((o) => <SelectItem key={o.id} value={o.id}>{o.label}</SelectItem>)}
        </SelectContent>
      </Select>
    </div>
  );
}

function SignIn({ common, isJson, targetUrl }) {
  return (
    <>
      <Field {...common} name="login_url" label="Login address" type="url" placeholder={`${targetUrl}/api/login`} required />
      <div />
      <Field {...common} name="username" label="User name or e-mail" required />
      <Field {...common} name="password" label="Password" type="password" autoComplete="new-password" required />
      <Field {...common} name="username_field" label="Name of the user name field" required />
      <Field {...common} name="password_field" label="Name of the password field" required />
      {isJson
        ? <Field {...common} name="token_path" label="Where the token is in the answer" hint="For example data.token" required />
        : <Field {...common} name="csrf_field" label="Name of the CSRF field" hint="Leave empty if the form has none" />}
    </>
  );
}

function TwoFactor({ common, isJson }) {
  return (
    <details className="md:col-span-2">
      <summary className="cursor-pointer text-sm font-medium">This user has two-factor login</summary>
      <div className="mt-4 grid gap-4 md:grid-cols-2">
        <Field {...common} name="totp_secret" label="Two-factor secret" type="password" autoComplete="new-password"
          hint="The text shown next to the QR code when two-factor login is set up" />
        <Field {...common} name="totp_field" label="Name of the code field" />
        <Field {...common} name="totp_url" label="Address for the code" type="url" hint="Leave empty if it is sent with the password" />
        {isJson && (
          <>
            <Field {...common} name="totp_token_path" label="Temporary token in the first answer" hint="Only if the app uses one, for example data.tmpToken" />
            <Field {...common} name="totp_token_field" label="Name to send the temporary token back under" />
          </>
        )}
      </div>
    </details>
  );
}

export default function TestUserForm({ busy, onCreate, targetUrl }) {
  const [form, setForm] = useState(EMPTY);
  const set = (name, value) => setForm((old) => ({ ...old, [name]: value }));
  const common = { form, set };
  const isJson = form.kind === "json_login";

  const submit = async (event) => {
    event.preventDefault();
    if (await onCreate(toRequest(form))) {
      // Keep how the app signs people in: the second user needs the same.
      setForm((old) => ({ ...old, name: "", user_id: "", username: "", password: "", value: "", cookie: "", totp_secret: "" }));
    }
  };

  return (
    <form onSubmit={submit} className="space-y-4" aria-label="Add a test user">
      <div className="grid gap-4 md:grid-cols-2">
        <Field {...common} name="name" label="Name" placeholder="alice" pattern="[A-Za-z0-9_.\-]+" maxLength={64} required />
        <Choice label="Role in your application" value={form.role} onChange={(v) => set("role", v)} options={ROLES} />
        <Choice label="How the user signs in" value={form.kind} onChange={(v) => set("kind", v)} options={KINDS} />
        <Field {...common} name="user_id" label="Id in your application" hint="Optional. Helps to recognise the user's own data" />
        {signsIn(form.kind) && <SignIn common={common} isJson={isJson} targetUrl={targetUrl} />}
        {form.kind === "static_header" && (
          <>
            <Field {...common} name="header_name" label="Header" required />
            <Field {...common} name="value" label="Value" type="password" autoComplete="new-password" required />
          </>
        )}
        {form.kind === "cookie" && <Field {...common} name="cookie" label="Cookie" type="password" autoComplete="new-password" required />}
        {signsIn(form.kind) && <TwoFactor common={common} isJson={isJson} />}
      </div>
      <Button type="submit" variant="outline" disabled={busy}>Add test user</Button>
    </form>
  );
}
