import { Plus, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { AUDIENCES, METHODS, REACH, newRule } from "./policyText";

const FIELD = "h-9 rounded-md border border-input bg-background px-2 text-sm";

const Pick = ({ label, onChange, options, value, ...rest }) => (
  <select aria-label={label} className={FIELD} value={value} onChange={(e) => onChange(e.target.value)} {...rest}>
    {options.map((option) => <option key={option.id ?? option} value={option.id ?? option}>{option.label ?? option}</option>)}
  </select>
);

function Roles({ onChange, roles }) {
  const set = (index, change) => onChange(roles.map((role, at) => (at === index ? { ...role, ...change } : role)));
  return (
    <fieldset className="space-y-2">
      <legend className="text-sm font-medium">Roles</legend>
      <p className="text-xs text-muted-foreground">Give each test user one of these roles under Test users. A role that may read other users&apos; objects is never reported for doing so.</p>
      {roles.map((role, index) => (
        <div key={index} className="flex flex-wrap items-center gap-2" data-testid={`role-${index}`}>
          <Input aria-label="Role name" className="w-40" value={role.name} maxLength={40} onChange={(e) => set(index, { name: e.target.value.toLowerCase() })} />
          <Label className="text-xs font-normal text-muted-foreground">May read other users&apos; objects</Label>
          <Pick label={`What ${role.name || "this role"} may read`} options={REACH} value={role.any_object ?? "none"} onChange={(value) => set(index, { any_object: value })} />
          <Button type="button" variant="ghost" size="sm" onClick={() => onChange(roles.filter((_, at) => at !== index))}><Trash2 className="mr-1 h-4 w-4" />Remove role</Button>
        </div>
      ))}
      <Button type="button" variant="outline" size="sm" onClick={() => onChange([...roles, { name: "", inherits: [], any_object: "none" }])}><Plus className="mr-1 h-4 w-4" />Add role</Button>
    </fieldset>
  );
}

function RuleRow({ index, onChange, onRemove, rule, suggestions }) {
  const set = (change) => onChange({ ...rule, ...change });
  return (
    <li className="space-y-2 rounded-md border p-3" data-testid={`rule-${index}`}>
      <div className="flex flex-wrap items-center gap-2">
        <Pick label="Method" options={METHODS} value={rule.method} onChange={(method) => set({ method })} />
        <Input aria-label="Path" className="min-w-[16rem] flex-1 font-mono" placeholder="/api/orders/{id}" value={rule.path} maxLength={300} onChange={(e) => set({ path: e.target.value })} />
        <Pick label="Who should reach it" options={AUDIENCES} value={rule.audience} onChange={(audience) => set({ audience, roles: audience === "roles" ? rule.roles : [] })} data-testid={`rule-${index}-audience`} />
        <Button type="button" variant="ghost" size="sm" onClick={onRemove}><Trash2 className="mr-1 h-4 w-4" />Remove rule</Button>
      </div>
      {rule.audience === "roles" && (
        <Input aria-label="Roles, separated by commas" placeholder="admin, support" value={rule.roles.join(", ")} onChange={(e) => set({ roles: e.target.value.split(",").map((r) => r.trim()).filter(Boolean) })} />
      )}
      <Input aria-label="Note" placeholder="Why (optional)" value={rule.note ?? ""} maxLength={500} onChange={(e) => set({ note: e.target.value })} />
      {suggestions.map((suggestion) => (
        // Seen access is only ever offered. Nothing is accepted until somebody clicks.
        <p key={suggestion.audience} className="text-sm" data-testid={`suggestion-${index}-${suggestion.audience}`}>
          {suggestion.text}{" "}
          <button type="button" className="underline" onClick={() => set({ audience: suggestion.audience })}>
            Set to &quot;{AUDIENCES.find((a) => a.id === suggestion.audience)?.label ?? suggestion.audience}&quot;
          </button>
        </p>
      ))}
    </li>
  );
}

/** Edits a draft document in memory. Saving and approving belong to the caller. */
export default function PolicyEditor({ document, onChange, suggestions = [] }) {
  const rules = document.rules ?? [];
  const setRule = (index, rule) => onChange({ ...document, rules: rules.map((old, at) => (at === index ? rule : old)) });
  return (
    <div className="space-y-6" data-testid="policy-editor">
      <Roles roles={document.roles ?? []} onChange={(roles) => onChange({ ...document, roles })} />
      <fieldset className="space-y-2">
        <legend className="text-sm font-medium">Routes</legend>
        <p className="text-xs text-muted-foreground">A route without a rule stays undecided: its results are judged as they are today.</p>
        {rules.length === 0 && <p className="text-sm text-muted-foreground" data-testid="no-rules">No route has a rule yet.</p>}
        <ul className="space-y-2">
          {rules.map((rule, index) => (
            <RuleRow
              key={index}
              index={index}
              rule={rule}
              suggestions={suggestions.filter((s) => s.rule === `${rule.method} ${rule.path}`)}
              onChange={(next) => setRule(index, next)}
              onRemove={() => onChange({ ...document, rules: rules.filter((_, at) => at !== index) })}
            />
          ))}
        </ul>
        <Button type="button" variant="outline" size="sm" onClick={() => onChange({ ...document, rules: [...rules, newRule()] })}><Plus className="mr-1 h-4 w-4" />Add route</Button>
      </fieldset>
    </div>
  );
}
