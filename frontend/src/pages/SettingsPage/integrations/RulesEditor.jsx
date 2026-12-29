import { Plus, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { DETAILS, emptyRule, eventLabel, eventsFor, SEVERITIES } from "./notifyText";

export const SELECT = "h-9 w-full rounded-md border border-input bg-background px-3 text-sm";

function Rule({ events, index, kind, onChange, onRemove, repositories, rule }) {
  const id = `rule-${index}`;
  const set = (patch) => onChange({ ...rule, ...patch });
  const toggle = (name) => set({ events: rule.events.includes(name) ? rule.events.filter((e) => e !== name) : [...rule.events, name] });
  return (
    <fieldset className="space-y-3 rounded-md border p-4" data-testid={id}>
      <legend className="px-1 text-sm font-medium">Rule {index + 1}</legend>
      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        <div className="space-y-1">
          <Label htmlFor={`${id}-repo`}>Repository</Label>
          <select id={`${id}-repo`} className={SELECT} value={rule.repo_id} onChange={(e) => set({ repo_id: e.target.value })}>
            <option value="">Every repository without a rule of its own</option>
            {repositories.map((repo) => <option key={repo.id} value={repo.id}>{repo.name}</option>)}
          </select>
        </div>
        <div className="space-y-1">
          <Label htmlFor={`${id}-severity`}>Lowest severity</Label>
          <select id={`${id}-severity`} className={SELECT} value={rule.min_severity} onChange={(e) => set({ min_severity: e.target.value })}>
            {SEVERITIES.map((severity) => <option key={severity} value={severity}>{severity}</option>)}
          </select>
        </div>
        <div className="space-y-1">
          <Label htmlFor={`${id}-detail`}>What is sent</Label>
          <select id={`${id}-detail`} className={SELECT} value={rule.detail} onChange={(e) => set({ detail: e.target.value })}>
            {DETAILS.filter((detail) => !detail.jiraOnly || kind === "jira").map((detail) => <option key={detail.id} value={detail.id}>{detail.label}</option>)}
          </select>
        </div>
      </div>
      {rule.detail === "full" && (
        <p className="text-xs text-muted-foreground">Descriptions leave FortKnoxx and cannot be recalled once sent. Live-test findings are never sent in full.</p>
      )}
      <div className="space-y-1">
        <div className="text-sm font-medium">Tell this destination when</div>
        {events.length === 0 && <p className="text-sm text-muted-foreground">The server offers no event for this kind.</p>}
        {events.map((name) => (
          <label key={name} className="flex min-h-8 items-center gap-2 text-sm">
            <input type="checkbox" className="h-4 w-4" checked={rule.events.includes(name)} onChange={() => toggle(name)} data-testid={`${id}-event-${name}`} />
            {eventLabel(name)}
          </label>
        ))}
        {rule.events.length === 0 && <p className="text-xs text-muted-foreground">No event chosen: this rule keeps the destination silent for its repository.</p>}
      </div>
      <label className="flex min-h-8 items-center gap-2 text-sm">
        <input type="checkbox" className="h-4 w-4" checked={rule.include_pull_requests} onChange={(e) => set({ include_pull_requests: e.target.checked })} />
        Also for pull request scans
      </label>
      {kind === "jira" && (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="space-y-1">
            <Label htmlFor={`${id}-project`}>Jira project key</Label>
            <Input id={`${id}-project`} className="font-mono" value={rule.project_key} onChange={(e) => set({ project_key: e.target.value })} placeholder="SEC" data-testid={`${id}-project`} />
          </div>
          <div className="space-y-1">
            <Label htmlFor={`${id}-type`}>Issue type</Label>
            <Input id={`${id}-type`} value={rule.issue_type} onChange={(e) => set({ issue_type: e.target.value })} />
          </div>
        </div>
      )}
      <Button type="button" variant="ghost" size="sm" onClick={onRemove}><Trash2 className="mr-2 h-4 w-4" />Remove rule</Button>
    </fieldset>
  );
}

/** Which repositories and events reach a destination. One rule per repository, and one for all others. */
export default function RulesEditor({ available, kind, onChange, repositories, rules }) {
  const events = eventsFor(kind, available);
  const replace = (index, next) => onChange(rules.map((rule, i) => (i === index ? next : rule)));
  return (
    <div className="space-y-3">
      {rules.length === 0 && <p className="text-sm text-muted-foreground">No rule: nothing is sent to this destination.</p>}
      {rules.map((rule, index) => (
        <Rule key={index} events={events} index={index} kind={kind} repositories={repositories} rule={rule}
          onChange={(next) => replace(index, next)} onRemove={() => onChange(rules.filter((_, i) => i !== index))} />
      ))}
      <Button type="button" variant="outline" size="sm" onClick={() => onChange([...rules, emptyRule()])} data-testid="add-rule">
        <Plus className="mr-2 h-4 w-4" />Add a rule
      </Button>
    </div>
  );
}
