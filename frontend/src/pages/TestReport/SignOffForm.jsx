import { useEffect, useState } from "react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { loadDocument, reasonsOf, signReport } from "./reportApi";

const MUST_REVIEW = ["critical", "high"];
const PERSPECTIVES = [["external", "From outside"], ["internal", "From inside"], ["both", "Both"]];
const FIELDS = [["reviewer_name", "Your name"], ["title", "Your role"], ["organisation", "Organisation"]];

/**
 * Signing says a person read the report. The browser checks nothing about who
 * may sign: the server refuses, and its reasons are listed as they came.
 */
export default function SignOffForm({ repoId, report, onSigned, onCancel }) {
  const [document_, setDocument] = useState(null);
  const [form, setForm] = useState({ reviewer_name: "", title: "", organisation: "", attack_perspective: "external", reviewer_notes: "" });
  const [reviewed, setReviewed] = useState({});
  const [acceptedIncomplete, setAcceptedIncomplete] = useState(false);
  const [problems, setProblems] = useState([]);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    let live = true;
    loadDocument(repoId, report.id)
      .then((body) => live && setDocument(body.document))
      .catch((error) => live && setProblems(reasonsOf(error)));
    return () => {
      live = false;
    };
  }, [repoId, report.id]);

  const set = (key) => (event) => setForm((old) => ({ ...old, [key]: event.target.value }));
  const serious = (document_?.findings ?? []).filter((f) => MUST_REVIEW.includes(f.severity));

  const submit = async (event) => {
    event.preventDefault();
    setSaving(true);
    setProblems([]);
    try {
      const { data } = await signReport(repoId, report.id, {
        ...form,
        reviewer_notes: form.reviewer_notes || null,
        reviewed_finding_ids: serious.filter((f) => reviewed[f.finding_id]).map((f) => f.finding_id),
        accepted_incomplete: acceptedIncomplete,
      });
      await onSigned?.(data);
    } catch (error) {
      setProblems(reasonsOf(error));
    } finally {
      setSaving(false);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-4 rounded-lg border p-4" data-testid="report-sign-form">
      <div>
        <h2 className="text-lg font-semibold">Review and sign version {report.version}</h2>
        <p className="text-sm text-muted-foreground">
          Signing makes a new version that never changes. It still says "This is not a penetration test."
          Your identity is recorded as stated by you; it is not verified.
        </p>
      </div>
      <div className="grid gap-3 md:grid-cols-3">
        {FIELDS.map(([key, label]) => (
          <div key={key} className="space-y-1">
            <Label htmlFor={`sign-${key}`}>{label}</Label>
            <Input id={`sign-${key}`} value={form[key]} onChange={set(key)} required minLength={2} maxLength={200} />
          </div>
        ))}
      </div>
      <fieldset className="space-y-1">
        <legend className="text-sm font-medium">Where the test was run from</legend>
        {PERSPECTIVES.map(([value, label]) => (
          <label key={value} className="mr-4 inline-flex items-center gap-2 text-sm">
            <input type="radio" name="attack_perspective" value={value} checked={form.attack_perspective === value} onChange={set("attack_perspective")} />
            {label}
          </label>
        ))}
      </fieldset>
      <fieldset className="space-y-1" data-testid="report-sign-findings">
        <legend className="text-sm font-medium">Critical and high findings you have read ({serious.length})</legend>
        {document_ === null && problems.length === 0 && <p className="text-sm text-muted-foreground" role="status">Loading the findings…</p>}
        {document_ !== null && serious.length === 0 && <p className="text-sm text-muted-foreground">This report lists none.</p>}
        {serious.map((f) => (
          <label key={f.finding_id} className="flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-1" checked={Boolean(reviewed[f.finding_id])} onChange={(e) => setReviewed((old) => ({ ...old, [f.finding_id]: e.target.checked }))} />
            <span><span className="font-mono">{f.ref}</span> {f.severity}: {f.title}</span>
          </label>
        ))}
      </fieldset>
      {document_?.summary?.incomplete && (
        <label className="flex items-start gap-2 text-sm" data-testid="report-sign-incomplete">
          <input type="checkbox" className="mt-1" checked={acceptedIncomplete} onChange={(e) => setAcceptedIncomplete(e.target.checked)} />
          <span>The run did not complete. I am signing a report of an incomplete run.</span>
        </label>
      )}
      <div className="space-y-1">
        <Label htmlFor="sign-notes">Notes (optional)</Label>
        <Textarea id="sign-notes" value={form.reviewer_notes} onChange={set("reviewer_notes")} maxLength={4000} rows={3} />
      </div>
      {problems.length > 0 && (
        <Alert variant="destructive" role="alert" data-testid="report-sign-problems">
          <AlertTitle>Not signed</AlertTitle>
          <AlertDescription>
            <ul className="list-disc pl-5">{problems.map((line) => <li key={line}>{line}</li>)}</ul>
          </AlertDescription>
        </Alert>
      )}
      <div className="flex gap-2">
        <Button type="submit" disabled={saving || document_ === null}>{saving ? "Signing…" : "Sign this report"}</Button>
        <Button type="button" variant="ghost" onClick={onCancel}>Cancel</Button>
      </div>
    </form>
  );
}
