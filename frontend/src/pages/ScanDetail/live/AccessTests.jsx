import { shownCount } from "@/lib/status";
import { Block, NOT_RECORDED, Shown, said } from "./parts";

const LISTS = [
  { key: "tests_errored", title: "Could not be carried out" },
  { key: "not_run", title: "Not run" },
  { key: "inconclusive", title: "Tried, could not decide either way" },
];

const COUNTS = [
  { key: "tests_run", label: "Tests tried" },
  { key: "confirmed", label: "Proven" },
  { key: "needs_review", label: "Need review" },
  { key: "tests_skipped", label: "No working starting request" },
];

function TestList({ access, name, title }) {
  const list = access[name];
  if (!list?.length) return null;
  return (
    <div className="text-sm" data-testid={`run-access-${name}`}>
      <p className="font-medium">{title} ({access.totals?.[name] ?? list.length})</p>
      <ul className="list-disc pl-5 text-muted-foreground">
        {list.map((item, index) => (
          <li key={`${index}-${item.test_id}-${item.target}`}><span className="font-mono">{said(item.test_id)} {said(item.target)}</span>: {said(item.reason)}</li>
        ))}
      </ul>
      <Shown list={list} total={access.totals?.[name]} />
    </div>
  );
}

/** What the access tests did not do comes before the counts: a low count is no comfort if most were not run. */
export default function AccessTests({ access }) {
  if (!access) {
    return (
      <Block testId="run-access" title="Access tests">
        <p className="text-sm text-muted-foreground">{NOT_RECORDED} for this scan. Either it did not ask for the access tests, or it ran before these were stored.</p>
      </Block>
    );
  }
  const cut = [...(access.left_out ?? []), ...(access.sampled ?? [])];
  return (
    <Block testId="run-access" title="Access tests" description="Tests of whether one user can reach another user's data.">
      {access.skipped && <p className="text-sm">The access tests did not run: {access.skipped}.</p>}
      {access.reason && <p className="text-sm">{access.reason}</p>}
      {LISTS.map((list) => <TestList key={list.key} access={access} name={list.key} title={list.title} />)}
      {cut.length > 0 && (
        <ul className="list-disc pl-5 text-sm text-muted-foreground" data-testid="run-access-cut">
          {(access.left_out ?? []).map((item) => <li key={`out-${item.what}`}>{shownCount(item.count)} {said(item.what)} left out because of a limit</li>)}
          {(access.sampled ?? []).map((item) => <li key={`sample-${item.what}`}>{shownCount(item.count)} {said(item.what)} not tried: a few stand for the rest</li>)}
        </ul>
      )}
      <dl className="grid grid-cols-2 gap-4 text-sm md:grid-cols-4" data-testid="run-access-counts">
        {COUNTS.map((count) => (
          <div key={count.key}>
            <dt className="text-muted-foreground">{count.label}</dt>
            <dd className="font-mono tabular-nums">{shownCount(access[count.key])}</dd>
          </div>
        ))}
      </dl>
      <p className="text-xs text-muted-foreground">Tried and not reproduced is not the same as safe: a test can prove a flaw, it cannot prove there is none.</p>
    </Block>
  );
}
