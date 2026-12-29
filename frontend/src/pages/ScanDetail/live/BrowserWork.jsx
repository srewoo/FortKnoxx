import { shownCount } from "@/lib/status";
import { checksFrom } from "./Checks";
import { Block, NOT_RECORDED, said } from "./parts";

const USERS = { anonymous: "A visitor", primary: "First test user", secondary: "Second test user", admin: "Administrator" };
const SIGNED_IN = { yes: ", signed in through the browser", no: ", could not sign in" };
const CRAWL = [
  { key: "routes", label: "Addresses found" },
  { key: "requests_seen", label: "Requests seen" },
  { key: "held_writes", label: "Writes held back" },
  { key: "held_by_name", label: "Not opened, by name" },
];
const SCRIPTS = [
  { key: "candidates", label: "Parameters found" },
  { key: "tried", label: "Tried" },
  { key: "confirmed", label: "Proven" },
  { key: "not_reflected", label: "Value not shown on the page" },
  { key: "inconclusive", label: "Could not decide" },
];

function Counts({ list, values }) {
  return (
    <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-sm text-muted-foreground md:grid-cols-5">
      {list.map(({ key, label }) => (
        <div key={key}>
          <dt className="text-xs">{label}</dt>
          <dd className="font-mono tabular-nums text-foreground">{shownCount(values[key])}</dd>
        </div>
      ))}
    </dl>
  );
}

/** Why one user's walk is not the whole of what they can see; empty when nothing cut it short. */
const shortfall = (user) => user.reason ?? (user.loaded === false ? "no page loaded" : user.stopped_by ? `stopped at the limit ${user.stopped_by}` : "");

function Users({ list }) {
  return (
    <ul className="list-disc pl-5 text-sm">
      {list.map((user) => (
        <li key={user.name}>
          {USERS[user.name] ?? said(user.name)}{SIGNED_IN[user.ui_signed_in] ?? ""}: {shownCount(user.pages)} pages
          {shortfall(user) && <span className="text-muted-foreground"> ({shortfall(user)})</span>}
        </li>
      ))}
    </ul>
  );
}

/** What the browser saw and held back. Shown only when a check of this run used one. */
export default function BrowserWork({ ledger }) {
  const runs = checksFrom(ledger);
  const crawl = runs.find((run) => run.crawl)?.crawl;
  const scripts = runs.find((run) => run.client_xss)?.client_xss;
  if (!crawl && !scripts) return null;
  const refused = Object.keys(crawl?.blocked_hosts ?? {});
  return (
    <Block testId="run-browser" title="Browser" description="Pages opened in a real browser. Every request that would write was held back.">
      {crawl && (
        <>
          <Counts list={CRAWL} values={crawl} />
          {crawl.identities?.length > 0 ? <Users list={crawl.identities} /> : <p className="text-sm text-muted-foreground">Users: {NOT_RECORDED}</p>}
          {crawl.clicked === false && <p className="text-sm">Nothing was clicked, because this is a production target.</p>}
          {refused.length > 0 && <p className="text-sm" data-testid="run-browser-hosts">Other servers the pages asked for, never contacted: <span className="font-mono">{refused.join(", ")}</span></p>}
        </>
      )}
      {scripts && (
        <div className="space-y-2" data-testid="run-browser-scripts">
          <p className="text-sm font-medium">Script proof</p>
          <Counts list={SCRIPTS} values={scripts} />
          <p className="text-xs text-muted-foreground">Tried as a visitor, only in parameters the browser saw. Nothing proven is not the same as safe.</p>
        </div>
      )}
    </Block>
  );
}
