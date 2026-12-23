import { Link } from "react-router-dom";
import facts from "./helpFacts.json";
import { Bullets, Code, Facts, Section, Steps, Sub } from "./parts";

const { scoreWeights } = facts;
const link = "underline underline-offset-4 hover:no-underline";

export function FirstScan() {
  return (
    <Section id="first-scan" title="Run your first scan">
      <Steps>
        <li>
          For private repositories, connect GitHub or GitLab under Git Integrations in{" "}
          <Link to="/settings" className={link}>Settings</Link>. Public repositories don&apos;t need this.
        </li>
        <li>
          Open <Link to="/add-repository" className={link}>Add Repository</Link>, paste the repository URL and pick a
          branch. If Settings has a token for that server, it is used automatically.
        </li>
        <li>Open the repository from the dashboard and choose <strong>Start Scan</strong>.</li>
        <li>When the scan is done, open it from Scan History to see the results.</li>
      </Steps>
      <p>
        A scan takes a few minutes for a typical service and stops after an hour at most. Each one downloads the
        latest code and deletes that copy when it finishes. <strong>Update &amp; Rescan</strong> on a
        repository card does the same thing.
      </p>
      <Sub title="How a scan can end">
        <Facts
          caption="Scan statuses"
          head={["Status", "Meaning"]}
          rows={[
            ["completed", "Every scanner that ran finished."],
            ["partial", "At least one scanner crashed or timed out. The results are real but incomplete, so don't read a low count as good news."],
            ["failed", "The code could not be downloaded, or no scanner finished."],
            ["timed_out", "The scan reached its time limit."],
          ]}
        />
      </Sub>
    </Section>
  );
}

export function Results() {
  return (
    <Section id="results" title="Read the results">
      <p>
        Scanners often report the same problem, and many reports are wrong. FortKnoxx merges duplicates and sorts what
        is left into three places:
      </p>
      <Facts
        caption="Where findings go"
        head={["Place", "What is in it"]}
        rows={[
          ["All Issues", "Findings with evidence. These count towards the score."],
          ["Needs review", "Probably not a problem: matched only on a name, no exact location, a vulnerable Go package your code never calls, a package only used for building or testing, test code, or doubted by the AI review (never a critical one). Each one says why."],
          ["Suppressed", "Shown to be harmless, such as dummy keys. Kept on the scan record with the reason, but not shown on the page."],
        ]}
      />
      <Sub title="Your decisions">
        <p>
          Open a finding and choose <strong>Confirm issue</strong> or <strong>Not an issue</strong>. Later scans
          remember your answer until the code around the finding changes. If people reject a scanner rule at least 80% of
          the time, after five or more decisions, its new findings go to Needs review.
        </p>
        <p>To ignore a finding for everyone, add a rule with a reason to <Code>.fortknoxx/ignore.yml</Code> in the repository.</p>
      </Sub>
      <Sub title="Security score">
        <p>
          The score starts at 100 and drops for every confirmed problem: {scoreWeights.critical} points for critical,{" "}
          {scoreWeights.high} for high, {scoreWeights.medium} for medium and {scoreWeights.low} for low. A package counts
          once however many vulnerabilities it has, because one upgrade fixes them. Findings the scanners are less sure of
          cost up to half as much.
        </p>
        <p>70 and above is shown as good, 40 to 69 as fair, and below 40 as poor.</p>
      </Sub>
      <Sub title="What to fix first">
        <Bullets>
          <li>Anything marked as known to be exploited in attacks.</li>
          <li>Real keys in the code. Replace the key at the provider; deleting the line isn&apos;t enough, because it stays in the Git history.</li>
          <li>Vulnerable packages marked &ldquo;Your code calls the vulnerable function&rdquo;.</li>
          <li>Then by severity.</li>
        </Bullets>
      </Sub>
      <Sub title="Export">
        <p>
          <strong>Export CSV</strong> and <strong>Export JSON</strong> save the issues that match your filters. The Triage
          page of a repository has an evidence pack for auditors.
        </p>
      </Sub>
    </Section>
  );
}
