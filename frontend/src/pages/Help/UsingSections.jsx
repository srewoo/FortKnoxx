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
        is left into three places, on the tabs of a scan:
      </p>
      <Facts
        caption="Where findings go"
        head={["Place", "What is in it"]}
        rows={[
          ["Findings", "Findings with evidence. These count towards the score."],
          ["Left out, Held for review", "Probably not a problem: matched only on a name, no exact location, a vulnerable Go package your code never calls, a package only used for building or testing, test code, or doubted by the AI review (never a critical one). Each one says why, and you can still decide it. The release gate still counts findings that only the AI review held."],
          ["Left out, Removed", "A read-only record of what the scan dropped and at which step: duplicates, dummy keys, third-party paths, and anything hidden by an ignore file or a comment in the code. Those last two are marked as hidden by the scanned repository itself."],
        ]}
      />
      <Sub title="Release gate">
        <p>
          The line under the status of a scan, on the repository header and on the Triage page is the gate as the
          server worked it out: <strong>Passed</strong>, <strong>Failed</strong> with the findings that fail it, or{" "}
          <strong>Not passed: could not be decided</strong> when the scan did not finish. If the gate cannot be read,
          the page says so; that is not a pass. A live test never reads plain &ldquo;Passed&rdquo;, only &ldquo;No
          blocking findings from the checks that ran&rdquo;, because checks nobody asked for did not run.
        </p>
      </Sub>
      <Sub title="Your decisions">
        <p>
          Open a finding and choose <strong>Confirm issue</strong> or <strong>Not an issue</strong>. Later scans
          remember your answer until the code around the finding changes. If people reject a scanner rule at least 80% of
          the time, after five or more decisions, its new findings go to Held for review.
        </p>
        <p>
          When second-person review is on, dismissing a finding that fails the gate only asks for it. The finding reads
          &ldquo;Waiting for a second person&rdquo; and still counts until someone else approves it. People who may
          approve see <Link to="/reviews" className={link}>Reviews</Link> in the navigation, with the oldest request
          first. Nobody can approve their own request. <strong>Withdraw</strong> takes a request back.
        </p>
        <p>To ignore a finding for everyone, add a rule with a reason to <Code>.fortknoxx/ignore.yml</Code> in the repository. It then shows under Left out, Removed.</p>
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
      <Sub title="Numbers that are missing">
        <p>
          &ldquo;Not recorded&rdquo; means the scan did not store that number. It is not a zero. Live tests have
          severity counts but no scores.
        </p>
      </Sub>
      <Sub title="Export">
        <p>
          <strong>Export</strong> at the top of a scan offers SARIF, VEX, an HTML report, the latest SBOM of the
          repository, an evidence pack for auditors and <strong>Send to DefectDojo</strong>, which names the destination
          and asks first. If the server refuses, for example because the scan is still running, its reason is shown.
          An evidence pack of an unfinished scan has INCOMPLETE in its file name.
        </p>
        <p>
          <strong>Export CSV</strong> and <strong>Export JSON</strong> above the list save the issues that match your
          filters.
        </p>
      </Sub>
    </Section>
  );
}
