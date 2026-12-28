import { Link } from "react-router-dom";
import facts from "./helpFacts.json";
import ScannerTable from "./ScannerTable";
import { Bullets, Code, CodeBlock, Facts, Section, Sub } from "./parts";

const { maxFindingsSentToLlm } = facts;
const link = "underline underline-offset-4 hover:no-underline";
const API = process.env.REACT_APP_BACKEND_URL || "http://localhost:8000";

const CI_EXAMPLE = `export FORTKNOXX_URL=${API}   # and FORTKNOXX_TOKEN

# Only what a branch changes compared with main
python3 fortknoxx.py diff REPO_ID --base main --commit $(git rev-parse HEAD)

# The whole repository, with a SARIF file for GitHub code scanning
python3 fortknoxx.py scan REPO_ID --profile standard --sarif fortknoxx.sarif`;

export function Scanners() {
  return (
    <Section id="scanners" title="Scanners">
      <p>
        A scan started here runs every scanner that is switched on and installed. Scanners without anything to check, such
        as Gosec in a project without Go, simply find nothing. Switch them on or off in{" "}
        <Link to="/settings" className={link}>Settings</Link>.
      </p>
      <ScannerTable />
    </Section>
  );
}

export function Ai() {
  return (
    <Section id="ai" title="AI features">
      <p>
        AI is optional. Add an OpenAI, Anthropic or Gemini key in <Link to="/settings" className={link}>Settings</Link>, or
        the URL and key of any OpenAI-compatible service, such as a company gateway. It is then used for:
      </p>
      <Bullets>
        <li>
          <strong>A second opinion.</strong> Up to {maxFindingsSentToLlm} code findings per scan are checked. The AI can move
          a finding to Needs review, but never delete it, and the release gate still counts it.
        </li>
        <li><strong>Get advice.</strong> Explains how to fix the finding you opened. Nothing checks this text.</li>
        <li>
          <strong>Propose a fix.</strong> Asks the model for a patch and checks it: does it apply, and does the scanner
          that found the problem still report it. Tests are not run. Read the patch, then copy or download it;
          FortKnoxx never changes your repository.
        </li>
      </Bullets>
    </Section>
  );
}

export function Privacy() {
  return (
    <Section id="privacy" title="What leaves your server">
      <p>Scanners run on the FortKnoxx server, but some of them contact other services:</p>
      <Facts
        caption="Data sent to other services"
        head={["Sent to", "What", "How to stop it"]}
        rows={[
          ["Your LLM provider", "Code around each checked finding, with values that look like keys masked. AI fixes send the finding you opened.", <>Don&apos;t set up a provider, or set <Code>FORTKNOXX_TRIAGE=0</Code> to stop only the automatic check</>],
          ["Snyk", "Your package list. With a Snyk token, also source code.", "Switch Snyk off"],
          ["Key providers", "TruffleHog tests a key it found, also old ones from the Git history, with the service that issued it.", "Switch TruffleHog off"],
          ["Vulnerability databases", "Package names and versions, and CVE numbers.", "Switch off the dependency scanners"],
        ]}
      />
      <p>API keys and Git tokens are stored encrypted, including a token typed when you add a repository.</p>
    </Section>
  );
}

export function Pipelines() {
  return (
    <Section id="ci" title="Use it in a pipeline">
      <p>
        Create an API token in <Link to="/settings" className={link}>Settings</Link> and store it as a secret in your CI
        system. Then run the script <Code>apps/cli/fortknoxx.py</Code>. It ends with 0 if the gate passed, 1 if it
        did not, and 2 if there is no verdict. Ready-made steps for GitHub and GitLab are in <Code>apps/ci</Code>.
      </p>
      <CodeBlock>{CI_EXAMPLE}</CodeBlock>
      <p>
        To get the result directly on a pull or merge request without a pipeline, open the repository and choose the tab
        Pull Requests or Merge Requests.
      </p>
      <Facts
        caption="Scan profiles"
        head={["Profile", "Use it for", "Gate fails on"]}
        rows={[
          ["quick", "Every push", "Critical"],
          ["standard", "Merge requests", "Critical and high"],
          ["comprehensive", "Nightly runs and releases", "Critical and high"],
        ]}
      />
      <p>
        Every profile also fails on incomplete scans and on vulnerabilities known to be exploited. To browse all endpoints, start a
        development server with <Code>FORTKNOXX_API_DOCS=true</Code> and open <Code>{API}/docs</Code>.
      </p>
      <Sub title="Send findings to DefectDojo">
        <p>
          Under Connections in <Link to="/settings/connections" className={link}>Settings</Link>, enter the address of
          DefectDojo, an engagement number and a token. The token is needed on every save and is never shown again.
          Nothing is sent on its own: someone chooses Send to DefectDojo in the Export menu of a scan.
        </p>
      </Sub>
      <Sub title="Notifications and tickets">
        <p>
          Also under Connections: destinations for Slack, Teams, e-mail, webhooks and Jira, each with rules that say which
          repositories and events reach it. A secret is stored encrypted and never shown again. Send test prints the answer
          of the other side as it came. &ldquo;Accepted&rdquo; means the other side took the message, not that anyone read it. A
          finding shows its Jira issue, and warns when the issue is done while the finding is still detected. Off unless an
          operator adds <Code>notifications</Code> to <Code>FORTKNOXX_EXPERIMENTAL</Code>.
        </p>
      </Sub>
      <Sub title="Scan a container image">
        <p>
          The Images button of a repository scans an image from its registry. Nothing in the image is run. The list shows
          the digest the registry served beside the tag that was asked for: the digest is what was scanned. Only public
          images on this server&apos;s registry list are read; a registry that asks for a login ends the scan as failed, which
          says nothing about the image. Off unless an operator adds <Code>image_scan</Code> to <Code>FORTKNOXX_EXPERIMENTAL</Code>.
        </p>
      </Sub>
    </Section>
  );
}

export function Troubleshooting() {
  return (
    <Section id="troubleshooting" title="Troubleshooting">
      <Sub title="A scanner says “Not Installed”">
        <p>Run this in the FortKnoxx folder on the server, then restart:</p>
        <CodeBlock>./install_all_scanners.sh</CodeBlock>
      </Sub>
      <Sub title="“Failed to clone repository”">
        <p>
          The Git token has expired or has no access to the repository, or the branch doesn&apos;t exist. Save a new token
          under Git Integrations. Repositories added with a saved token use the new one from the next scan.
        </p>
      </Sub>
      <Sub title="A scan ended as partial">
        <p>
          The reason is in <Code>backend/backend.log</Code>: search for the word &ldquo;failed&rdquo;. A missing token or a
          scanner that needs an update is the usual cause.
        </p>
      </Sub>
      <Sub title="A repository is stuck on “Scanning”">
        <p>If the server was restarted during a scan, that scan can&apos;t be continued. It is marked as failed when the server is back, and you can start a new one.</p>
      </Sub>
      <Sub title="Compliance shows “Licenses not detected”">
        <p>The license scanner did not finish, or none of your packages names a license it knows, so there is nothing to grade. This is common for Go projects.</p>
      </Sub>
      <Sub title="You need an access token to sign in">
        <p>Ask an administrator for one. On a new installation, the first token is in <Code>backend/.fortknoxx_admin_token</Code>.</p>
      </Sub>
    </Section>
  );
}
