import { Bullets, Facts, Section, Sub } from "./parts";

export default function LiveTesting() {
  return (
    <Section id="live-testing" title="Test a running application">
      <p>
        Reading code can&apos;t show whether one customer can open another customer&apos;s order. For that, open a
        repository, choose the tab Live Testing, and enter the address of a test installation and at least two normal test
        users who each have some data. An administrator is optional and lets the test check admin functions too.
      </p>
      <p>
        The test then signs in as each user and tries to reach what belongs to the other. The table under Who can reach
        what shows the outcome. Approve it once it is right, and the release gate fails when a later test finds more open.
      </p>
      <p>
        Use a test installation and test accounts. The test creates data of its own and deletes it again; if the
        application refuses that, the finding names what is left. Users can have two-factor codes. Logins through another
        provider, such as Google or Okta, are not supported.
      </p>
      <Sub title="Which application, and who allowed it">
        <Bullets>
          <li>A new address is treated as <strong>Production</strong> until you choose another environment.</li>
          <li>
            <strong>Proof of control.</strong> Tests that write or attack, and agent tests, are refused until you have
            shown the address is yours: issue a challenge, publish the file it names, then choose Check now. The content
            of the file is shown once.
          </li>
          <li>
            <strong>Approvals.</strong> A production application is tested only with an approval that an approver
            created for this repository. It says what the test may do and is valid for 24 hours.
          </li>
          <li>
            On production the test only reads unless you tick &ldquo;may create and delete test data&rdquo; or
            &ldquo;may send attack requests&rdquo;. The approval must allow what you tick.
          </li>
          <li>If the server refuses to start a test, its reason is shown beside the button.</li>
        </Bullets>
      </Sub>
      <Sub title="What the test did">
        <p>
          The <strong>Run</strong> tab of a live or agent test lists, in this order: test data left on the application
          (someone must remove it), who could sign in, every check with how it ended, what was not run or gave no clear
          answer, and the counts. &ldquo;Sign-in not confirmed&rdquo; is neither a success nor a wrong password.
          While a test is running the page says &ldquo;Not final&rdquo;. A test that was cancelled, timed out or ended
          partial says so; only a completed one reads as finished.
        </p>
      </Sub>
      <Facts
        caption="How sure a finding is"
        head={["Shown as", "Meaning"]}
        rows={[
          ["Proven", "The effect was seen, for example another user's data came back"],
          ["Tested live", "A request to the running application showed the behaviour"],
          ["Traced in code", "The path from the input to the dangerous place was followed"],
          ["No label", "A rule or a known vulnerability fits, and nothing more was checked"],
        ]}
      />
    </Section>
  );
}
