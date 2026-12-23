import { Facts, Section } from "./parts";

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
