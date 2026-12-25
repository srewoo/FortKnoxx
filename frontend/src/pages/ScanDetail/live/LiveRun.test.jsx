import { renderToStaticMarkup } from "react-dom/server";
import axios from "axios";
import { flush, mount } from "@/testing/mount";
import { tabsFor } from "../scanTabs";
import { checksFrom } from "./Checks";
import LiveRunTab, { RunView, cancelSentence } from "./LiveRunTab";
import SAMPLE from "@/testing/contracts/coverage_live.json";

jest.mock("axios", () => ({ __esModule: true, default: { get: () => Promise.resolve({ data: null }), post: () => Promise.resolve({ data: {} }) } }));

const LIVE = { id: "s1", scan_type: "dast", status: "partial" };

const ACCESS = {
  status: "partial", reason: "1 access tests could not be carried out.", skipped: null,
  tests_run: 4, tests_skipped: 1, confirmed: 1, needs_review: null,
  inconclusive: [{ test_id: "FK-BL001", target: "/orders/{id}", reason: "both users got 500" }],
  not_run: [{ test_id: "FK-BL005", target: "/orders/{id}", reason: "no working starting request" }],
  tests_errored: [{ test_id: "FK-BL006", target: "/orders/{id}", reason: "the test itself failed" }],
  identities: [
    { name: "alice", login_state: "verified", reason: "" },
    { name: "bob", login_state: "unverified", reason: "no page shows who is signed in" },
    { name: "carol", login_state: "failed", reason: "the login was refused" },
  ],
  skipped_tests: [{ test: "FK-BL001 /orders/{id}", reason: "bob was not signed in" }],
  left_out: [{ what: "routes", count: 12 }], sampled: [],
  test_data_left_at: [{ method: "DELETE", url: "https://app.example.com/orders/9", object_id: "9", reason: "not deleted" }],
  canary_survivors: [], canary_unchecked: [], canary_cleanup_failed: 0,
  totals: { not_run: 450 },
};

const LEDGER = {
  final: true, scan_completeness: "PARTIAL",
  scanners_executed: [{ name: "HeaderProbe", status: "completed", findings_count: 0 }],
  scanners_failed_or_skipped: [
    { name: "Nuclei", status: "failed", error: "Nuclei did not run to the end: exit 2" },
    { name: "ZAP", status: "partial", reason: "It stopped early.", auth_state: "unverified" },
    { name: "Schemathesis", status: "not_run", error: "Schemathesis is not installed, so its checks did not run." },
  ],
  warnings: ["Test data was left on the target and should be removed: /orders/9"],
  access: ACCESS, agent: null,
};

const html = (ledger, scan = LIVE) => renderToStaticMarkup(<RunView ledger={ledger} scan={scan} scanId="s1" onChanged={() => {}} />);

describe("Run tab", () => {
  it("should list a check that only reported an error", () => {
    expect(checksFrom(LEDGER).map((run) => run.name)).toEqual(["Nuclei", "ZAP", "Schemathesis", "HeaderProbe"]);
    const page = html(LEDGER);
    expect(page).toContain("Nuclei did not run to the end: exit 2");
    expect(page).toContain("It stopped early.");
  });

  it("should tell a check that did not run from one that ran in part", () => {
    const page = html(LEDGER);
    expect(page).toContain("Did not run");
    expect(page).toContain("Incomplete: some checks did not run");
  });

  it("should never show an unconfirmed sign-in as a success or a wrong password", () => {
    const page = html({ ...LEDGER, access: { ...ACCESS, identities: [ACCESS.identities[1]] } });
    expect(page).toContain("Sign-in not confirmed");
    expect(page).not.toContain(">Signed in<");
    expect(page).not.toContain("Sign-in failed");
  });

  it("should put data left on the application first and say what was not done", () => {
    const page = html(LEDGER);
    expect(page.indexOf("run-data-left")).toBeLessThan(page.indexOf("run-sign-ins"));
    expect(page).toContain("https://app.example.com/orders/9");
    expect(page).toContain("Could not be carried out (1)");
    expect(page).toContain("Not run (450)");
    expect(page).toContain("Showing 1 of 450.");
    expect(page).toContain("12 routes left out because of a limit");
  });

  it("should read a missing number or part as not recorded, never as zero", () => {
    const page = html({ ...LEDGER, warnings: null, access: null });
    expect(page).toContain("Not recorded for this scan");
    expect(page).not.toContain("recorded no warnings");
    expect(html(LEDGER)).toMatch(/Need review<\/dt><dd[^>]*>Not recorded/);
  });

  it("should show no completeness while the test is running", () => {
    const page = html({ ...LEDGER, final: false, scan_completeness: "IN_PROGRESS" });
    expect(page).toContain("Not final");
    expect(page).not.toContain("run-completeness");
  });

  it("should show an agent's own summary as text with why it stopped", () => {
    const agent = { stop_reason: "budget", narrative: "<img src=x onerror=1>", narrative_caveat: "It claims more than it tested.", limits_reached: [], finished_by_agent: false };
    const page = html({ ...LEDGER, access: null, agent }, { id: "s1", scan_type: "pentest" });
    expect(page).toContain("turn, token or cost limit");
    expect(page).toContain("&lt;img src=x onerror=1&gt;");
    expect(page).toContain("It claims more than it tested.");
    expect(page).not.toContain("run-sign-ins");
  });

  it("should render the answer the server really gives (contract sample)", () => {
    const page = html(SAMPLE);
    expect(page).toContain("Sign-in not confirmed");
    expect(page).toContain("https://app.example.com/orders/9");
    expect(page).not.toContain("s3cret-value");
    expect(page).toContain("Could not be carried out (1)");
    expect(page).toContain("1 marked test object(s) could not be deleted.");
  });

  it("should offer the tab only for live and agent scans", () => {
    const ids = (scan) => tabsFor(scan).map((tab) => tab.id);
    expect(ids(LIVE)).toContain("run");
    expect(ids({ scan_type: "pentest" })).toContain("run");
    expect(ids({ scan_type: null })).not.toContain("run");
    expect(ids({ scan_type: "pull_request" })).not.toContain("run");
  });

  it("should say that marking a scan cancelled does not stop its requests at once", () => {
    expect(cancelSentence({ changed: true, traffic_stopped: false })).toContain("next checkpoint");
    expect(cancelSentence({ changed: true, traffic_stopped: true })).toContain("have stopped");
    expect(cancelSentence({ changed: false })).toContain("already ended");
  });
});

describe("Run tab loading", () => {
  let view;
  afterEach(async () => {
    await view?.unmount();
    view = null;
  });

  it("should say that a failed load is not a clean run", async () => {
    axios.get = () => Promise.reject({ response: { data: { detail: "Scan not found" } } });
    view = await mount(<LiveRunTab scan={LIVE} scanId="s1" />);
    await flush();
    expect(view.text()).toContain("This does not mean the test ran cleanly.");
    expect(view.text()).toContain("Scan not found");
    expect(view.byTestId("live-run")).toBeNull();
  });

  it("should show the run once it loads, and cancel a running one", async () => {
    const posted = [];
    axios.get = () => Promise.resolve({ data: { ...LEDGER, final: false } });
    axios.post = (url) => {
      posted.push(url);
      return Promise.resolve({ data: { changed: true, traffic_stopped: false } });
    };
    view = await mount(<LiveRunTab scan={LIVE} scanId="s1" />, { permissions: ["scan:stop"] });
    await flush();
    expect(view.byTestId("run-not-final")).not.toBeNull();
    await view.click(view.byTestId("run-cancel"));
    expect(posted[0]).toContain("/scans/s1/cancel");
    expect(view.text()).toContain("next checkpoint");
  });

  it("should hide cancel from a caller who may not stop scans", async () => {
    axios.get = () => Promise.resolve({ data: { ...LEDGER, final: false } });
    view = await mount(<LiveRunTab scan={LIVE} scanId="s1" />);
    await flush();
    expect(view.byTestId("run-cancel")).toBeNull();
  });

  it("should not say a check is still to report once the run has ended", () => {
    const ended = html({ scan_id: "s1", final: true, scan_completeness: "PARTIAL", scanners_executed: [], scanners_failed_or_skipped: [] });
    expect(ended).toContain("No check was recorded for this run.");
    expect(ended).not.toContain("reported yet");
    expect(html({ scan_id: "s1", final: false, scanners_executed: [], scanners_failed_or_skipped: [] })).toContain("No check has reported yet.");
  });
});
