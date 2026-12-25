import { renderToStaticMarkup } from "react-dom/server";
import ScanStatusBanner from "./ScanStatusBanner";
import { notRunFrom } from "./useNotRun";

jest.mock("axios", () => ({ __esModule: true, default: {} }));

describe("ScanStatusBanner", () => {
  const html = (scan) => renderToStaticMarkup(<ScanStatusBanner scan={scan} />);

  it("should say nothing for a scan that finished", () => {
    expect(html({ status: "completed" })).toBe("");
  });

  it("should say what the repository left out, also on a finished scan", () => {
    const detail = "The repository's .gitleaksignore (2 entries) narrowed what gitleaks reports.";
    const narrowed = { scanner: "gitleaks", reason: "repository_ignore_file", detail };
    expect(html({ status: "completed", status_reasons: [narrowed] })).toContain("(2 entries)");
    const partial = html({ status: "partial", status_reasons: [{ scanner: "gosec", reason: "failed" }, narrowed] });
    expect(partial).toContain("Did not run to the end: Gosec.");
  });

  it("should name the scanners a partial scan is missing", () => {
    const text = html({ status: "partial", status_reasons: [{ scanner: "gosec", reason: "failed" }, { scanner: "kube_bench", reason: "failed" }] });
    expect(text).toContain("This scan is incomplete");
    expect(text).toContain("Gosec");
    expect(text).toContain("the list is not complete");
  });

  it("should show the warnings of a scan that finished", () => {
    const text = html({ status: "completed", warnings: ["Test data was left on the target: /api/posts/1"] });
    expect(text).toContain("Check before closing this scan");
    expect(text).toContain("Test data was left on the target: /api/posts/1");
    expect(text).not.toContain("incomplete");
  });

  it("should show the warnings beside the reason an unfinished or running scan gives", () => {
    for (const status of ["partial", "failed", "cancelled", "running"]) {
      expect(html({ status, warnings: ["Left a test object"] })).toContain("Left a test object");
    }
  });

  it("should say how many access tests ran, were skipped, failed or could not decide", () => {
    const access_suite = { tests_run: 12, tests_skipped: 3, tests_errored: ["a"], inconclusive: ["b", "c"] };
    expect(html({ status: "completed", access_suite })).toContain(
      "Access tests: 12 planned, 3 skipped, 1 failed to run, 2 could not be decided.",
    );
    expect(html({ status: "completed", access_suite: { skipped: "needs two identities" } })).toBe("");
  });

  const ignored = { scanner: ".fortknoxx/ignore.yml", reason: "rule 1 was rejected: needs a reason", kind: "config" };

  it("should say which suppression settings were not used when a scan finished", () => {
    const text = html({ status: "completed", status_reasons: [ignored] });
    expect(text).toContain("Some repository settings were not used");
    expect(text).toContain(".fortknoxx/ignore.yml: rule 1 was rejected: needs a reason");
    expect(text).not.toContain("Did not run to the end");
    expect(text).not.toContain("incomplete");
  });

  it("should not call the checkout a scanner that did not run when links were removed", () => {
    const text = html({ status: "partial", status_reasons: [{ scanner: "gosec", reason: "failed" }, { scanner: "checkout", reason: "links_removed", count: 2 }] });
    expect(text).toContain("Gosec");
    expect(text).not.toContain("Checkout");
  });

  it("should not count ignored settings as a scanner that did not run", () => {
    const text = html({ status: "partial", status_reasons: [{ scanner: "gosec", reason: "failed" }, ignored] });
    expect(text).toContain("Did not run to the end: Gosec.");
    expect(text).toContain("rule 1 was rejected");
  });

  it("should not let a failed or running scan read as clean", () => {
    expect(html({ status: "failed", error_message: "The target stopped answering" })).toContain("says nothing about whether there are issues");
    expect(html({ status: "running" })).toContain("not final");
  });
});

describe("notRunFrom", () => {
  it("should mark scanners that failed or are not installed, by name", () => {
    const ledger = { scanners_failed_or_skipped: [{ name: "Zap", status: "unavailable", error: "Scanner not available/installed" }, { name: "gosec", status: "failed", error: "could not compile" }] };
    expect(notRunFrom(ledger)).toEqual({
      zap: { label: "Not installed", reason: "Scanner not available/installed" },
      gosec: { label: "Failed", reason: "could not compile" },
    });
    expect(notRunFrom(null)).toEqual({});
  });
});
