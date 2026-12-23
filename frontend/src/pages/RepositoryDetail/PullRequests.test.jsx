import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import PullRequestChecks from "./PullRequestChecks";
import PullRequestScans, { resultOf } from "./PullRequestScans";

jest.mock("@/lib/auth", () => ({ Can: ({ children }) => children }));

const render = (element) => renderToStaticMarkup(<MemoryRouter>{element}</MemoryRouter>);

describe("PullRequestChecks", () => {
  it("should offer to switch on checks when they are off", () => {
    expect(render(<PullRequestChecks checks={{ enabled: false }} provider="gitlab" />)).toContain("Switch on merge request checks");
  });

  it("should show the secret only when it was just created", () => {
    const saved = { enabled: true, path: "/api/hooks/git/abc" };
    expect(render(<PullRequestChecks checks={{ ...saved, secret: "s3cret" }} provider="github" />)).toContain("s3cret");
    const later = render(<PullRequestChecks checks={saved} provider="github" />);
    expect(later).toContain("/api/hooks/git/abc");
    expect(later).not.toContain("won&#x27;t be shown again");
  });
});

describe("PullRequestScans", () => {
  it.each([
    [{ status: "completed", vulnerabilities_count: 0 }, "No new problems"],
    [{ status: "completed", vulnerabilities_count: 1 }, "1 new problem"],
    [{ status: "partial", vulnerabilities_count: 0 }, "No new problems, but not everything could be checked"],
    [{ status: "failed", error_message: "Branch 'x' does not exist" }, "Branch 'x' does not exist"],
    [{ status: "queued" }, "Waiting"],
  ])("should describe %j", (scan, text) => {
    expect(resultOf(scan)).toBe(text);
  });

  it("should say when the result did not reach the pull request", () => {
    const pull = { number: 7, head_sha: "a".repeat(40), report_error: "The token needs permission" };
    const scan = { id: "s", status: "completed", vulnerabilities_count: 2, started_at: "2026-12-23", pull_request: pull };
    const html = render(<PullRequestScans scans={[scan]} />);
    expect(html).toContain("#7");
    expect(html).toContain("The token needs permission");
    expect(html).toContain('href="/scan/s"');
  });
});
