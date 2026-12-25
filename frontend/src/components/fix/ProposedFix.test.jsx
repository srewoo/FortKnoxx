import { renderToStaticMarkup } from "react-dom/server";
import { mount } from "@/testing/mount";
import DiffView from "./DiffView";
import { diffLines, headline, patchName, word } from "./fixText";
import ProposedFix, { FixResult } from "./ProposedFix";
import VerificationSteps from "./VerificationSteps";

jest.mock("axios", () => ({ __esModule: true, default: { post: (url, body) => global.mockPost(url, body) } }));

const FINDING = { id: "v1", file_path: "app.py" };
const DIFF = "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n-eval(x)\n+ast.literal_eval(x)\n <img src=x onerror=alert(1)>\n";
const step = (status, reason = "because") => ({ status, reason });
const check = (status, over = {}) => ({
  verified: status === "verified",
  status,
  reason: "Bandit still reports it on the patched file",
  scanner: "Bandit",
  steps: { applies: step("passed"), finding_gone: step(status === "verified" ? "passed" : "failed"), tests_passed: step("not_checked", "no sandbox") },
  checked_at: "2026-12-25T10:00:00Z",
  ...over,
});
const result = (over = {}) => ({ diff: DIFF, provider: "anthropic", model: null, cached: false, error: null, safety_warnings: [], verification: check("verified"), ...over });
const text = (html) => html.replace(/<[^>]+>/g, " ").replace(/&#x27;/g, "'").replace(/\s+/g, " ");
const shown = (over) => text(renderToStaticMarkup(<FixResult finding={FINDING} result={result(over)} />));

describe("headline", () => {
  it("should say what the scanner no longer reports, and that tests were not run, when verified", () => {
    const top = headline(result());
    expect(top.text).toBe("Bandit no longer reports this on the patched file. Tests were not run.");
  });

  it("should never call a patch fixed or safe", () => {
    for (const status of ["verified", "failed", "not_checked", "something_new"]) {
      expect(shown({ verification: check(status) })).not.toMatch(/\b(fixed|safe)\b/i);
    }
  });

  it("should say Not verified when the server sent no record", () => {
    expect(headline({ diff: DIFF }).text).toBe("Not verified.");
    expect(headline({ diff: DIFF, verification: {} }).text).toBe("Not verified.");
  });

  it("should give the server's word and reason for failed and not_checked", () => {
    expect(headline(result({ verification: check("failed") }))).toMatchObject({ text: "Check failed.", detail: "Bandit still reports it on the patched file" });
    expect(headline(result({ verification: check("not_checked") })).text).toBe("Not checked.");
  });

  it("should print an unknown status as received", () => {
    expect(headline(result({ verification: check("not_verifiable") })).text).toBe("not_verifiable");
    expect(word("skipped").label).toBe("skipped");
    expect(word(undefined).label).toBe("Not recorded");
  });

  it("should mark a patch with an error as rejected, whatever else came back", () => {
    const html = shown({ error: "git apply --check: does not apply", verification: check("failed") });
    expect(html).toContain("Rejected");
    expect(html).toContain("git apply --check: does not apply");
  });
});

describe("FixResult", () => {
  it("should put the diff in the page as text, never as markup", () => {
    const html = renderToStaticMarkup(<FixResult finding={FINDING} result={result()} />);
    expect(html).toContain("+ast.literal_eval(x)");
    expect(html).toContain("-eval(x)");
    expect(html).toContain("&lt;img src=x onerror=alert(1)&gt;");
    expect(html).not.toContain("<img");
  });

  it("should list each step with its own word and reason", () => {
    const html = text(renderToStaticMarkup(<VerificationSteps verification={check("verified", { steps: { applies: step("passed"), finding_gone: step("passed"), tests_passed: step("not_checked", "no sandbox"), extra_step: step("odd") } })} />));
    expect(html).toContain("The repository's own tests pass: Not checked");
    expect(html).toContain("no sandbox");
    expect(html).toContain("extra_step: odd");
  });

  it("should list safety warnings above the patch and offer no way to apply it", () => {
    const html = renderToStaticMarkup(<FixResult finding={FINDING} result={result({ safety_warnings: [{ rule: "foreign-host", line: 5, match: "evil.example" }], verification: check("not_checked") })} />);
    expect(html.indexOf("fix-warnings")).toBeLessThan(html.indexOf("fix-diff"));
    expect(text(html)).toContain("foreign-host, line 5: evil.example");
    expect(text(html)).not.toMatch(/\bapply\b/i);
    expect(html).toContain("Download .patch");
  });

  it("should say so when no patch came back", () => {
    expect(shown({ diff: "", error: "LLM did not return a unified diff" })).toContain("No patch was returned.");
  });
});

describe("DiffView", () => {
  it("should class lines by their first character and keep the sign", () => {
    expect(diffLines(DIFF).map((line) => line.kind)).toEqual(["meta", "meta", "meta", "removed", "added", "context"]);
  });

  it("should show a capped diff as N of M", () => {
    const long = Array.from({ length: 30 }, (_, n) => `+line ${n}`).join("\n");
    const html = text(renderToStaticMarkup(<DiffView diff={long} limit={10} />));
    expect(html).toContain("Showing 10 of 30 lines. Download the patch for the rest.");
  });

  it("should not take a path from the finding into the file name", () => {
    expect(patchName({ id: "../../etc/passwd" })).toBe("fortknoxx-fix-______etc_passwd.patch");
  });
});

describe("ProposedFix", () => {
  let page;
  afterEach(async () => {
    await page?.unmount();
    delete global.mockPost;
  });
  const button = () => page.byTestId("propose-fix-btn-v1");

  it("should name the provider on the button and ask for nothing until it is pressed", async () => {
    global.mockPost = () => { throw new Error("must not be called"); };
    page = await mount(<ProposedFix finding={FINDING} provider="anthropic" providerLabel="Claude" model="m" />);
    expect(button().textContent).toContain("Propose a fix (sends this code to Claude)");
    expect(page.byTestId("fix-result")).toBeNull();
  });

  it("should say what is happening while the server works", async () => {
    global.mockPost = () => new Promise(() => {});
    page = await mount(<ProposedFix finding={FINDING} provider="anthropic" />);
    await page.click(button());
    expect(page.text()).toContain("Cloning and asking the model");
    expect(button().disabled).toBe(true);
  });

  it("should show the result in the page, with no alert", async () => {
    const calls = [];
    global.mockPost = (url, body) => { calls.push([url, body]); return Promise.resolve({ data: result() }); };
    window.alert = () => { throw new Error("alert must not be used"); };
    page = await mount(<ProposedFix finding={FINDING} provider="openai" model="gpt-5" />);
    await page.click(button());
    expect(calls[0][0]).toMatch(/\/api\/autofix$/);
    expect(calls[0][1]).toEqual({ vulnerability_id: "v1", provider: "openai", model: "gpt-5" });
    expect(page.byTestId("fix-diff").textContent).toContain("+ast.literal_eval(x)");
    expect(page.byTestId("fix-headline").textContent).toContain("Tests were not run.");
  });

  it("should show the server's refusal in its own words", async () => {
    global.mockPost = () => Promise.reject(Object.assign(new Error("x"), { response: { data: { detail: "LLM orchestrator not configured" } } }));
    page = await mount(<ProposedFix finding={FINDING} provider="openai" />);
    await page.click(button());
    expect(page.byTestId("fix-error").textContent).toBe("No fix was proposed. LLM orchestrator not configured");
    expect(page.byTestId("fix-result")).toBeNull();
  });
});
