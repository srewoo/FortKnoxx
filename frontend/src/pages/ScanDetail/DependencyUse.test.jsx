import { renderToStaticMarkup } from "react-dom/server";
import DependencyUse from "./DependencyUse";

const html = (vuln) => renderToStaticMarkup(<DependencyUse vuln={vuln} />);
const answer = (extra) => ({ reachability: { status: "reachable", basis: "import", reason: "The code imports yaml.", ...extra } });

describe("DependencyUse", () => {
  it("should show nothing when the server said nothing", () => {
    expect(html({})).toBe("");
    expect(html({ reachable: null, reachability: null })).toBe("");
  });

  it("should keep the Go wording when only the old field is set", () => {
    expect(html({ reachable: true })).toContain("Your code calls the vulnerable function");
  });

  it("should show an import with its file and line as text", () => {
    const out = html(answer({ evidence: { file: "app/main.py", line: 3, text: "import yaml" } }));

    expect(out).toContain("Used by your code");
    expect(out).toContain("app/main.py:3");
    expect(out).toContain("import yaml");
    expect(out).not.toContain("calls the vulnerable function");
  });

  it("should say the function is called only when the server found a use of it", () => {
    expect(html(answer({ basis: "symbol" }))).toContain("Your code calls the vulnerable function");
  });

  it("should say that a missing import leaves the finding as it is", () => {
    const out = html(answer({ status: "not_found", basis: null, reason: "No import of yaml was found. This is not proof of safety." }));

    expect(out).toContain("No import found");
    expect(out).toContain("This is not proof of safety");
    expect(out).toContain("The finding still counts");
    expect(out).not.toMatch(/safe to ignore|not affected|not exploitable/i);
  });

  it("should give the reason when the use is not known", () => {
    const out = html(answer({ status: "unknown", basis: null, reason: "A file could not be read." }));

    expect(out).toContain("Use not known");
    expect(out).toContain("A file could not be read.");
    expect(out).not.toContain("The finding still counts");
  });

  it("should print a status it does not know as it came", () => {
    expect(html(answer({ status: "maybe_later", reason: "" }))).toContain("maybe_later");
  });

  it("should render code from the scanned repository as text", () => {
    const out = html(answer({ evidence: { file: "a.js", line: 1, text: '<img src=x onerror="alert(1)">' } }));

    expect(out).not.toContain("<img");
    expect(out).toContain("&lt;img");
  });
});
