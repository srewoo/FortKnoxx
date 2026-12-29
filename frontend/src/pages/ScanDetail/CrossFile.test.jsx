import { renderToStaticMarkup } from "react-dom/server";
import CrossFileCoverage from "./CrossFileCoverage";
import TracePath from "./TracePath";

const STEPS = [
  { kind: "source", file_path: "src/UserController.java", line: 22, code: "name" },
  { kind: "sink_in_call", file_path: "src/UserController.java", line: 23, code: "userRepo.byName" },
  { kind: "sink", file_path: "src/UserRepo.java", line: 41, code: "sql" },
];
const SUMMARY = {
  languages: ["Java"], findings: 3, cross_file_findings: 2, files_not_analysed: 4, unparsed_files: 1,
  languages_not_covered: ["Go"], gaps: [], limits: ["Calls more than 5 deep"], depth_capped_rules: [],
};

describe("TracePath", () => {
  it("should list the steps from where data comes in to where it is used", () => {
    const html = renderToStaticMarkup(<TracePath vuln={{ taint_trace: STEPS, cross_file: true }} />);
    expect(html.indexOf("UserController.java:22")).toBeGreaterThan(-1);
    expect(html.indexOf("UserController.java:22")).toBeLessThan(html.indexOf("UserRepo.java:41"));
    expect(html).toContain("Data comes in");
    expect(html).toContain("Used here");
    expect(html).toContain("across files");
  });

  it("should say what was left out and that the verifier disagreed", () => {
    const vuln = { taint_trace: STEPS, trace_elided: 7, verifier_note: "The single-file verifier disagrees: a constant" };
    const html = renderToStaticMarkup(<TracePath vuln={vuln} />);
    expect(html).toContain("7 steps in the middle are not shown");
    expect(html).toContain("disagrees: a constant");
  });

  it("should render nothing for a finding without a path", () => {
    expect(renderToStaticMarkup(<TracePath vuln={{}} />)).toBe("");
  });
});

describe("CrossFileCoverage", () => {
  const show = (cross_file) => renderToStaticMarkup(<CrossFileCoverage scan={{ cross_file }} />);

  it("should say what was analysed and what was not", () => {
    const html = show(SUMMARY);
    expect(html).toContain("Java");
    expect(html).toContain("3 flows reported, 2 across files");
    expect(html).toContain("Not analysed: Go; 4 files that were skipped; 1 file that could not be read");
    expect(html).toContain("Calls more than 5 deep");
  });

  it("should never call an empty result safe", () => {
    const html = show({ ...SUMMARY, findings: 0, cross_file_findings: 0 });
    expect(html).toContain("No flows reported");
    expect(html.toLowerCase()).not.toContain("safe");
  });

  it("should put gaps first when the analysis was incomplete, and say when nothing ran", () => {
    const html = show({ ...SUMMARY, languages: [], findings: 0, gaps: ["The Java analysis ran out of its time budget"] });
    expect(html).toContain("Incomplete");
    expect(html).toContain("ran out of its time budget");
    expect(html).toContain("Nothing was analysed");
    expect(html).not.toContain("No flows reported");
  });

  it("should render nothing when the scan did not run it", () => {
    expect(show(null)).toBe("");
    expect(renderToStaticMarkup(<CrossFileCoverage scan={null} />)).toBe("");
  });
});
