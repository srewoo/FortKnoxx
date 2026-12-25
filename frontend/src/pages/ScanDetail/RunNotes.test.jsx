import { renderToStaticMarkup } from "react-dom/server";
import { RunNotesCard, notesFrom } from "./RunNotes";

jest.mock("axios", () => ({ __esModule: true, default: {} }));

const LEDGER = {
  scanners_executed: [
    { name: "HeaderProbe", status: "completed" },
    { name: "ZAP", status: "completed", auth_state: "unauthenticated", warnings: ["SQL Injection: 9 places, 5 reported."] },
  ],
  scanners_failed_or_skipped: [{ name: "Nuclei", status: "partial", reason: "It stopped early." }],
};

describe("RunNotes", () => {
  it("should keep only the checks that said something about their run", () => {
    expect(notesFrom(LEDGER).map((run) => run.name)).toEqual(["ZAP", "Nuclei"]);
    expect(notesFrom(null)).toEqual([]);
  });

  it("should say whether the run was signed in, why it fell short and what was cut", () => {
    const html = renderToStaticMarkup(<RunNotesCard runs={notesFrom(LEDGER)} />);
    expect(html).toContain("Not signed in");
    expect(html).toContain("SQL Injection: 9 places, 5 reported.");
    expect(html).toContain("It stopped early.");
  });

  it("should render nothing when no check had anything to add", () => {
    expect(renderToStaticMarkup(<RunNotesCard runs={[]} />)).toBe("");
  });
});
