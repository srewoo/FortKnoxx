import { csvCell, exportToCSV } from "./exportIssues";

jest.mock("sonner", () => ({ toast: { success: () => {} } }));

describe("csvCell", () => {
  it.each([
    ["=", "=HYPERLINK(\"http://evil\")"],
    ["+", "+1+1"],
    ["-", "-2+3"],
    ["@", "@SUM(A1)"],
    ["tab", "\t=1"],
    ["carriage return", "\r=1"],
    ["line feed", "\n=1"],
    ["full-width =", "\uFF1D1+1"],
    ["full-width +", "\uFF0B1"],
    ["full-width -", "\uFF0D1"],
    ["full-width @", "\uFF20SUM(A1)"],
  ])("should make a cell that starts with %s plain text", (_name, value) => {
    const cell = csvCell(value);
    expect(cell.startsWith("\"'")).toBe(true);
    expect(cell).toBe(`"'${value.replace(/"/g, '""')}"`);
  });

  it("should leave ordinary text alone and double its quotes", () => {
    expect(csvCell("SQL injection in \"login\"")).toBe("\"SQL injection in \"\"login\"\"\"");
    expect(csvCell("a=b")).toBe("\"a=b\"");
    expect(csvCell(12)).toBe("\"12\"");
    expect(csvCell(null)).toBe("\"\"");
  });
});

describe("exportToCSV", () => {
  it("should neutralise formulas that scanned code put in a title or path", async () => {
    let blob;
    const createObjectURL = (b) => { blob = b; return "blob:x"; };
    Object.defineProperty(URL, "createObjectURL", { configurable: true, value: createObjectURL });
    const click = HTMLAnchorElement.prototype.click;
    HTMLAnchorElement.prototype.click = () => {};
    exportToCSV({ scanId: "s1", filteredVulns: [{ title: "=cmd|' /C calc'!A0", severity: "high", file_path: "@evil.py", line_start: 3 }] });
    HTMLAnchorElement.prototype.click = click;
    const text = await new Promise((resolve) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result);
      reader.readAsText(blob);
    });
    const row = text.split("\n")[1];
    expect(row.startsWith("\"'=cmd")).toBe(true);
    expect(row).toContain("\"'@evil.py\"");
    expect(row).toContain("\"3\"");
  });
});
