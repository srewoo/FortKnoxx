import { countBy, filterIssues, issueType } from "./filterIssues";

const input = {
  vulnerabilities: [{ id: 1, severity: "critical" }, { id: 2, severity: "medium" }],
  qualityIssues: [{ id: 3, severity: "medium" }],
  complianceIssues: [{ id: 4, severity: "low" }],
  filterSeverity: "all",
  filterOwasp: "all",
  filterScanner: [],
};
const ids = (filters) => filterIssues({ ...input, ...filters }).map((v) => v.id);

test.each([
  [{}, [1, 2, 3, 4]],
  [{ filterType: "security" }, [1, 2]],
  [{ filterType: "quality" }, [3]],
  [{ filterType: "compliance" }, [4]],
  [{ filterType: "security", filterSeverity: "medium" }, [2]],
  [{ filterType: "compliance", filterSeverity: "critical" }, []],
])("should filter by %j", (filters, expected) => {
  expect(ids(filters)).toEqual(expected);
});

test("should count issues per type", () => {
  expect(countBy(filterIssues(input), issueType)).toEqual({ security: 2, quality: 1, compliance: 1 });
});
