// Normalize scanner names for comparison
const normalizeScannerName = (name) => {
  if (!name) return '';
  // Remove spaces, hyphens, underscores and convert to lowercase
  return name.toLowerCase().replace(/[\s\-_]/g, '');
};

export const issueType = (issue) => issue.issue_type || "security";

/** How many issues each value of `keyOf` has, e.g. { critical: 13, high: 10 }. */
export const countBy = (issues, keyOf) =>
  issues.reduce((counts, issue) => {
    const key = keyOf(issue);
    return { ...counts, [key]: (counts[key] || 0) + 1 };
  }, {});

export const filterIssues = ({ vulnerabilities, qualityIssues, complianceIssues, filterSeverity, filterType = "all", filterOwasp, filterScanner }) => {
  // Combine all issues from all collections
  let allIssues = [
    ...vulnerabilities,
    ...qualityIssues.map(q => ({ ...q, issue_type: 'quality' })),
    ...complianceIssues.map(c => ({ ...c, issue_type: 'compliance' }))
  ];

  if (filterSeverity !== "all") {
    allIssues = allIssues.filter(v => v.severity === filterSeverity);
  }

  if (filterType !== "all") {
    allIssues = allIssues.filter(v => issueType(v) === filterType);
  }

  if (filterOwasp !== "all") {
    allIssues = allIssues.filter(v => v.owasp_category === filterOwasp);
  }

  if (filterScanner.length > 0) {
    allIssues = allIssues.filter(v => {
      // Check both detected_by (single scanner) and detected_by_scanners (array from deduplication)
      const scannersToCheck = [];

      if (v.detected_by) {
        scannersToCheck.push(v.detected_by);
      }

      if (v.detected_by_scanners && Array.isArray(v.detected_by_scanners)) {
        scannersToCheck.push(...v.detected_by_scanners);
      }

      if (scannersToCheck.length === 0) return false;

      // Check if any of the selected scanners match any of the issue's scanners
      return filterScanner.some(selectedScanner => {
        const normalizedSelected = normalizeScannerName(selectedScanner);
        return scannersToCheck.some(issueScanner => {
          const normalizedIssue = normalizeScannerName(issueScanner);
          return normalizedIssue === normalizedSelected ||
                 normalizedIssue.includes(normalizedSelected) ||
                 normalizedSelected.includes(normalizedIssue);
        });
      });
    });
  }
  return allIssues;
};
