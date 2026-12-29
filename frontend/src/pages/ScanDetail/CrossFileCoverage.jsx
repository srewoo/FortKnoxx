import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

const count = (n, one, many) => `${n} ${n === 1 ? one : many}`;

function notAnalysed(summary) {
  return [
    ...summary.languages_not_covered ?? [],
    summary.files_not_analysed > 0 && `${count(summary.files_not_analysed, "file that was", "files that were")} skipped`,
    summary.unparsed_files > 0 && `${count(summary.unparsed_files, "file that", "files that")} could not be read`,
  ].filter(Boolean);
}

function result(summary) {
  if (!summary.languages?.length) return "Nothing was analysed.";
  const found = summary.findings
    ? `${count(summary.findings, "flow", "flows")} reported, ${summary.cross_file_findings} across files.`
    : "No flows reported.";
  return `${summary.languages.join(", ")}: ${found}`;
}

/** What the cross-file analysis read, so that an empty result is not taken for more than it is. */
export default function CrossFileCoverage({ scan }) {
  const summary = scan?.cross_file;
  if (!summary) return null;
  const left = notAnalysed(summary);
  return (
    <Card data-testid="cross-file-coverage">
      <CardHeader>
        <CardTitle>Cross-file analysis (experimental)</CardTitle>
        <CardDescription>{result(summary)}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-2 text-sm">
        {summary.gaps?.length > 0 && (
          <div>
            <p className="font-medium">Incomplete</p>
            <ul className="list-disc pl-5">
              {summary.gaps.map((gap) => (
                <li key={gap}>{gap}</li>
              ))}
            </ul>
          </div>
        )}
        {left.length > 0 && <p>Not analysed: {left.join("; ")}</p>}
        {summary.depth_capped_rules?.length > 0 && <p>Some chains of calls were longer than the search follows.</p>}
        {summary.limits?.length > 0 && (
          <p className="text-muted-foreground">Never followed: {summary.limits.join("; ")}.</p>
        )}
      </CardContent>
    </Card>
  );
}
