import { diffLines, SHOWN_LINES } from "./fixText";

const KINDS = {
  added: "bg-green-500/10 text-green-800 dark:text-green-300",
  removed: "bg-red-500/10 text-red-800 dark:text-red-300",
  meta: "text-muted-foreground",
  context: "",
};

/**
 * A unified diff as text in one <pre>. The patch was written by a model that read
 * scanned code, so nothing in it is rendered as markup; + and - stay in the text.
 */
export default function DiffView({ diff, limit = SHOWN_LINES }) {
  const lines = diffLines(diff);
  const shown = lines.slice(0, limit);
  return (
    <div data-testid="fix-diff">
      <pre className="max-h-96 overflow-auto rounded-md border bg-muted/50 p-3 font-mono text-xs leading-5" tabIndex={0} aria-label="Proposed patch">
        {shown.map((line, index) => (
          <span key={index} className={`block whitespace-pre ${KINDS[line.kind]}`}>{line.text || " "}{"\n"}</span>
        ))}
      </pre>
      {lines.length > shown.length && (
        <p className="mt-1 text-sm text-muted-foreground" data-testid="fix-diff-cut">
          Showing {shown.length} of {lines.length} lines. Download the patch for the rest.
        </p>
      )}
    </div>
  );
}
