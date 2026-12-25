import { AlertTriangle } from "lucide-react";
import { Block, Shown, said } from "./parts";

/** Test data the run could not remove. Someone has to act on this, so it comes first. */
export default function DataLeft({ access }) {
  const left = access?.test_data_left_at ?? [];
  const survivors = access?.canary_survivors ?? [];
  const unchecked = access?.canary_unchecked ?? [];
  const failed = access?.canary_cleanup_failed ?? 0;
  if (!left.length && !survivors.length && !unchecked.length && !failed) return null;
  return (
    <Block
      testId="run-data-left"
      title={<span className="flex items-center gap-2"><AlertTriangle className="h-4 w-4 text-amber-700 dark:text-amber-400" />Test data left on the application</span>}
      description="The test created these and could not remove them, or could not check. Remove them by hand."
    >
      {left.length > 0 && (
        <ul className="space-y-2 text-sm">
          {left.map((item, index) => (
            <li key={`${index}-${item.url}`}>
              <span className="font-mono break-all">{said(item.method)} {said(item.url)}</span>
              {item.object_id && <span className="text-muted-foreground"> (id {item.object_id})</span>}
              <span className="block text-muted-foreground">{said(item.reason)}</span>
            </li>
          ))}
        </ul>
      )}
      <Shown list={left} total={access?.totals?.test_data_left_at} />
      {survivors.length > 0 && (
        <div className="text-sm">
          <p>Marked test objects that are still there:</p>
          <ul className="list-disc pl-5 font-mono break-all">{survivors.map((url) => <li key={url}>{url}</li>)}</ul>
        </div>
      )}
      {unchecked.length > 0 && (
        <div className="text-sm">
          <p>Could not be checked for removal:</p>
          <ul className="list-disc pl-5 font-mono break-all">{unchecked.map((url) => <li key={url}>{url}</li>)}</ul>
        </div>
      )}
      {failed > 0 && <p className="text-sm">{failed} marked test object(s) could not be deleted.</p>}
    </Block>
  );
}
