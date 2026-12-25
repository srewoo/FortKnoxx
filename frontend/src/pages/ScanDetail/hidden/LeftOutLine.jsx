import { useSearchParams } from "react-router-dom";
import { EyeOff } from "lucide-react";
import { Button } from "@/components/ui/button";
import { leftOutSummary } from "./stages";

/** One line on the Findings tab: how many findings are not in the list, and where they are. */
export default function LeftOutLine({ scan }) {
  const [, setParams] = useSearchParams();
  const { count, recorded } = leftOutSummary(scan);
  if (!count && recorded) return null;
  const text = count
    ? `${count} ${count === 1 ? "finding is" : "findings are"} held or removed and not in this list.`
    : "This scan did not record whether findings were held or removed.";
  return (
    <p className="flex flex-wrap items-center gap-2 text-sm" role="status" data-testid="left-out-line">
      <EyeOff className="h-4 w-4 text-muted-foreground" aria-hidden="true" />
      {text}
      <Button type="button" variant="link" size="sm" className="h-8 px-1" onClick={() => setParams({ tab: "left-out" }, { replace: true })}>
        See what was left out
      </Button>
    </p>
  );
}
