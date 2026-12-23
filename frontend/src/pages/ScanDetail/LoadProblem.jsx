import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";

/** Says what couldn't be loaded, so that missing results never look like a clean scan. */
export default function LoadProblem({ error, missing, onRetry }) {
  if (!error && missing.length === 0) return null;
  return (
    <Alert variant="destructive" data-testid="scan-load-problem">
      <AlertTitle>
        {error ? "The results of this scan could not be loaded" : `Could not load ${missing.join(" and ")}`}
      </AlertTitle>
      <AlertDescription>
        <p>
          {error
            ? `This does not mean that no issues were found. ${error}`
            : "The numbers for them below are incomplete."}
        </p>
        <Button type="button" variant="outline" size="sm" className="mt-3 text-foreground" onClick={onRetry} data-testid="retry-load-btn">
          Try again
        </Button>
      </AlertDescription>
    </Alert>
  );
}
