import { AlertTriangle, Inbox } from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";

export function LoadingState({ label = "Loading", rows = 3 }) {
  return (
    <div className="space-y-3" role="status" aria-label={label} data-testid="page-loading">
      <Skeleton className="h-8 w-1/3" />
      {Array.from({ length: rows }, (_, row) => <Skeleton key={row} className="h-20 w-full" />)}
      <span className="sr-only">{label}</span>
    </div>
  );
}

/** A failed load is never a clean result: `notClean` says so in the words of the page. */
export function ErrorState({ error, notClean = "This is not a clean result.", onRetry, stale = false, what = "This page" }) {
  return (
    <Alert variant="destructive" role="alert" data-testid="page-error">
      <AlertTriangle className="h-4 w-4" />
      <AlertTitle>{what} could not be loaded</AlertTitle>
      <AlertDescription>
        <p>{notClean} {error}</p>
        {stale && <p className="mt-1">What is shown below was loaded earlier and may be out of date.</p>}
        {onRetry && (
          <Button type="button" variant="outline" size="sm" className="mt-3 text-foreground" onClick={onRetry} data-testid="page-retry">
            Try again
          </Button>
        )}
      </AlertDescription>
    </Alert>
  );
}

export function EmptyState({ action, children, title }) {
  return (
    <div className="rounded-lg border border-dashed p-8 text-left" data-testid="page-empty">
      <div className="flex items-center gap-2 font-medium">
        <Inbox className="h-4 w-4 text-muted-foreground" />
        {title}
      </div>
      {children && <p className="mt-1 text-sm text-muted-foreground">{children}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

/**
 * The three states every loaded view shares, from a `useResource` result.
 * Stale data stays on screen under the error.
 */
export default function PageState({ children, empty, isEmpty, notClean, resource, what }) {
  const { data, error, loading, reload, stale } = resource;
  if (loading && data === null) return <LoadingState />;
  if (error && data === null) return <ErrorState error={error} notClean={notClean} onRetry={reload} what={what} />;
  return (
    <>
      {error && <ErrorState error={error} notClean={notClean} onRetry={reload} stale={stale} what={what} />}
      {isEmpty?.(data) ? empty : children(data)}
    </>
  );
}
