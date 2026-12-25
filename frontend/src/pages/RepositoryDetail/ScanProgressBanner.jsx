import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Loader2 } from "lucide-react";

/** A scan in progress. No percentage: the server does not report one, and an invented one would be a guess. */
export default function ScanProgressBanner({ repository }) {
  if (repository?.scan_status !== "scanning") return null;
  return (
    <Alert data-testid="scan-progress">
      <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
      <AlertTitle>The scan is running</AlertTitle>
      <AlertDescription>
        It checks the code, its dependencies, secrets and infrastructure files. This page updates by itself when it ends.
      </AlertDescription>
    </Alert>
  );
}
