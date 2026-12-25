import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription,
  AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { actionLabel } from "./runRequest";

/** Asks before an approval is taken away: a test that relies on it is refused from then on. */
export default function RevokeApproval({ approval, onClose, onConfirm }) {
  const scope = approval?.scope ?? {};
  const actions = (scope.actions ?? []).map(actionLabel);
  return (
    <AlertDialog open={Boolean(approval)} onOpenChange={(next) => !next && onClose()}>
      <AlertDialogContent data-testid="revoke-confirm">
        <AlertDialogHeader>
          <AlertDialogTitle>Revoke this approval?</AlertDialogTitle>
          <AlertDialogDescription asChild>
            <div className="space-y-2 text-sm text-muted-foreground">
              <p>It covers the {scope.environment || "unnamed"} environment and allows: {actions.join("; ") || "nothing"}.</p>
              {approval?.reason && <p>Reason given: {approval.reason}</p>}
              <p>Revoking cannot be undone. Tests that need it are refused until someone creates a new approval.</p>
            </div>
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel data-testid="revoke-cancel">Keep it</AlertDialogCancel>
          <AlertDialogAction data-testid="revoke-confirmed" onClick={() => { onConfirm(approval.id); onClose(); }}>
            Revoke approval
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
