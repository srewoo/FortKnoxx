import { Bell } from "lucide-react";
import { API } from "@/lib/api";
import useResource from "@/lib/useResource";

/** "Accepted": the other side took the message, which is not proof that anyone saw it. */
export function notificationsText(summary) {
  const parts = [`${summary.accepted} accepted`];
  if (summary.pending) parts.push(`${summary.pending} waiting`);
  if (summary.dead) parts.push(`${summary.dead} could not be delivered`);
  for (const skipped of summary.skipped ?? []) parts.push(`${skipped.count} skipped (${skipped.reason})`);
  return parts.join(", ");
}

/** One line on a scan about its messages. Nothing is shown when the feature is switched off. */
export default function NotificationsLine({ scanId }) {
  const { data, error, status } = useResource(scanId ? `${API}/scans/detail/${scanId}/notifications` : null);
  if (status === 404 || (!data && !error)) return null;
  if (!data) return <p className="text-sm text-muted-foreground" role="alert" data-testid="scan-notifications">Notifications for this scan could not be read. This does not mean that none was sent.</p>;
  if (typeof data.accepted !== "number") return null; // not the documented shape: say nothing rather than guess
  const nothing = !data.accepted && !data.pending && !data.dead && !(data.skipped ?? []).length;
  return (
    <p className="flex flex-wrap items-center gap-x-2 text-sm text-muted-foreground" data-testid="scan-notifications">
      <Bell className="h-4 w-4" />
      <span>Notifications: {nothing ? (data.processed_at ? "none were due for this scan" : "not looked at yet") : notificationsText(data)}.</span>
      {data.error && <span className="text-destructive">The scan could not be processed for notifications: {data.error}</span>}
    </p>
  );
}
