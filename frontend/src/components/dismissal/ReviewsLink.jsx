import { useEffect } from "react";
import { Link } from "react-router-dom";
import { ClipboardCheck } from "lucide-react";
import { API } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { onDismissalChange } from "@/lib/dismissalEvents";
import useResource from "@/lib/useResource";

/** Navigation entry for dismissals waiting for a second person. If the count cannot be read, no number is shown. */
export default function ReviewsLink() {
  const { can } = useAuth();
  const allowed = can("vuln:dismiss_blocking");
  const { data, reload } = useResource(allowed ? `${API}/findings/pending-dismissals?limit=1` : null);
  useEffect(() => onDismissalChange(reload), [reload]);
  if (!allowed) return null;
  const total = data?.meta?.total;
  return (
    <Link to="/reviews" className="text-sm font-medium hover:text-primary transition-colors flex items-center gap-1" data-testid="nav-reviews">
      <ClipboardCheck className="h-5 w-5" aria-hidden="true" />
      Reviews{typeof total === "number" ? ` (${total})` : ""}
    </Link>
  );
}
