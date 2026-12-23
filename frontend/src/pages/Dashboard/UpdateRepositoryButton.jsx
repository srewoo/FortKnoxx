import { Button } from "@/components/ui/button";
import { Can } from "@/lib/auth";
import { RefreshCw } from "lucide-react";
import { isScanActive } from "./useRepositoryUpdate";

export default function UpdateRepositoryButton({ repo, updateRepository, ...props }) {
  const active = isScanActive(repo);
  return (
    <Can permission="scan:start">
      <Button
        variant="outline"
        {...props}
        disabled={active}
        onClick={(e) => {
          e.stopPropagation(); // the whole card is a link
          updateRepository(repo);
        }}
        title="Download the latest code and scan it"
        data-testid={`update-repo-${repo.id}`}
      >
        <RefreshCw className={`h-4 w-4 ${active ? "animate-spin" : ""}`} />
        {active ? "Scanning..." : "Update & Rescan"}
      </Button>
    </Can>
  );
}
