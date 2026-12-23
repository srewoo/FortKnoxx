import { Card } from "@/components/ui/card";
import RepositoryGridContent from "./RepositoryGridContent";
import RepositoryListRow from "./RepositoryListRow";

export default function RepositoryCard({ deleteRepository, getSeverityColor, navigate, repo, updateRepository, viewMode }) {
  return (
    <Card className={`cursor-pointer border-2 hover:border-primary transition-all ${viewMode === "grid" ? "hover:shadow-lg hover:scale-105 duration-300" : "hover:shadow-md"}`} onClick={() => navigate(`/repository/${repo.id}`)} data-testid={`repo-card-${repo.id}`}>
      {viewMode === "list" ? (
        /* List View */
        <RepositoryListRow
          deleteRepository={deleteRepository}
          getSeverityColor={getSeverityColor}
          repo={repo}
          updateRepository={updateRepository}
        />
      ) : (
        /* Grid View */
        <>
          <RepositoryGridContent
            deleteRepository={deleteRepository}
            getSeverityColor={getSeverityColor}
            navigate={navigate}
            repo={repo}
            updateRepository={updateRepository}
          />
        </>
      )}
    </Card>
  );
}
