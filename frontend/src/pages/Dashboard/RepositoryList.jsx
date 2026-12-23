import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Shield } from "lucide-react";
import RepositoryCard from "./RepositoryCard";
import { Can } from "@/lib/auth";

export default function RepositoryList({ deleteRepository, getSeverityColor, loading, navigate, repositories, updateRepository, viewMode }) {
  return (
    <>
      {loading ? (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
          {[1, 2, 3].map((i) => (
            <Card key={i} className="animate-pulse">
              <CardHeader>
                <div className="h-6 bg-muted rounded w-3/4"></div>
                <div className="h-4 bg-muted rounded w-1/2 mt-2"></div>
              </CardHeader>
              <CardContent>
                <div className="h-20 bg-muted rounded"></div>
              </CardContent>
            </Card>
          ))}
        </div>
      ) : repositories.length === 0 ? (
        <Card className="border-dashed" data-testid="empty-state">
          <CardContent className="flex flex-col items-center justify-center py-16">
            <Shield className="h-24 w-24 text-muted-foreground mb-4" />
            <h3 className="text-2xl font-semibold mb-2">No repositories yet</h3>
            <p className="text-muted-foreground mb-6">Add your first repository to start scanning</p>
            <Can permission="repo:create">
              <Button onClick={() => navigate("/add-repository")} data-testid="empty-add-repo-btn">
                Add Repository
              </Button>
            </Can>
          </CardContent>
        </Card>
      ) : (
        <div className={viewMode === "grid" ? "grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6" : "space-y-4"}>
          {repositories.map((repo) => (
            <RepositoryCard
              key={repo.id}
              deleteRepository={deleteRepository}
              getSeverityColor={getSeverityColor}
              navigate={navigate}
              repo={repo}
              updateRepository={updateRepository}
              viewMode={viewMode}
            />
          ))}
        </div>
      )}
    </>
  );
}
