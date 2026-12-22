import { Button } from "@/components/ui/button";
import { LayoutGrid, List } from "lucide-react";

export default function RepositoriesHeader({ loading, repositories, setViewMode, viewMode }) {
  return (
    <>
      {/* Repositories Section Header */}
      {!loading && repositories.length > 0 && (
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-2xl font-bold">Repositories ({repositories.length})</h2>
          <div className="flex items-center gap-2 bg-muted p-1 rounded-lg">
            <Button
              variant={viewMode === "grid" ? "default" : "ghost"}
              size="sm"
              onClick={() => setViewMode("grid")}
              className="h-8"
            >
              <LayoutGrid className="h-4 w-4" />
            </Button>
            <Button
              variant={viewMode === "list" ? "default" : "ghost"}
              size="sm"
              onClick={() => setViewMode("list")}
              className="h-8"
            >
              <List className="h-4 w-4" />
            </Button>
          </div>
        </div>
      )}
    </>
  );
}
