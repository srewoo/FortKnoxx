import { Accordion } from "@/components/ui/accordion";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { emptyFindings } from "./scanState";
import VulnerabilityItem from "./VulnerabilityItem";

export default function IssuesCard({
  aiRecommendation,
  clearFilters,
  filterBar,
  filteredVulns,
  getAIRecommendation,
  loadingAI,
  onDecided,
  scanStatus,
  selectedModel,
  selectedProvider,
  selectedVuln,
  setSelectedModel,
  setSelectedProvider,
  totalIssues,
}) {
  const shown = filteredVulns.length;
  const isFiltered = shown !== totalIssues;
  return (
    <Card className="mt-6">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2" data-testid="issues-title">
          {isFiltered ? `Issues (${shown} of ${totalIssues})` : `All Issues (${totalIssues})`}
          {isFiltered && (
            <Button type="button" variant="ghost" size="sm" onClick={clearFilters} data-testid="clear-filters-btn">
              Clear filters
            </Button>
          )}
        </CardTitle>
        <CardDescription>Security vulnerabilities, quality issues, and compliance findings</CardDescription>
        <div className="pt-3">{filterBar}</div>
      </CardHeader>
      <CardContent>
        {shown === 0 && (
          <p className="py-6 text-sm text-muted-foreground" data-testid="no-issues">
            {isFiltered ? "No issues match these filters." : emptyFindings(scanStatus).text}
          </p>
        )}
        <Accordion type="single" collapsible className="w-full">
          {filteredVulns.map((vuln) => (
            <VulnerabilityItem
              key={vuln.id}
              aiRecommendation={aiRecommendation}
              getAIRecommendation={getAIRecommendation}
              loadingAI={loadingAI}
              onDecided={onDecided}
              selectedModel={selectedModel}
              selectedProvider={selectedProvider}
              selectedVuln={selectedVuln}
              setSelectedModel={setSelectedModel}
              setSelectedProvider={setSelectedProvider}
              vuln={vuln}
            />
          ))}
        </Accordion>
      </CardContent>
    </Card>
  );
}
