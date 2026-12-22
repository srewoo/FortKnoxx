import { Accordion } from "@/components/ui/accordion";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import VulnerabilityItem from "./VulnerabilityItem";

export default function IssuesCard({
  aiRecommendation,
  filteredVulns,
  getAIRecommendation,
  loadingAI,
  selectedModel,
  selectedProvider,
  selectedVuln,
  setSelectedModel,
  setSelectedProvider,
}) {
  return (
    <Card className="mt-6">
      <CardHeader>
        <CardTitle>All Issues ({filteredVulns.length})</CardTitle>
        <CardDescription>Security vulnerabilities, quality issues, and compliance findings</CardDescription>
      </CardHeader>
      <CardContent>
        <Accordion type="single" collapsible className="w-full">
          {filteredVulns.map((vuln) => (
            <VulnerabilityItem
              key={vuln.id}
              aiRecommendation={aiRecommendation}
              getAIRecommendation={getAIRecommendation}
              loadingAI={loadingAI}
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
