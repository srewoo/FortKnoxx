import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Clock, Sparkles } from "lucide-react";
import ProposedFix from "@/components/fix/ProposedFix";
import useExtraProviders from "./useExtraProviders";

const PROVIDER_LABELS = { openai: "OpenAI", anthropic: "Claude", gemini: "Gemini" };

export default function AiFixSection({
  aiRecommendation,
  getAIRecommendation,
  loadingAI,
  selectedModel,
  selectedProvider,
  selectedVuln,
  setSelectedModel,
  setSelectedProvider,
  vuln,
}) {
  const extraProviders = useExtraProviders(selectedProvider, setSelectedProvider);
  const custom = extraProviders.find((p) => p.provider === selectedProvider);
  const providerLabel = custom?.label ?? PROVIDER_LABELS[selectedProvider] ?? selectedProvider;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-3">
        <Select value={selectedProvider} onValueChange={setSelectedProvider}>
          <SelectTrigger className="w-40" aria-label="AI provider" data-testid="ai-provider-select">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="openai">OpenAI</SelectItem>
            <SelectItem value="anthropic">Claude</SelectItem>
            <SelectItem value="gemini">Gemini</SelectItem>
            {extraProviders.map((p) => (
              <SelectItem key={p.provider} value={p.provider}>{p.label}</SelectItem>
            ))}
          </SelectContent>
        </Select>

        {custom ? (
          <span className="w-56 self-center truncate font-mono text-sm" title={custom.model}>{custom.model}</span>
        ) : (
        <Select value={selectedModel} onValueChange={setSelectedModel}>
          <SelectTrigger className="w-56" aria-label="AI model" data-testid="ai-model-select">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {selectedProvider === "openai" && (
              <>
                <SelectItem value="gpt-5">GPT-5</SelectItem>
                <SelectItem value="gpt-5-mini">GPT-5 Mini</SelectItem>
                <SelectItem value="gpt-5-nano">GPT-5 Nano</SelectItem>
              </>
            )}
            {selectedProvider === "anthropic" && (
              <>
                <SelectItem value="claude-opus-4-7">Claude Opus 4.7</SelectItem>
                <SelectItem value="claude-sonnet-4-6">Claude Sonnet 4.6</SelectItem>
                <SelectItem value="claude-haiku-4-5">Claude Haiku 4.5</SelectItem>
              </>
            )}
            {selectedProvider === "gemini" && (
              <>
                <SelectItem value="gemini-3.1-pro">Gemini 3.1 Pro</SelectItem>
                <SelectItem value="gemini-3.1-flash">Gemini 3.1 Flash</SelectItem>
              </>
            )}
          </SelectContent>
        </Select>
        )}

        <Button
          onClick={() => getAIRecommendation(vuln)}
          disabled={loadingAI}
          data-testid={`ai-fix-btn-${vuln.id}`}
        >
          {loadingAI ? (
            <Clock className="mr-2 h-4 w-4 animate-spin" />
          ) : (
            <Sparkles className="mr-2 h-4 w-4" />
          )}
          Get advice
        </Button>
      </div>

      {selectedVuln?.id === vuln.id && aiRecommendation && (
        <Card className="bg-muted/50">
          <CardHeader>
            <CardTitle className="text-lg flex items-center gap-2">
              <Sparkles className="h-5 w-5" />
              Advice (not checked)
            </CardTitle>
          </CardHeader>
          <CardContent>
            <div className="prose prose-sm max-w-none" data-testid="ai-recommendation">
              <pre className="whitespace-pre-wrap text-sm">{aiRecommendation}</pre>
            </div>
          </CardContent>
        </Card>
      )}

      {!vuln.issue_type && vuln.file_path && (
        <ProposedFix finding={vuln} model={custom ? custom.model : selectedModel} provider={selectedProvider} providerLabel={providerLabel} />
      )}
    </div>
  );
}
