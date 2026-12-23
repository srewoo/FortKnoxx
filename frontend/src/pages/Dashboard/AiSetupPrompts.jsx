import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Key, Settings, Sparkles } from "lucide-react";

export default function AiSetupPrompts({ aiStatus, navigate }) {
  return (
    <>
      {/* Configure AI Prompt - Show only when no scanners are enabled */}
      {!aiStatus.configured && (
        <Card className="border-dashed border-2 bg-gradient-to-r from-purple-500/5 to-blue-500/5">
          <CardContent className="py-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-4">
                <Sparkles className="h-8 w-8 text-purple-500" />
                <div>
                  <h3 className="font-semibold">Enable AI-Powered Scanners</h3>
                  <p className="text-sm text-muted-foreground">
                    Enable scanners in settings to activate ML Pattern Detection, Business Logic & Auth Scanning
                  </p>
                </div>
              </div>
              <Button variant="outline" onClick={() => navigate("/settings")}>
                <Settings className="h-4 w-4 mr-2" />
                Configure Scanners
              </Button>
            </div>
          </CardContent>
        </Card>
      )}

      {/* API Keys Prompt - Show when scanners are enabled but no LLM keys configured */}
      {aiStatus.configured && !aiStatus.hasApiKeys && (
        <Card className="border-dashed border-2 bg-gradient-to-r from-amber-500/5 to-orange-500/5">
          <CardContent className="py-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-4">
                <Key className="h-8 w-8 text-amber-500" />
                <div>
                  <h3 className="font-semibold">Connect an LLM (Optional)</h3>
                  <p className="text-sm text-muted-foreground">
                    Add an OpenAI, Claude or Gemini key, or any OpenAI-compatible API, to get AI fix recommendations and LLM Security testing
                  </p>
                </div>
              </div>
              <Button variant="outline" onClick={() => navigate("/settings")}>
                <Key className="h-4 w-4 mr-2" />
                Add API Key
              </Button>
            </div>
          </CardContent>
        </Card>
      )}
    </>
  );
}
