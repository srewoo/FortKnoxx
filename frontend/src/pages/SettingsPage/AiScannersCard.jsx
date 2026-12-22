import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Sparkles } from "lucide-react";

export default function AiScannersCard({
  aiScannerSettings,
  apiKeyStatus,
  saveAiScannerSettings,
  savingAiSettings,
  toggleAiScanner,
}) {
  return (
    <>
      {/* AI Scanner Settings Section */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Sparkles className="h-5 w-5" />
            AI-Powered Scanners
          </CardTitle>
          <CardDescription>
            Enable or disable AI-powered security scanners
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-6">
          <div className="space-y-4">
            <div className="flex items-center justify-between p-4 border rounded-lg">
              <div className="flex-1">
                <div className="font-medium">Business Logic Scanner</div>
                <div className="text-sm text-muted-foreground">
                  Detects IDOR, workflow bypasses, race conditions, and logic flaws
                </div>
              </div>
              <div className="flex items-center gap-3">
                <Badge variant={aiScannerSettings.enable_business_logic_scanner ? "default" : "secondary"}>
                  {aiScannerSettings.enable_business_logic_scanner ? "Enabled" : "Disabled"}
                </Badge>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => toggleAiScanner("enable_business_logic_scanner")}
                >
                  {aiScannerSettings.enable_business_logic_scanner ? "Disable" : "Enable"}
                </Button>
              </div>
            </div>

            <div className="flex items-center justify-between p-4 border rounded-lg">
              <div className="flex-1">
                <div className="font-medium">LLM Security Scanner</div>
                <div className="text-sm text-muted-foreground">
                  Tests for prompt injection, jailbreaks, and AI security vulnerabilities
                </div>
                {(!apiKeyStatus.openai_api_key && !apiKeyStatus.anthropic_api_key && !apiKeyStatus.gemini_api_key) && (
                  <div className="text-xs text-yellow-600 mt-1">
                    ⚠️ Requires at least one LLM API key configured above
                  </div>
                )}
              </div>
              <div className="flex items-center gap-3">
                <Badge variant={
                  aiScannerSettings.enable_llm_security_scanner
                    ? (apiKeyStatus.openai_api_key || apiKeyStatus.anthropic_api_key || apiKeyStatus.gemini_api_key)
                      ? "default"
                      : "outline"
                    : "secondary"
                } className={
                  aiScannerSettings.enable_llm_security_scanner &&
                  !(apiKeyStatus.openai_api_key || apiKeyStatus.anthropic_api_key || apiKeyStatus.gemini_api_key)
                    ? "border-amber-500 text-amber-600"
                    : ""
                }>
                  {aiScannerSettings.enable_llm_security_scanner
                    ? (apiKeyStatus.openai_api_key || apiKeyStatus.anthropic_api_key || apiKeyStatus.gemini_api_key)
                      ? "Enabled"
                      : "Needs API Key"
                    : "Disabled"}
                </Badge>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => toggleAiScanner("enable_llm_security_scanner")}
                >
                  {aiScannerSettings.enable_llm_security_scanner ? "Disable" : "Enable"}
                </Button>
              </div>
            </div>

            <div className="flex items-center justify-between p-4 border rounded-lg">
              <div className="flex-1">
                <div className="font-medium">Auth Scanner</div>
                <div className="text-sm text-muted-foreground">
                  Detects authentication and authorization vulnerabilities
                </div>
              </div>
              <div className="flex items-center gap-3">
                <Badge variant={aiScannerSettings.enable_auth_scanner ? "default" : "secondary"}>
                  {aiScannerSettings.enable_auth_scanner ? "Enabled" : "Disabled"}
                </Badge>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => toggleAiScanner("enable_auth_scanner")}
                >
                  {aiScannerSettings.enable_auth_scanner ? "Disable" : "Enable"}
                </Button>
              </div>
            </div>
          </div>

          <Button onClick={saveAiScannerSettings} disabled={savingAiSettings} className="w-full">
            {savingAiSettings ? "Saving..." : "Save AI Scanner Settings"}
          </Button>
        </CardContent>
      </Card>
    </>
  );
}
