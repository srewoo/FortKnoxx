import { Card, CardContent } from "@/components/ui/card";
import { Activity, AlertTriangle, CheckCircle, XCircle } from "lucide-react";

export default function BusinessLogicCard({ aiStatus }) {
  return (
    <>
      <Card className={`bg-gradient-to-br ${
        aiStatus.scannerSettings?.enable_llm_security_scanner !== false
          ? aiStatus.hasApiKeys
            ? 'from-emerald-500/10 to-green-500/10 border-emerald-500/20'
            : 'from-amber-500/10 to-yellow-500/10 border-amber-500/30 border-dashed'
          : 'from-gray-500/5 to-gray-500/5 border-dashed border-muted opacity-60'
      }`}>
        <CardContent className="py-4">
          <div className="flex items-center gap-3">
            <div className={`h-10 w-10 rounded-lg flex items-center justify-center ${
              aiStatus.scannerSettings?.enable_llm_security_scanner !== false
                ? aiStatus.hasApiKeys ? 'bg-emerald-500/20' : 'bg-amber-500/20'
                : 'bg-muted'
            }`}>
              <Activity className={`h-5 w-5 ${
                aiStatus.scannerSettings?.enable_llm_security_scanner !== false
                  ? aiStatus.hasApiKeys ? 'text-emerald-500' : 'text-amber-500'
                  : 'text-muted-foreground'
              }`} />
            </div>
            <div>
              <div className="text-sm text-muted-foreground">LLM Security</div>
              <div className="font-semibold flex items-center gap-2">
                {aiStatus.scannerSettings?.enable_llm_security_scanner !== false ? (
                  aiStatus.hasApiKeys ? (
                    <>
                      <CheckCircle className="h-4 w-4 text-green-500" />
                      Active
                    </>
                  ) : (
                    <>
                      <AlertTriangle className="h-4 w-4 text-amber-500" />
                      <span className="text-amber-600">Needs API Key</span>
                    </>
                  )
                ) : (
                  <>
                    <XCircle className="h-4 w-4 text-muted-foreground" />
                    Disabled
                  </>
                )}
              </div>
            </div>
          </div>
          <p className="text-xs text-muted-foreground mt-2">
            {aiStatus.scannerSettings?.enable_llm_security_scanner !== false && !aiStatus.hasApiKeys
              ? "Add an LLM API key or custom LLM API in Settings"
              : "Tests for prompt injection & AI vulnerabilities"}
          </p>
        </CardContent>
      </Card>
    </>
  );
}
