import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { CheckCircle, Shield, Sparkles, XCircle } from "lucide-react";

export default function AiAnalysisCard({ aiStatus }) {
  return (
    <>
      <Card className={`${aiStatus.configured ? 'bg-gradient-to-br from-purple-500/10 to-blue-500/10 border-purple-500/20' : 'bg-muted/30 border-dashed'}`}>
        <CardContent className="py-4">
          <div className="flex items-center gap-3">
            <div className={`h-10 w-10 rounded-lg flex items-center justify-center ${aiStatus.configured ? 'bg-purple-500/20' : 'bg-muted'}`}>
              <Sparkles className={`h-5 w-5 ${aiStatus.configured ? 'text-purple-500' : 'text-muted-foreground'}`} />
            </div>
            <div>
              <div className="text-sm text-muted-foreground">AI Analysis</div>
              <div className="font-semibold flex items-center gap-2">
                {aiStatus.configured ? (
                  <>
                    <CheckCircle className="h-4 w-4 text-green-500" />
                    Active
                  </>
                ) : (
                  <>
                    <XCircle className="h-4 w-4 text-muted-foreground" />
                    Not Configured
                  </>
                )}
              </div>
            </div>
          </div>
          {aiStatus.providers.length > 0 && (
            <div className="mt-2 flex gap-1">
              {aiStatus.providers.map((p, i) => (
                <Badge key={i} variant="secondary" className="text-xs">{p}</Badge>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Card className={`bg-gradient-to-br from-blue-500/10 to-cyan-500/10 ${
        aiStatus.scannerSettings?.enable_business_logic_scanner !== false
          ? 'border-blue-500/20'
          : 'border-dashed border-muted opacity-60'
      }`}>
        <CardContent className="py-4">
          <div className="flex items-center gap-3">
            <div className={`h-10 w-10 rounded-lg flex items-center justify-center ${
              aiStatus.scannerSettings?.enable_business_logic_scanner !== false
                ? 'bg-blue-500/20'
                : 'bg-muted'
            }`}>
              <Shield className={`h-5 w-5 ${
                aiStatus.scannerSettings?.enable_business_logic_scanner !== false
                  ? 'text-blue-500'
                  : 'text-muted-foreground'
              }`} />
            </div>
            <div>
              <div className="text-sm text-muted-foreground">Business Logic</div>
              <div className="font-semibold flex items-center gap-2">
                {aiStatus.scannerSettings?.enable_business_logic_scanner !== false ? (
                  <>
                    <CheckCircle className="h-4 w-4 text-green-500" />
                    Active
                  </>
                ) : (
                  <>
                    <XCircle className="h-4 w-4 text-muted-foreground" />
                    Disabled
                  </>
                )}
              </div>
            </div>
          </div>
          <p className="text-xs text-muted-foreground mt-2">Analyzes code for logic flaws & design issues</p>
        </CardContent>
      </Card>
    </>
  );
}
