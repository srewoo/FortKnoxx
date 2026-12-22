import { Card, CardContent } from "@/components/ui/card";
import { CheckCircle, Lock, XCircle } from "lucide-react";

export default function LlmSecurityCard({ aiStatus }) {
  return (
    <>
      <Card className={`bg-gradient-to-br from-rose-500/10 to-pink-500/10 ${
        aiStatus.scannerSettings?.enable_auth_scanner !== false
          ? 'border-rose-500/20'
          : 'border-dashed border-muted opacity-60'
      }`}>
        <CardContent className="py-4">
          <div className="flex items-center gap-3">
            <div className={`h-10 w-10 rounded-lg flex items-center justify-center ${
              aiStatus.scannerSettings?.enable_auth_scanner !== false
                ? 'bg-rose-500/20'
                : 'bg-muted'
            }`}>
              <Lock className={`h-5 w-5 ${
                aiStatus.scannerSettings?.enable_auth_scanner !== false
                  ? 'text-rose-500'
                  : 'text-muted-foreground'
              }`} />
            </div>
            <div>
              <div className="text-sm text-muted-foreground">Auth Scanner</div>
              <div className="font-semibold flex items-center gap-2">
                {aiStatus.scannerSettings?.enable_auth_scanner !== false ? (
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
          <p className="text-xs text-muted-foreground mt-2">JWT, OAuth & session security testing</p>
        </CardContent>
      </Card>
    </>
  );
}
