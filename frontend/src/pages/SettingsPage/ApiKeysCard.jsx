import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";
import { Key } from "lucide-react";
import CustomLlm from "./CustomLlm";
import LlmKeyFields from "./LlmKeyFields";
import ScannerTokenFields from "./ScannerTokenFields";
import useCustomLlm from "./useCustomLlm";

export default function ApiKeysCard({ saveApiKeys, saving, setApiKeyStatus, verifyApiKeys, verifying, ...fields }) {
  const llm = useCustomLlm((saved) => setApiKeyStatus((prev) => ({ ...prev, custom_llm_endpoint: saved })));
  const checking = saving || llm.status === "saving";
  const busy = checking || verifying;
  const hasSaved = Object.keys(fields.apiKeys).some((name) => fields.apiKeyStatus[name]);
  const hasTyped = Object.values(fields.apiKeys).some((value) => value.trim());

  const save = async () => {
    if (llm.canSave) await llm.save();
    if (hasTyped) await saveApiKeys();
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Key className="h-5 w-5" />
          API Keys & Tokens
        </CardTitle>
        <CardDescription>
          LLM keys are checked with the provider before they are saved. Connect GitHub and GitLab under Git Integrations.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-6">
        <div className="space-y-4">
          <LlmKeyFields {...fields} />
          <Separator className="my-4" />
          <ScannerTokenFields {...fields} />
          <Separator className="my-4" />
          <CustomLlm llm={llm} />
        </div>

        <div className="flex flex-col gap-2 sm:flex-row">
          <Button onClick={save} disabled={busy || !(hasTyped || llm.canSave)} className="flex-1" data-testid="save-api-keys">
            {checking ? "Checking keys..." : "Check and Save API Keys"}
          </Button>
          {hasSaved && (
            <Button variant="outline" onClick={verifyApiKeys} disabled={busy} data-testid="verify-api-keys">
              {verifying ? "Checking..." : "Check saved keys"}
            </Button>
          )}
        </div>
      </CardContent>
    </Card>
  );
}
