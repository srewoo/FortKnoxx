import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Key } from "lucide-react";
import LlmKeyFields from "./LlmKeyFields";
import ScannerTokenFields from "./ScannerTokenFields";

export default function ApiKeysCard({ apiKeyStatus, apiKeys, deleteApiKey, saveApiKeys, saving, setApiKeys }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Key className="h-5 w-5" />
          API Keys & Tokens
        </CardTitle>
        <CardDescription>
          Configure API keys for AI-powered features and scanner integrations
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-6">
        <div className="space-y-4">
          <LlmKeyFields
            apiKeyStatus={apiKeyStatus}
            apiKeys={apiKeys}
            deleteApiKey={deleteApiKey}
            setApiKeys={setApiKeys}
          />

          <ScannerTokenFields
            apiKeyStatus={apiKeyStatus}
            apiKeys={apiKeys}
            deleteApiKey={deleteApiKey}
            setApiKeys={setApiKeys}
          />
        </div>

        <Button onClick={saveApiKeys} disabled={saving} className="w-full">
          {saving ? "Saving..." : "Save API Keys"}
        </Button>
      </CardContent>
    </Card>
  );
}
