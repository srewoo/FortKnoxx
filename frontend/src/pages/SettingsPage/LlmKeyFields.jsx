import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { CheckCircle, Trash2, XCircle } from "lucide-react";

export default function LlmKeyFields({ apiKeyStatus, apiKeys, deleteApiKey, setApiKeys }) {
  return (
    <>
      <div className="font-semibold text-sm text-muted-foreground">LLM API Keys</div>

      <div className="space-y-2">
        <Label htmlFor="openai">OpenAI API Key</Label>
        <div className="flex gap-2">
          <Input
            id="openai"
            type="password"
            placeholder={apiKeyStatus.openai_api_key ? "••••••••••••••••" : "sk-..."}
            value={apiKeys.openai_api_key}
            onChange={(e) => setApiKeys({ ...apiKeys, openai_api_key: e.target.value })}
            className="flex-1"
          />
          {apiKeyStatus.openai_api_key && (
            <Button variant="destructive" size="icon" onClick={() => deleteApiKey("openai_api_key")}>
              <Trash2 className="h-4 w-4" />
            </Button>
          )}
        </div>
        <div className="flex items-center gap-2 text-sm">
          {apiKeyStatus.openai_api_key ? (
            <><CheckCircle className="h-4 w-4 text-green-500" /> Configured</>
          ) : (
            <><XCircle className="h-4 w-4 text-red-500" /> Not configured</>
          )}
        </div>
      </div>

      <div className="space-y-2">
        <Label htmlFor="anthropic">Anthropic (Claude) API Key</Label>
        <div className="flex gap-2">
          <Input
            id="anthropic"
            type="password"
            placeholder={apiKeyStatus.anthropic_api_key ? "••••••••••••••••" : "sk-ant-..."}
            value={apiKeys.anthropic_api_key}
            onChange={(e) => setApiKeys({ ...apiKeys, anthropic_api_key: e.target.value })}
            className="flex-1"
          />
          {apiKeyStatus.anthropic_api_key && (
            <Button variant="destructive" size="icon" onClick={() => deleteApiKey("anthropic_api_key")}>
              <Trash2 className="h-4 w-4" />
            </Button>
          )}
        </div>
        <div className="flex items-center gap-2 text-sm">
          {apiKeyStatus.anthropic_api_key ? (
            <><CheckCircle className="h-4 w-4 text-green-500" /> Configured</>
          ) : (
            <><XCircle className="h-4 w-4 text-red-500" /> Not configured</>
          )}
        </div>
      </div>

      <div className="space-y-2">
        <Label htmlFor="gemini">Google Gemini API Key</Label>
        <div className="flex gap-2">
          <Input
            id="gemini"
            type="password"
            placeholder={apiKeyStatus.gemini_api_key ? "••••••••••••••••" : "AIza..."}
            value={apiKeys.gemini_api_key}
            onChange={(e) => setApiKeys({ ...apiKeys, gemini_api_key: e.target.value })}
            className="flex-1"
          />
          {apiKeyStatus.gemini_api_key && (
            <Button variant="destructive" size="icon" onClick={() => deleteApiKey("gemini_api_key")}>
              <Trash2 className="h-4 w-4" />
            </Button>
          )}
        </div>
        <div className="flex items-center gap-2 text-sm">
          {apiKeyStatus.gemini_api_key ? (
            <><CheckCircle className="h-4 w-4 text-green-500" /> Configured</>
          ) : (
            <><XCircle className="h-4 w-4 text-red-500" /> Not configured</>
          )}
        </div>
      </div>
    </>
  );
}
