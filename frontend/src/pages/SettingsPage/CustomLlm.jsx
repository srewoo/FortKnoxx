import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { CheckCircle, Loader2, Trash2 } from "lucide-react";
import ModelPicker from "./ModelPicker";

function StatusLine({ count, status }) {
  if (status !== "idle") {
    return (
      <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground">
        <Loader2 className="h-4 w-4 animate-spin" />
        {status === "loading" ? "Loading models..." : "Testing the model..."}
      </p>
    );
  }
  if (count === null) return null;
  return (
    <p role="status" className="flex items-center gap-2 text-sm">
      <CheckCircle className="h-4 w-4 text-green-500" />
      {count} {count === 1 ? "model" : "models"} available
    </p>
  );
}

export default function CustomLlm({ llm }) {
  const { apiKey, baseUrl, error, models, saved, status } = llm;
  const unchanged = saved.configured && baseUrl.trim() === saved.base_url && !apiKey;
  const load = (options) => llm.fetchModels(baseUrl, apiKey, options);
  const onEnter = (event) => {
    if (event.key === "Enter") load({ force: true });
  };

  return (
    <section className="space-y-4" data-testid="custom-llm">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h3 className="font-semibold text-sm text-muted-foreground">Other LLM API</h3>
          <p className="text-sm text-muted-foreground mt-1">
            Any OpenAI-compatible API. Enter its URL and key to see the models you can use.
          </p>
        </div>
        {saved.configured && (
          <Button variant="destructive" size="icon" className="shrink-0" onClick={llm.remove} aria-label="Remove LLM API">
            <Trash2 className="h-4 w-4" />
          </Button>
        )}
      </div>

      <div className="space-y-2">
        <Label htmlFor="custom-llm-url">API URL</Label>
        <Input
          id="custom-llm-url"
          type="url"
          autoComplete="off"
          spellCheck={false}
          placeholder="https://llm.company.com/v1"
          value={baseUrl}
          disabled={status === "saving"}
          onChange={(e) => llm.editUrl(e.target.value)}
          onBlur={() => load()}
          onKeyDown={onEnter}
        />
      </div>

      <div className="space-y-2">
        <Label htmlFor="custom-llm-key">API Key</Label>
        <Input
          id="custom-llm-key"
          type="password"
          autoComplete="new-password"
          placeholder={
            saved.configured && baseUrl.trim() === saved.base_url
              ? `Saved key ${saved.key_hint}. Type to replace it`
              : "Enter API key"
          }
          value={apiKey}
          disabled={status === "saving"}
          onChange={(e) => {
            const { value } = e.target;
            llm.editKey(value);
            // A pasted key is complete, so load at once. A typed one waits for Enter or blur.
            if (e.nativeEvent.inputType === "insertFromPaste") llm.fetchModels(baseUrl, value, { force: true });
          }}
          onBlur={() => load()}
          onKeyDown={onEnter}
        />
      </div>

      <StatusLine count={models ? models.length : null} status={status} />
      {error && (
        <p role="alert" className="text-sm text-red-600 break-words">
          {error}{" "}
          {!models && baseUrl && (
            <button type="button" className="underline" onClick={() => load({ force: true })}>Try again</button>
          )}
        </p>
      )}

      {(models || unchanged || (error && baseUrl)) && (
        <div className="space-y-2">
          <Label htmlFor="custom-llm-model">Model</Label>
          <ModelPicker
            id="custom-llm-model"
            models={models || []}
            value={llm.model}
            onChoose={llm.chooseModel}
            disabled={status !== "idle"}
          />
          <p className="text-xs text-muted-foreground">
            Saving first sends this model one short test message.
          </p>
        </div>
      )}
    </section>
  );
}
