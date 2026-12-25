import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { CircleCheck, CircleMinus, KeyRound } from "lucide-react";

const STATE = {
  on: { label: "On", Icon: CircleCheck },
  off: { label: "Off", Icon: CircleMinus },
  key: { label: "Needs a model key", Icon: KeyRound },
};

/** What each engine does and whether it runs, in plain words: no engine is described as testing something it only reads. */
export function engines(aiStatus) {
  const settings = aiStatus.scannerSettings ?? {};
  const needsKey = (enabled) => (!enabled ? "off" : aiStatus.hasApiKeys ? "on" : "key");
  return [
    {
      id: "ai",
      name: "AI review",
      state: aiStatus.hasApiKeys ? "on" : "key", // it needs a key whatever scanners are switched on
      detail: "Explains findings and drafts fixes with your model key.",
      providers: aiStatus.providers ?? [],
    },
    {
      id: "logic",
      name: "Business logic",
      state: settings.enable_business_logic_scanner !== false ? "on" : "off",
      detail: "Reads request flows in the source code. Sends no requests.",
    },
    {
      id: "auth",
      name: "Auth checks",
      state: settings.enable_auth_scanner !== false ? "on" : "off",
      detail: "Finds JWT, OAuth and session mistakes in the source code. Sends no requests.",
    },
    {
      id: "llm",
      name: "LLM security",
      state: needsKey(settings.enable_llm_security_scanner === true),
      detail: "Experimental. Sends test prompts to your model provider.",
    },
  ];
}

export default function EngineStatus({ aiStatus }) {
  return (
    <Card data-testid="engine-status">
      <CardContent className="grid gap-0 p-0 sm:grid-cols-2 lg:grid-cols-4">
        {engines(aiStatus).map((engine) => {
          const { Icon, label } = STATE[engine.state];
          return (
            <div key={engine.id} className="border-b border-border p-4 last:border-b-0 sm:border-r lg:border-b-0 lg:last:border-r-0" data-testid={`engine-${engine.id}`}>
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-medium">{engine.name}</span>
                <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
                  <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                  {label}
                </span>
              </div>
              <p className="mt-1 text-xs text-muted-foreground">{engine.detail}</p>
              {engine.providers?.length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1">
                  {engine.providers.map((provider) => <Badge key={provider} variant="secondary" className="text-xs">{provider}</Badge>)}
                </div>
              )}
            </div>
          );
        })}
      </CardContent>
    </Card>
  );
}
