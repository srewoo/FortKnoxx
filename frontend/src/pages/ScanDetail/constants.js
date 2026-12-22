// Mirror of backend/llm/model_registry.LEGACY_MODEL_MIGRATION.
// When the registry on the server is updated, both ends ship in
// the same release.
export const MODEL_MIGRATION = {
  "gpt-4o": "gpt-5-mini",
  "gpt-4o-mini": "gpt-5-mini",
  "gpt-4-turbo": "gpt-5-mini",
  "gpt-4": "gpt-5-mini",
  "gpt-3.5-turbo": "gpt-5-nano",
  "claude-3-5-sonnet-20241022": "claude-sonnet-4-6",
  "claude-3-7-sonnet-20250219": "claude-sonnet-4-6",
  "claude-sonnet-4-20250514": "claude-sonnet-4-6",
  "claude-4-sonnet-20250514": "claude-sonnet-4-6",
  "claude-3-haiku-20240307": "claude-haiku-4-5",
  "gemini-pro": "gemini-3.1-flash",
  "gemini-1.5-pro": "gemini-3.1-pro",
  "gemini-1.5-flash": "gemini-3.1-flash",
  "gemini-2.0-flash": "gemini-3.1-flash",
  "gemini-2.0-flash-exp": "gemini-3.1-flash",
};

// When the provider changes, snap the model to that provider's
// default if the current selection belongs to a different provider —
// otherwise the dropdown shows a stale Claude id while OpenAI is
// selected and the API call 404s.
export const PROVIDER_MODELS = {
  openai: ["gpt-5", "gpt-5-mini", "gpt-5-nano"],
  anthropic: ["claude-opus-4-7", "claude-sonnet-4-6", "claude-haiku-4-5"],
  gemini: ["gemini-3.1-pro", "gemini-3.1-flash"],
};

export const PROVIDER_DEFAULTS = {
  openai: "gpt-5-mini",
  anthropic: "claude-sonnet-4-6",
  gemini: "gemini-3.1-flash",
};

export const readStoredModel = () => {
  const storedModel = localStorage.getItem("selectedModel");
  if (storedModel && MODEL_MIGRATION[storedModel]) {
    const newModel = MODEL_MIGRATION[storedModel];
    localStorage.setItem("selectedModel", newModel);
    return newModel;
  }

  return storedModel || "claude-sonnet-4-6";
};
