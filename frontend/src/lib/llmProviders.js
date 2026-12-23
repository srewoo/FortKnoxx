// Settings that give the app an LLM, by the name GET /api/settings reports.
// Every "is an LLM set up?" check must use this list.
const LLM_PROVIDERS = {
  openai_api_key: "OpenAI",
  anthropic_api_key: "Claude",
  gemini_api_key: "Gemini",
  custom_llm_endpoint: "Custom API",
};

/** Names of the LLM providers that are set up. */
export const configuredLlmProviders = (status = {}) =>
  Object.entries(LLM_PROVIDERS)
    .filter(([name]) => status[name])
    .map(([, label]) => label);
