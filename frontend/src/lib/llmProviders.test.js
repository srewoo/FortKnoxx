import { configuredLlmProviders } from "./llmProviders";

describe("configuredLlmProviders", () => {
  it("should count a custom API as an LLM provider", () => {
    expect(configuredLlmProviders({ openai_api_key: false, custom_llm_endpoint: true })).toEqual(["Custom API"]);
  });

  it("should ignore tokens that are not for an LLM", () => {
    expect(configuredLlmProviders({ github_token: true, snyk_token: true })).toEqual([]);
    expect(configuredLlmProviders()).toEqual([]);
  });
});
