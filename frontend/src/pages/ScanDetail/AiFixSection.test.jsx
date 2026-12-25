import { mount } from "@/testing/mount";
import AiFixSection from "./AiFixSection";

jest.mock("axios", () => ({ __esModule: true, default: { get: () => Promise.resolve({ data: [] }), post: () => Promise.resolve({ data: {} }) } }));

describe("AiFixSection pickers", () => {
  let page;
  afterEach(async () => page?.unmount());

  it("should name the provider and model pickers for people who cannot see them", async () => {
    page = await mount(
      <AiFixSection
        aiRecommendation={null}
        getAIRecommendation={() => {}}
        loadingAI={false}
        selectedModel="gpt-5"
        selectedProvider="openai"
        selectedVuln={null}
        setSelectedModel={() => {}}
        setSelectedProvider={() => {}}
        vuln={{ id: "v1", title: "SQL injection" }}
      />,
    );
    expect(page.byTestId("ai-provider-select").getAttribute("aria-label")).toBe("AI provider");
    expect(page.byTestId("ai-model-select").getAttribute("aria-label")).toBe("AI model");
  });
});
