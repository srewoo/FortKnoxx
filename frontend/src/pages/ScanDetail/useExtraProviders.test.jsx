import { act } from "react";
import { createRoot } from "react-dom/client";
import useExtraProviders from "./useExtraProviders";

jest.mock("axios", () => ({ __esModule: true, default: { get: () => Promise.resolve({ data: global.mockProviders }) } }));

global.IS_REACT_ACT_ENVIRONMENT = true;

const CUSTOM = { provider: "custom", label: "Custom API", model: "a/b" };

describe("useExtraProviders", () => {
  const switchedTo = async (selected, answer) => {
    global.mockProviders = answer;
    let result = null;
    const Probe = () => {
      useExtraProviders(selected, (value) => { result = value; });
      return null;
    };
    const root = createRoot(document.createElement("div"));
    await act(async () => root.render(<Probe />));
    await act(async () => root.unmount());
    return result;
  };

  it("should switch to the custom API when it is the only LLM set up", async () => {
    expect(await switchedTo("anthropic", { data: [CUSTOM], available: ["custom"] })).toBe("custom");
  });

  it("should keep a selected provider that works", async () => {
    expect(await switchedTo("openai", { data: [CUSTOM], available: ["anthropic", "openai", "custom"] })).toBeNull();
  });

  it("should leave a removed custom API", async () => {
    expect(await switchedTo("custom", { data: [], available: [] })).toBe("anthropic");
  });
});
