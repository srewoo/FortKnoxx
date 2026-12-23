import { act } from "react";
import { createRoot } from "react-dom/client";
import ApiKeysCard from "./ApiKeysCard";

// Plain functions: CRA's resetMocks would wipe jest.fn implementations.
jest.mock("axios", () => ({
  __esModule: true,
  default: {
    get: () => Promise.resolve({ data: global.mockSaved }),
    post: (url, body) => global.mockPost(url, body),
    put: (url, body) => global.mockPut(url, body),
  },
}));

global.IS_REACT_ACT_ENVIRONMENT = true;

const NONE = { configured: false, base_url: null, model: null, key_hint: null };
const SAVED = { configured: true, base_url: "https://llm.example/v1", model: "a/b", key_hint: "…iqDw" };

describe("CustomLlm", () => {
  let container;
  let root;
  let posts;
  let savedChange;

  const $ = (selector) => document.querySelector(selector);
  const settle = () => act(async () => { await new Promise((r) => setTimeout(r, 0)); });
  const type = (id, value, inputType = "insertText") =>
    act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call($(id), value);
      $(id).dispatchEvent(new InputEvent("input", { bubbles: true, inputType }));
    });
  const blur = (id) => act(async () => { $(id).dispatchEvent(new FocusEvent("focusout", { bubbles: true })); });
  const open = async (saved) => {
    global.mockSaved = saved;
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => root.render(
      <ApiKeysCard
        apiKeys={{ openai_api_key: "" }}
        apiKeyStatus={{}}
        keyErrors={{}}
        setApiKeyStatus={(update) => { savedChange = update({}).custom_llm_endpoint; }}
      />
    ));
    await settle();
  };

  beforeEach(() => {
    global.ResizeObserver = class { observe() {} unobserve() {} disconnect() {} };
    Element.prototype.scrollIntoView = () => {};
    posts = [];
    global.mockPost = (url, body) => { posts.push(body); return Promise.resolve({ data: { data: ["a/b", "c/d"] } }); };
  });
  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
  });

  it("should load models only once the URL and key are both complete", async () => {
    await open(NONE);
    await type("#custom-llm-url", "https://llm.example/v1");
    await blur("#custom-llm-url");
    await type("#custom-llm-key", "sk-par");
    expect(posts).toEqual([]);
    await type("#custom-llm-key", "sk-1");
    await blur("#custom-llm-key");
    await settle();
    expect(posts).toEqual([{ base_url: "https://llm.example/v1", api_key: "sk-1" }]);
    expect($('[role="status"]').textContent).toContain("2 models available");
  });

  it("should load models at once when the key is pasted", async () => {
    await open(NONE);
    await type("#custom-llm-url", "https://llm.example/v1");
    await type("#custom-llm-key", "sk-1", "insertFromPaste");
    await settle();
    expect(posts).toHaveLength(1);
  });

  it("should list models with the saved key and never send it to a new URL", async () => {
    await open(SAVED);
    expect(posts).toEqual([{ base_url: SAVED.base_url }]);
    expect($('[data-testid="custom-llm-model"]').textContent).toBe("a/b");
    await type("#custom-llm-url", "https://other.example/v1");
    await blur("#custom-llm-url");
    expect(posts).toHaveLength(1);
  });

  it("should save the chosen model with the save button", async () => {
    let sent;
    global.mockPut = (url, body) => { sent = body; return Promise.resolve({ data: { ...SAVED, model: body.model } }); };
    await open(SAVED);
    await act(async () => $('[data-testid="custom-llm-model"]').click());
    const option = [...document.querySelectorAll('[role="option"]')].find((o) => o.textContent === "c/d");
    expect($('[data-testid="save-api-keys"]').disabled).toBe(true);
    await act(async () => option.click());
    expect(sent).toBeUndefined();
    await act(async () => $('[data-testid="save-api-keys"]').click());
    await settle();
    expect(savedChange).toBe(true);
    expect(sent).toEqual({ base_url: SAVED.base_url, model: "c/d" });
    expect($('[data-testid="custom-llm-model"]').textContent).toBe("c/d");
  });

  it("should show why loading failed and still allow a typed model", async () => {
    global.mockPost = () => Promise.reject({ response: { data: { detail: "The API rejected this key" } } });
    await open(NONE);
    await type("#custom-llm-url", "https://llm.example/v1");
    await type("#custom-llm-key", "bad", "insertFromPaste");
    await settle();
    expect($('[role="alert"]').textContent).toContain("rejected this key");
    expect($('[data-testid="custom-llm-model"]')).not.toBeNull();
  });
});
