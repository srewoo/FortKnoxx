import { act } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";

// Plain functions (not jest.fn): CRA sets resetMocks, which would wipe
// jest.fn implementations before each test.
jest.mock("axios", () => {
  const respond = (url) => {
    if (url.endsWith("/auth/me")) {
      return Promise.resolve({ data: { role: "x", permissions: global.mockPermissions ?? [] } });
    }
    if (url.endsWith("/tokens")) return Promise.resolve({ data: { data: [], token: "fkx_shown_once" } });
    if (url.endsWith("/settings")) return Promise.resolve({ data: { llm_api_keys: global.mockLlmKeys ?? {}, ai_scanner_settings: {} } });
    if (url.endsWith("/repositories")) return Promise.resolve({ data: [] });
    return Promise.resolve({ data: {} });
  };
  return {
    __esModule: true,
    default: {
      get: respond,
      post: respond,
      put: respond,
      delete: respond,
      defaults: {},
      interceptors: { response: { use: () => 1, eject: () => {} } },
    },
  };
});

global.IS_REACT_ACT_ENVIRONMENT = true;

const flush = async () => {
  for (let i = 0; i < 5; i += 1) {
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
  }
};

const ADMIN = ["repo:create", "settings:view", "secrets:update", "token:manage", "scan:start"];

describe("App", () => {
  let container;
  let root;

  const open = async (path, permissions) => {
    global.mockPermissions = permissions;
    window.history.pushState({}, "", path);
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => {
      root.render(<App />);
    });
    await flush();
  };
  const has = (id) => container.querySelector(`[data-testid="${id}"]`) !== null;

  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
  });

  it("should render the layout navigation when the session is authenticated", async () => {
    await open("/", ADMIN);
    expect(container.querySelector('[data-testid="logo-link"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-dashboard"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-add-repo"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-settings"]')).not.toBeNull();
  });

  it("should render the dashboard route inside the layout", async () => {
    await open("/", ADMIN);
    expect(container.querySelector('[data-testid="dashboard-title"]')?.textContent).toBe("Security Dashboard");
    expect(container.querySelector('[data-testid="empty-state"]')).not.toBeNull();
  });

  it("should not ask for an API key on the dashboard when a custom LLM API is saved", async () => {
    await open("/", ADMIN);
    expect(container.textContent).toContain("Needs API Key");
    await act(async () => root.unmount());
    container.remove();
    global.mockLlmKeys = { custom_llm_endpoint: true };
    await open("/", ADMIN);
    delete global.mockLlmKeys;
    expect(container.textContent).not.toContain("Needs API Key");
    expect(container.textContent).not.toContain("Connect an LLM");
    expect(container.textContent).toContain("Custom API");
  });

  it("should hide actions a read-only caller may not perform", async () => {
    await open("/", ["repo:view", "scan:view"]);
    expect(has("nav-dashboard")).toBe(true);
    expect(has("nav-add-repo")).toBe(false);
    expect(has("empty-add-repo-btn")).toBe(false);
    expect(has("nav-settings")).toBe(false);
  });

  it("should offer token management to admins only", async () => {
    await open("/settings", ADMIN);
    expect(has("tokens-card")).toBe(true);
    await act(async () => root.unmount());
    container.remove();
    await open("/settings", ["settings:view"]);
    expect(has("settings-title")).toBe(true);
    expect(has("tokens-card")).toBe(false);
  });
});
