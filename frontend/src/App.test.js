import { act } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";

// Plain functions (not jest.fn): CRA sets resetMocks, which would wipe
// jest.fn implementations before each test.
jest.mock("axios", () => {
  const respond = (url) => {
    if (url.endsWith("/settings")) return Promise.resolve({ data: { llm_api_keys: {}, ai_scanner_settings: {} } });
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

describe("App", () => {
  let container;
  let root;

  beforeEach(async () => {
    window.history.pushState({}, "", "/");
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => {
      root.render(<App />);
    });
    await flush();
  });

  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
  });

  it("should render the layout navigation when the session is authenticated", () => {
    expect(container.querySelector('[data-testid="logo-link"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-dashboard"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-add-repo"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-settings"]')).not.toBeNull();
  });

  it("should render the dashboard route inside the layout", () => {
    expect(container.querySelector('[data-testid="dashboard-title"]')?.textContent).toBe("Security Dashboard");
    expect(container.querySelector('[data-testid="empty-state"]')).not.toBeNull();
  });
});
