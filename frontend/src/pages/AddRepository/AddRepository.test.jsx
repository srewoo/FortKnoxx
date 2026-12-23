import { act } from "react";
import { createRoot } from "react-dom/client";
import AddRepository from "./index";

jest.mock("axios", () => ({
  __esModule: true,
  default: {
    get: () => global.mockGet(),
    post: (url, body) => { global.mockPosted.push(body); return Promise.resolve({ data: {} }); },
  },
}));
jest.mock("react-router-dom", () => ({
  useNavigate: () => () => {},
  Link: ({ children, to }) => <a href={to}>{children}</a>,
}), { virtual: true });

global.IS_REACT_ACT_ENVIRONMENT = true;

const GITLAB = { provider: "gitlab", name: "My GitLab", username: "demo-user", is_connected: true };

describe("AddRepository", () => {
  let container;
  let root;
  const find = (id) => container.querySelector(`[data-testid="${id}"]`);
  const type = (id, value) =>
    act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(find(id), value);
      find(id).dispatchEvent(new Event("input", { bubbles: true }));
    });
  const click = (id) => act(async () => find(id).click());
  const submit = () =>
    act(async () => container.querySelector("form").dispatchEvent(new Event("submit", { bubbles: true, cancelable: true })));
  const open = async (integrations) => {
    global.mockPosted = [];
    global.mockGet = () =>
      integrations ? Promise.resolve({ data: { integrations } }) : Promise.reject(new Error("offline"));
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => root.render(<AddRepository />));
  };
  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
  });

  it("should not ask for a token when Settings has one for that server", async () => {
    await open([GITLAB]);
    expect(find("repo-token-input")).toBeNull();
    await type("repo-url-input", "https://gitlab.com/group/demo");
    expect(find("repo-token-input")).toBeNull();
    expect(find("saved-git-token").textContent).toContain("GitLab token saved in Settings (demo-user)");
    await submit();
    expect(global.mockPosted[0]).toMatchObject({ provider: "gitlab", access_token: null, is_public: false });
  });

  it("should send a different token when the user chooses to", async () => {
    await open([GITLAB]);
    await type("repo-url-input", "https://gitlab.com/group/demo");
    await click("use-other-token-btn");
    await type("repo-token-input", "typed");
    await submit();
    expect(global.mockPosted[0].access_token).toBe("typed");
    await click("use-saved-token-btn");
    await submit();
    expect(global.mockPosted[1].access_token).toBeNull();
  });

  it("should ask for a token when the saved one is for another server", async () => {
    await open([GITLAB]);
    await type("repo-url-input", "https://github.com/a/b");
    expect(find("repo-token-input").required).toBe(true);
    expect(container.querySelector('a[href="/settings"]')).not.toBeNull();
  });

  it.each([["nothing is saved", []], ["connections cannot be loaded", null]])(
    "should ask for a token when %s", async (_name, integrations) => {
      const error = jest.spyOn(console, "error").mockImplementation(() => {});
      await open(integrations);
      expect(find("repo-token-input")).not.toBeNull();
      error.mockRestore();
    }
  );
});
