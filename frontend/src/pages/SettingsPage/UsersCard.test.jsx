import { act } from "react";
import { createRoot } from "react-dom/client";
import UsersCard from "./UsersCard";
import { AuthContext } from "@/lib/auth";

jest.mock("axios", () => ({
  __esModule: true,
  default: {
    get: (url) => global.mockGet(url),
    patch: (...args) => global.mockPatch(...args),
    delete: (...args) => global.mockDelete(...args),
  },
}));
jest.mock("sonner", () => ({ toast: { error: (m) => global.mockToast(m) } }));

global.IS_REACT_ACT_ENVIRONMENT = true;

const ada = { id: "usr_1", name: "Ada", email: "ada@acme.test", role: "developer", repo_ids: [], disabled_at: null };
const answers = (url) =>
  Promise.resolve({ data: url.endsWith("/users") ? { data: [ada], meta: {} } : [{ id: "r1", name: "api" }] });

describe("UsersCard", () => {
  let container;
  let root;
  const render = async (permissions) => {
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () =>
      root.render(
        <AuthContext.Provider value={{ permissions }}>
          <UsersCard />
        </AuthContext.Provider>,
      ),
    );
  };
  const button = (text) => [...container.querySelectorAll("button")].find((b) => b.textContent === text);

  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
  });

  it("should let an admin disable a user and show the server's reason when it refuses", async () => {
    global.mockGet = answers;
    global.mockToast = jest.fn();
    global.mockPatch = jest.fn(() => Promise.reject({ response: { data: { detail: "This is the last admin" } } }));
    await render(["user:list", "user:update", "user:delete"]);
    await act(async () => button("Disable").click());
    expect(global.mockPatch.mock.calls[0][1]).toEqual({ disabled: true });
    expect(global.mockToast.mock.calls[0][0]).toContain("This is the last admin");
  });

  it("should show a security lead the list without any way to change it", async () => {
    global.mockGet = answers;
    await render(["user:list"]);
    expect(container.textContent).toContain("ada@acme.test");
    expect(button("Disable")).toBeUndefined();
    expect(container.querySelector("select")).toBeNull();
  });
});
