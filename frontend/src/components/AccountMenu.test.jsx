import { act } from "react";
import { createRoot } from "react-dom/client";
import { MemoryRouter } from "react-router-dom";
import AccountMenu from "./AccountMenu";
import { AuthContext } from "@/lib/auth";

jest.mock("axios", () => ({ __esModule: true, default: { delete: (url) => global.mockDelete(url) } }));

global.IS_REACT_ACT_ENVIRONMENT = true;

describe("AccountMenu", () => {
  let container;
  let root;
  const render = async (me, leave) => {
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () =>
      root.render(
        <MemoryRouter>
          <AuthContext.Provider value={me}>
            <AccountMenu leave={leave} />
          </AuthContext.Provider>
        </MemoryRouter>,
      ),
    );
  };
  const button = () => container.querySelector("button");

  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
  });

  it("should name the person and their role, and sign them out on the server", async () => {
    global.mockDelete = jest.fn(() => Promise.resolve());
    const leave = jest.fn();
    await render(
      { auth_method: "sso", role: "security_lead", user: { name: "Ada" }, permissions: ["token:self"] },
      leave,
    );
    expect(container.textContent).toContain("Ada");
    expect(container.textContent).toContain("security lead");
    expect(container.querySelector('a[href="/my-tokens"]')).not.toBeNull();
    await act(async () => button().click());
    expect(global.mockDelete.mock.calls[0][0]).toMatch(/\/auth\/session$/);
    expect(leave).toHaveBeenCalledWith("/?signed_out=1");
  });

  it("should offer no personal tokens to someone signed in with a token", async () => {
    await render({ auth_method: "token", role: "admin", user: null, permissions: ["token:self"] });
    expect(container.querySelector('a[href="/my-tokens"]')).toBeNull();
    expect(button().textContent).toBe("Sign out");
  });
});
