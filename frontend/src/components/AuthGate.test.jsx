import { act } from "react";
import { createRoot } from "react-dom/client";
import AuthGate from "./AuthGate";

jest.mock("axios", () => ({
  __esModule: true,
  default: {
    defaults: {},
    get: () => global.mockGet(),
    post: () => global.mockPost(),
    interceptors: { response: { use: () => 0, eject: () => {} } },
  },
}));

global.IS_REACT_ACT_ENVIRONMENT = true;

const refusal = (status, detail) => Promise.reject({ response: { status, data: { detail } } });
const BLOCKED = "Too many failed sign-in attempts. Try again in 42 seconds.";

describe("AuthGate", () => {
  let container;
  let root;
  const render = async () => {
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => root.render(<AuthGate>app</AuthGate>));
  };
  const signIn = async () => {
    const input = container.querySelector("input");
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(input, "x".repeat(20));
      input.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await act(async () => container.querySelector("button[type=submit]").click());
  };
  const alert = () => container.querySelector('[role="alert"]')?.textContent;

  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
  });

  it("should say how long to wait when sign-in is throttled", async () => {
    global.mockGet = () => refusal(401, "Authentication required");
    global.mockPost = () => refusal(429, BLOCKED);
    await render();
    await signIn();
    expect(alert()).toBe(BLOCKED);
  });

  it("should say why the form is back when the session check is throttled", async () => {
    global.mockGet = () => refusal(429, BLOCKED);
    await render();
    expect(alert()).toBe(BLOCKED);
  });

  it("should show no error to someone who is just signed out", async () => {
    global.mockGet = () => refusal(401, "Authentication required");
    await render();
    expect(alert()).toBeUndefined();
  });

  it("should say the server cannot be reached, not only ask for a token, when the first check gets no answer", async () => {
    global.mockGet = () => Promise.reject(new Error("Network Error"));
    await render();
    expect(alert()).toMatch(/Could not reach the FortKnoxx API/);
  });
});
