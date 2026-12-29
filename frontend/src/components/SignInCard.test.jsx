import { act } from "react";
import { createRoot } from "react-dom/client";
import SignInCard from "./SignInCard";

global.IS_REACT_ACT_ENVIRONMENT = true;

const sso = (extra = {}) => ({
  sso: { enabled: true, name: "Acme SSO", status: "ready" },
  token_login: true,
  mfa_required_for_sso: false,
  ...extra,
});

describe("SignInCard", () => {
  let container;
  let root;
  const render = async (props) => {
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => root.render(<SignInCard onToken={() => {}} {...props} />));
    return container;
  };
  const link = () => container.querySelector('a[data-testid="sso-sign-in"]');

  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
    window.history.replaceState(null, "", "/");
  });

  it("should send the whole page to the provider and back to where the person was", async () => {
    window.history.replaceState(null, "", "/repository/r1?tab=2");
    await render({ config: sso() });
    expect(link().getAttribute("href")).toContain("/api/auth/oidc/login?next=%2Frepository%2Fr1%3Ftab%3D2");
    expect(link().textContent).toBe("Sign in with Acme SSO");
    expect(container.querySelector("details summary").textContent).toMatch(/API token/);
  });

  it("should offer only the token form when single sign-on is off", async () => {
    await render({ config: { sso: { enabled: false }, token_login: true } });
    expect(link()).toBeNull();
    expect(container.querySelector("#api-token")).not.toBeNull();
    expect(container.querySelector("details")).toBeNull();
  });

  it("should hide the token form when token sign-in is switched off", async () => {
    await render({ config: sso({ token_login: false }) });
    expect(container.querySelector("#api-token")).toBeNull();
  });

  it("should say in plain words why sign-in was refused", async () => {
    await render({ config: sso(), signinError: "no_role" });
    expect(container.querySelector('[role="alert"]').textContent).toMatch(/no access/i);
  });

  it("should not print an unknown code from the address bar", async () => {
    await render({ config: sso(), signinError: "<b>boo</b>" });
    expect(container.textContent).not.toContain("boo");
    expect(container.querySelector('[role="alert"]').textContent).toMatch(/Sign-in failed/);
  });

  it("should show that the provider cannot be reached", async () => {
    await render({ config: sso({ sso: { enabled: true, name: "Acme SSO", status: "unreachable" } }) });
    expect(container.textContent).toMatch(/cannot be reached/);
  });

  it("should say after sign-out that the provider may still be signed in", async () => {
    await render({ config: sso(), signedOut: true });
    expect(container.textContent).toMatch(/Acme SSO may still be signed in/);
  });
});
