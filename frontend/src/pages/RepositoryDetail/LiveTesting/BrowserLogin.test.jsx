import axios from "axios";
import { mount } from "@/testing/mount";
import { EMPTY, kindsFor, toRequest } from "./recipe";
import RunTab from "./RunTab";
import { runRequest } from "./runRequest";
import BrowserSignIn from "./BrowserSignIn";
import TestUsers, { tryBody } from "./TestUsers";

const mockPosted = [];
jest.mock("axios", () => ({
  __esModule: true,
  default: { get: () => Promise.resolve({ data: [] }), post: (...sent) => { mockPosted.push(sent); return Promise.resolve({ data: { ok: true } }); } },
}));
jest.mock("react-router-dom", () => ({ Link: ({ children }) => children }));
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const FORM = { ...EMPTY, kind: "browser_login", name: "alice", login_url: "https://a.io/login", check_url: "https://a.io/api/me", username: "a@a.io", password: " p " };

let view;
afterEach(async () => {
  await view?.unmount();
  view = null;
  mockPosted.length = 0;
});

describe("browser login recipe", () => {
  it("should be offered only when the server has it switched on", () => {
    const ids = (browser) => kindsFor(browser).map((kind) => kind.id);
    expect(ids(undefined)).not.toContain("browser_login");
    expect(ids({ login: false })).not.toContain("browser_login");
    expect(ids({ login: true })).toContain("browser_login");
  });

  it("should leave out every list that is empty", () => {
    expect(toRequest(FORM).recipe).toEqual({
      kind: "browser_login", login_url: "https://a.io/login", check_url: "https://a.io/api/me", username: "a@a.io", password: " p ",
    });
  });

  it("should send steps, hosts and the secret in the server's shape", () => {
    const steps = [{ action: "fill_username", selector: " #u ", value: "left over" }, { action: "fill", selector: "#org", value: "acme" }, { action: "press_enter", selector: "", value: "" }];
    const { recipe } = toRequest({ ...FORM, steps, identity_hosts: "Login.a.io, sso.a.io", totp_secret: "ABCDEFGH" });
    expect(recipe.steps).toEqual([{ action: "fill_username", selector: "#u" }, { action: "fill", selector: "#org", value: "acme" }, { action: "press_enter" }]);
    expect(recipe.identity_hosts).toEqual(["login.a.io", "sso.a.io"]);
    expect(recipe.totp_secret).toBe("ABCDEFGH");
    expect(recipe).not.toHaveProperty("totp_field");
  });

  it("should add and remove a step", async () => {
    const changes = [];
    const common = { form: { ...FORM, steps: [{ action: "click", selector: "#a", value: "" }] }, set: (...change) => changes.push(change) };
    view = await mount(<BrowserSignIn common={common} targetUrl="https://a.io" />);
    await view.click("Add a step");
    await view.click("Remove");
    expect(changes).toEqual([["steps", [{ action: "click", selector: "#a", value: "" }, { action: "click", selector: "", value: "" }]], ["steps", []]]);
  });
});

describe("trying a login", () => {
  const user = (kind) => ({ id: "1", name: "alice", role: "user", recipe: { kind } });

  it("should send the picked approval for a browser login only", () => {
    expect(tryBody(user("browser_login"), "appr_1")).toEqual({ authorization_id: "appr_1" });
    expect(tryBody(user("browser_login"), "")).toBeUndefined();
    expect(tryBody(user("json_login"), "appr_1")).toBeUndefined();
  });

  it("should post it", async () => {
    view = await mount(<TestUsers approvalId="appr_1" browser={{ login: true }} onChanged={() => {}} targetUrl="https://a.io" url="/x" users={[user("browser_login")]} />);
    await view.click("Try login");
    expect(mockPosted).toEqual([["/x/1/test", { authorization_id: "appr_1" }]]);
    expect(axios.post).toBeDefined();
  });
});

describe("browser choices of a run", () => {
  const ask = (over) => runRequest({ approvalId: "a", isProduction: false, mayAttack: false, mayWrite: false, ...over });

  it("should ask for the browser only when it is ticked", () => {
    expect(ask({})).not.toHaveProperty("enable_browser_crawl");
    expect(ask({ useBrowser: true })).toMatchObject({ enable_browser_crawl: true });
    expect(ask({ useScripts: true })).not.toHaveProperty("enable_client_xss");
    expect(ask({ useBrowser: true, useScripts: true })).toMatchObject({ enable_client_xss: true });
  });

  it("should never ask for the script proof on production", () => {
    expect(ask({ isProduction: true, useBrowser: true, useScripts: true })).not.toHaveProperty("enable_client_xss");
  });

  const props = { approval: "", busy: false, isReady: true, isRunning: false, matrix: { baseline: null, latest: null }, repoId: "r1", started: null, setApproval: () => {}, onStart: () => {}, onApprove: () => {} };
  const choices = { mayAttack: false, mayWrite: false, setMayAttack: () => {}, setMayWrite: () => {}, setUseBrowser: () => {}, setUseScripts: () => {}, useBrowser: false, useScripts: false };
  const show = async (browser, isProduction = false) => {
    view = await mount(<RunTab {...props} browser={browser} choices={choices} isProduction={isProduction} />, { permissions: ["scan:start"] });
  };

  it("should not show a choice the server would refuse", async () => {
    await show({ login: true, crawl: false, script_proof: false });
    expect(view.byTestId("browser-choices")).toBeNull();
  });

  it("should offer the script proof off production, and only after the browser is ticked", async () => {
    await show({ login: true, crawl: true, script_proof: true });
    expect(view.byTestId("live-use-scripts").disabled).toBe(true);
    await view.unmount();
    await show({ login: true, crawl: true, script_proof: true }, true);
    expect(view.byTestId("live-use-scripts")).toBeNull();
    expect(view.text()).toContain("clicks nothing on a production application");
  });
});
