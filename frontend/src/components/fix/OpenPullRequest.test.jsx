import { mount } from "@/testing/mount";
import FixPullRequestSwitch from "@/pages/RepositoryDetail/FixPullRequestSwitch";
import OpenPullRequest from "./OpenPullRequest";

jest.mock("axios", () => ({
  __esModule: true,
  default: {
    get: (url) => global.mockGet(url),
    post: (url, body) => global.mockPost(url, body),
    put: (url, body) => global.mockPut(url, body),
  },
}));

const FINDING = { id: "v1" };
const HASH = "a".repeat(64);
const state = (over = {}) => ({ data: { available: true, reason: null, pull_request: null, ...over } });
const MADE = { url: "https://github.com/a/b/pull/4", number: 4, draft: true, branch: "fortknoxx/proposed-1" };
const element = <OpenPullRequest finding={FINDING} patchHash={HASH} />;
const lead = { permissions: ["fix:open_pr"] };

describe("OpenPullRequest", () => {
  let page;
  afterEach(async () => {
    await page?.unmount();
    delete global.mockGet;
    delete global.mockPost;
    delete global.mockPut;
  });
  const button = () => page.byTestId("open-pr-btn");

  it("should not exist for someone without the permission, and ask the server nothing", async () => {
    global.mockGet = () => { throw new Error("must not be called"); };
    page = await mount(element);
    expect(page.text()).toBe("");
  });

  it("should write nothing until pressed, then send only the hash of the patch shown", async () => {
    const calls = [];
    global.mockGet = () => Promise.resolve(state());
    global.mockPost = (url, body) => { calls.push([url, body]); return Promise.resolve({ data: MADE }); };
    page = await mount(element, lead);
    expect(calls).toEqual([]);
    expect(page.text()).toContain("Nothing is merged");
    await page.click(button());
    expect(calls[0][0]).toMatch(/\/api\/findings\/v1\/pull-request$/);
    expect(calls[0][1]).toEqual({ patch_hash: HASH });
    const link = page.container.querySelector("a");
    expect(link.getAttribute("href")).toBe(MADE.url);
    expect(link.textContent).toBe("Draft pull request #4");
  });

  it("should say why it is not available instead of offering it", async () => {
    global.mockGet = () => Promise.resolve(state({ available: false, reason: "Not switched on for this repository" }));
    page = await mount(element, lead);
    expect(page.text()).toContain("Not switched on for this repository");
    expect(button()).toBeNull();
  });

  it("should show the server's account of a failure, including what was left behind", async () => {
    global.mockGet = () => Promise.resolve(state());
    const detail = "No pull request was confirmed. The branch x was left on the host";
    global.mockPost = () => Promise.reject(Object.assign(new Error("x"), { response: { data: { detail } } }));
    page = await mount(element, lead);
    await page.click(button());
    expect(page.byTestId("open-pr-error").textContent).toContain("was left on the host");
  });

  it("should not link to an address that is not https", async () => {
    global.mockGet = () => Promise.resolve(state({ pull_request: { ...MADE, url: "javascript:alert(1)" } }));
    page = await mount(element, lead);
    expect(page.container.querySelector("a")).toBeNull();
  });
});

describe("FixPullRequestSwitch", () => {
  let page;
  afterEach(async () => { await page?.unmount(); });
  const answer = (over) => Promise.resolve({ data: { installed: true, enabled: false, ...over } });

  it("should be off until switched on by someone with the permission", async () => {
    const calls = [];
    global.mockGet = () => answer();
    global.mockPut = (url, body) => { calls.push(body); return answer({ enabled: true }); };
    page = await mount(<FixPullRequestSwitch repoId="r1" />, { permissions: ["fix:configure"] });
    const toggle = page.container.querySelector('[role="switch"]');
    expect(toggle.getAttribute("aria-checked")).toBe("false");
    await page.click(toggle);
    expect(calls).toEqual([{ enabled: true }]);
    expect(toggle.getAttribute("aria-checked")).toBe("true");
  });

  it("should say when the installation has it off", async () => {
    global.mockGet = () => answer({ installed: false });
    page = await mount(<FixPullRequestSwitch repoId="r1" />, { permissions: ["fix:configure"] });
    expect(page.text()).toContain("FORTKNOXX_EXPERIMENTAL=fix_pull_requests");
    expect(page.container.querySelector('[role="switch"]')).toBeNull();
  });
});
