import { renderToStaticMarkup } from "react-dom/server";
import axios from "axios";
import { flush, mount } from "@/testing/mount";
import Approvals from "./Approvals";
import ControlProof, { proofSentence } from "./ControlProof";
import RunTab, { runSentence } from "./RunTab";
import { runRequest } from "./runRequest";

jest.mock("axios", () => ({ __esModule: true, default: { get: () => Promise.resolve({ data: [] }), post: () => Promise.resolve({ data: {} }) } }));
jest.mock("react-router-dom", () => ({ Link: ({ children }) => children }));

// A ticked Radix checkbox measures itself; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const refused = (detail) => Promise.reject({ response: { data: { detail } } });
const APPROVAL = { id: "appr_1", reason: "Quarterly test of the shop", approver: "tok_lead", expires_at: "2026-12-26T10:00:00+00:00", scope: { repo_id: "r1", environment: "production", actions: ["dast", "dast_write"] } };

let view;
afterEach(async () => {
  await view?.unmount();
  view = null;
});

describe("runRequest", () => {
  it("should ask a production application for reads only until a box is ticked", () => {
    const body = runRequest({ approvalId: "appr_1", isProduction: true, mayAttack: false, mayWrite: false });
    expect(body).toEqual({ use_saved_identities: true, enable_access_suite: true, authorization_id: "appr_1" });
  });

  it("should follow each box on its own", () => {
    const writes = runRequest({ approvalId: "a", isProduction: true, mayAttack: false, mayWrite: true });
    expect(writes.enable_write_access).toBe(true);
    expect(writes).not.toHaveProperty("enable_nosql");
    const attacks = runRequest({ approvalId: "a", isProduction: true, mayAttack: true, mayWrite: false });
    expect(attacks).toMatchObject({ enable_nosql: true, enable_jwt_tampering: true });
    expect(attacks).not.toHaveProperty("enable_write_access");
  });

  it("should run every check elsewhere and send no approval", () => {
    const body = runRequest({ approvalId: "", isProduction: false, mayAttack: false, mayWrite: false });
    expect(body).toMatchObject({ enable_write_access: true, enable_nosql: true, enable_jwt_tampering: true });
    expect(body).not.toHaveProperty("authorization_id");
    expect(body).not.toHaveProperty("allow_private");
  });
});

describe("Run tab on production", () => {
  const props = { approval: "", busy: false, isProduction: true, isReady: true, isRunning: false, matrix: { baseline: null, latest: null }, repoId: "r1", started: null, setApproval: () => {}, onStart: () => {}, onApprove: () => {} };
  const choices = { mayAttack: false, mayWrite: false, setMayAttack: () => {}, setMayWrite: () => {} };

  it("should start with both boxes off and say the test only reads", async () => {
    view = await mount(<RunTab {...props} choices={choices} />, { permissions: ["scan:start"] });
    expect(view.byTestId("live-may-write").getAttribute("aria-checked")).toBe("false");
    expect(view.byTestId("live-may-attack").getAttribute("aria-checked")).toBe("false");
    expect(view.byTestId("live-run-status").textContent).toContain("Only reads");
    expect(view.button("Test the application").disabled).toBe(true); // no approval picked
  });

  it("should show the server's refusal beside the button as it is", async () => {
    view = await mount(<RunTab {...props} approval="appr_1" choices={choices} refusal="Publish the verification file at https://a.io/.well-known/fortknoxx-verification.txt first." />, { permissions: ["scan:start"] });
    expect(view.byTestId("live-run-refusal").textContent).toContain("fortknoxx-verification.txt");
  });

  it("should not promise clean-up for a test that writes nothing", () => {
    expect(runSentence({ isProduction: true, isReady: true, isRunning: false, mayAttack: true, mayWrite: false, started: null })).toContain("Creates no data");
    expect(runSentence({ isProduction: true, isReady: true, isRunning: false, mayAttack: false, mayWrite: true, started: null })).toContain("Creates its own data");
  });
});

describe("ControlProof", () => {
  const url = "/api/repositories/r1/target-verification";

  it("should describe each stored state without calling an unproven one safe", () => {
    expect(proofSentence({ status: "unverified", pending: false }).text).toContain("Not proven");
    expect(proofSentence({ status: "unverified", pending: true }).text).toContain("has not been checked");
    expect(proofSentence({ status: "verified", host: "a.io", expires_at: "2027-01-20T00:00:00+00:00" }).text).toContain("Proven for a.io");
    expect(proofSentence({ status: "exempt_private" }).text).toContain("Not needed");
    expect(proofSentence({ status: "revoked_by_policy" }).text).toBe("revoked_by_policy");
    expect(proofSentence(null).text).toContain("Save the application");
  });

  it("should neither issue nor check anything by itself", async () => {
    const posted = [];
    axios.post = (path) => {
      posted.push(path);
      return Promise.resolve({ data: {} });
    };
    view = await mount(<ControlProof url={url} verification={{ status: "unverified", pending: false }} />, { permissions: ["repo:update"] });
    await flush();
    expect(posted).toEqual([]);
    expect(view.byTestId("control-proof-check").disabled).toBe(true); // nothing to check yet
  });

  it("should show the challenge once issued and the server's words when the check fails", async () => {
    const posted = [];
    axios.post = (path) => {
      posted.push(path);
      return path.endsWith("/check")
        ? refused("The verification file was not found with the expected content.")
        : Promise.resolve({ data: { status: "unverified", publish_at: "https://a.io/.well-known/fortknoxx-verification.txt", with_content: "fortknoxx-verify-abc" } });
    };
    view = await mount(<ControlProof url={url} verification={{ status: "unverified", pending: false }} />, { permissions: ["repo:update"] });
    await view.click(view.byTestId("control-proof-issue"));
    expect(posted).toEqual([]); // the dialog asks first
    await view.click(document.querySelector('[data-testid="control-proof-issue-confirm"]'));
    expect(posted).toEqual([url]);
    expect(view.byTestId("control-proof-challenge").textContent).toContain("fortknoxx-verify-abc");
    await view.click(view.byTestId("control-proof-check"));
    expect(view.byTestId("control-proof-error").textContent).toBe("The verification file was not found with the expected content.");
  });

  it("should offer no controls to a caller who may not change the repository", () => {
    const html = renderToStaticMarkup(<ControlProof url={url} verification={{ status: "unverified", pending: false }} />);
    expect(html).not.toContain("control-proof-issue");
  });
});

describe("Approvals", () => {
  it("should say that none are active, and that a failed load is not the same", async () => {
    axios.get = () => Promise.resolve({ data: [] });
    view = await mount(<Approvals repoId="r1" picked="" onPick={() => {}} />);
    await flush();
    expect(view.byTestId("approvals-empty")).not.toBeNull();
    await view.unmount();
    axios.get = () => refused("Not allowed");
    view = await mount(<Approvals repoId="r1" picked="" onPick={() => {}} />);
    await flush();
    expect(view.text()).toContain("This does not mean there are none.");
    expect(view.byTestId("approvals-empty")).toBeNull();
  });

  it("should list what each approval allows in plain words and let one be picked", async () => {
    const picked = [];
    axios.get = () => Promise.resolve({ data: [APPROVAL] });
    view = await mount(<Approvals repoId="r1" picked="" onPick={(id) => picked.push(id)} />);
    await flush();
    expect(view.text()).toContain("Let the test create, change and delete its own test data");
    expect(view.byTestId("approval-form")).toBeNull(); // not an approver
    await view.click(view.container.querySelector('input[type="radio"]'));
    expect(picked).toEqual(["appr_1"]);
  });

  it("should ask before revoking, naming the environment and what the approval allows", async () => {
    const posts = [];
    axios.get = () => Promise.resolve({ data: [APPROVAL] });
    axios.post = (path) => { posts.push(path); return Promise.resolve({ data: {} }); };
    view = await mount(<Approvals repoId="r1" picked="" onPick={() => {}} />, { permissions: ["approval:revoke"] });
    await flush();
    await view.click(view.byTestId("approval-revoke-appr_1"));
    expect(posts).toEqual([]); // one click revokes nothing
    const dialog = document.body.querySelector('[data-testid="revoke-confirm"]');
    expect(dialog.textContent).toContain("production");
    expect(dialog.textContent).toContain("Let the test create, change and delete its own test data");
    await view.click(document.body.querySelector('[data-testid="revoke-confirmed"]'));
    expect(posts).toEqual([expect.stringContaining("/approvals/appr_1/revoke")]);
  });

  it("should revoke nothing when the question is cancelled", async () => {
    const posts = [];
    axios.get = () => Promise.resolve({ data: [APPROVAL] });
    axios.post = (path) => { posts.push(path); return Promise.resolve({ data: {} }); };
    view = await mount(<Approvals repoId="r1" picked="" onPick={() => {}} />, { permissions: ["approval:revoke"] });
    await flush();
    await view.click(view.byTestId("approval-revoke-appr_1"));
    await view.click(document.body.querySelector('[data-testid="revoke-cancel"]'));
    expect(posts).toEqual([]);
    expect(document.body.querySelector('[data-testid="revoke-confirm"]')).toBeNull();
  });

  it("should preselect only the reading test and send exactly what was ticked", async () => {
    const sent = [];
    axios.get = () => Promise.resolve({ data: [] });
    axios.post = (path, body) => {
      sent.push({ path, body });
      return Promise.resolve({ data: { ...APPROVAL, id: "appr_2" } });
    };
    view = await mount(<Approvals repoId="r1" picked="" onPick={() => {}} />, { permissions: ["approval:create"] });
    await flush();
    expect(view.byTestId("approve-dast").getAttribute("aria-checked")).toBe("true");
    for (const id of ["dast_write", "dast_active", "pentest", "verify"]) expect(view.byTestId(`approve-${id}`).getAttribute("aria-checked")).toBe("false");
    expect(view.button("Create approval").disabled).toBe(true); // no reason yet
    await view.click(view.byTestId("approve-dast_write"));
    await view.type(view.container.querySelector("#approval-reason"), "Quarterly test of the shop");
    await view.click("Create approval");
    expect(sent[0].body).toEqual({ repo_id: "r1", environment: "production", actions: ["dast", "dast_write"], reason: "Quarterly test of the shop" });
  });

  it("should show the server's refusal when the caller is not an approver after all", async () => {
    axios.get = () => Promise.resolve({ data: [] });
    axios.post = () => refused("Caller is not an approver (configure FORTKNOXX_APPROVER_TOKEN_IDS)");
    view = await mount(<Approvals repoId="r1" picked="" onPick={() => {}} />, { permissions: ["approval:create"] });
    await flush();
    await view.type(view.container.querySelector("#approval-reason"), "Quarterly test of the shop");
    await view.click("Create approval");
    expect(view.byTestId("approval-error").textContent).toContain("Caller is not an approver");
  });
});
