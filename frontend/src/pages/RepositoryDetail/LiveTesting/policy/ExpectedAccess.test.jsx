import { renderToStaticMarkup } from "react-dom/server";
import axios from "axios";
import { mount } from "@/testing/mount";
import ActivateDraft from "./ActivateDraft";
import ExpectedAccess from "./ExpectedAccess";
import ExpectedResults from "./ExpectedResults";
import PolicyEditor from "./PolicyEditor";
import { kindLabel, leadOutcome, stateLine } from "./policyText";

jest.mock("axios", () => ({ __esModule: true, default: { get: () => Promise.resolve({ data: {} }), put: () => Promise.resolve({ data: {} }), post: () => Promise.resolve({ data: {} }), delete: () => Promise.resolve({ data: {} }) } }));
jest.mock("sonner", () => ({ toast: { success: () => {}, error: () => {} } }));

const refused = (status, detail) => Promise.reject({ response: { status, data: { detail } } });
const RULE = { method: "GET", path: "/api/posts/{id}", audience: "unspecified", roles: [], role_overrides: {}, shared_when: null, note: "" };
const DOCUMENT = { version: 1, tenancy: "single", default_audience: "unspecified", roles: [{ name: "user", inherits: [], any_object: "none" }], rules: [RULE] };
const NOTHING = { active: null, draft: null, loosens: [], problems: [], basis: "inferred" };
const ACTIVE = { number: 3, approved_at: "2026-12-20T10:00:00+00:00", document: DOCUMENT };
const DRAFT = { revision: 2, document: DOCUMENT, editors: ["token:a"] };
const RESULTS = {
  basis: "inferred", policy_number: null, total: 1, offset: 0,
  counts: { unexpected_access: 0, not_tested: 2, inconclusive: 1, undeclared: 4 },
  items: [], tenant_isolation: "not_tested: this version does not test tenants apart from each other", rules_matching_no_route: [],
  route_leads: { total: 2, items: [{ method: "GET", template: "/orders/{id}", outcome: "confirmed", file: "orders.py", line: 3 }, { method: "DELETE", template: "/orders/{id}", outcome: "could_not_test" }] },
};
const ALL = ["repo:update", "approval:create"];

let view;
afterEach(async () => {
  await view?.unmount();
  view = null;
});

const serve = (policy, results = RESULTS) => {
  axios.get = (url) => Promise.resolve({ data: url.includes("/results") ? results : policy });
};

describe("stateLine", () => {
  it("should say verdicts are inferred when nothing is declared", () => {
    expect(stateLine(NOTHING)).toBe("No declaration: verdicts are inferred from the responses alone.");
  });

  it("should name the version that is applied", () => {
    expect(stateLine({ ...NOTHING, active: ACTIVE })).toMatch(/^Version 3 is applied to live tests, approved /);
  });

  it("should print a kind or an outcome it does not know as it was sent", () => {
    expect(kindLabel("brand_new")).toBe("brand_new");
    expect(leadOutcome("brand_new")).toBe("brand_new");
  });
});

describe("ExpectedAccess", () => {
  it("should say the feature is off, which is not the same as nothing declared", async () => {
    axios.get = () => refused(404, "experimental feature 'access_policy' is not enabled");
    view = await mount(<ExpectedAccess repoId="r1" />, { permissions: ALL });
    expect(view.byTestId("policy-off").textContent).toContain("switched off on this server");
    expect(view.byTestId("policy-state")).toBeNull();
  });

  it("should say a failed load is not an empty declaration", async () => {
    axios.get = () => refused(500, "boom");
    view = await mount(<ExpectedAccess repoId="r1" />, { permissions: ALL });
    expect(view.byTestId("page-error").textContent).toContain("This does not mean nothing is declared.");
  });

  it("should show no declaration and offer no approval without a draft", async () => {
    serve(NOTHING);
    view = await mount(<ExpectedAccess repoId="r1" />, { permissions: ALL });
    expect(view.byTestId("policy-state").textContent).toContain("verdicts are inferred");
    expect(view.byTestId("activate-form")).toBeNull();
    expect(view.byTestId("no-rules")).not.toBeNull();
  });

  it("should say a draft is not applied and send the revision that was read", async () => {
    serve({ ...NOTHING, draft: DRAFT });
    const sent = [];
    axios.put = (url, body) => {
      sent.push([url, body]);
      return Promise.resolve({ data: {} });
    };
    view = await mount(<ExpectedAccess repoId="r1" />, { permissions: ALL });
    expect(view.byTestId("policy-draft").textContent).toContain("not applied until someone approves");
    await view.click("Save draft");
    expect(sent[0][0]).toMatch(/\/repositories\/r1\/access-policy\/draft$/);
    expect(sent[0][1].revision).toBe(2);
  });

  it("should show the server's words when the draft is stale", async () => {
    serve({ ...NOTHING, draft: DRAFT });
    axios.put = () => refused(409, "the draft changed since it was opened; reload it");
    view = await mount(<ExpectedAccess repoId="r1" />, { permissions: ALL });
    await view.click("Save draft");
    expect(view.byTestId("policy-error").textContent).toContain("the draft changed since it was opened");
  });

  it("should let a reader see it without the means to change or approve it", async () => {
    serve({ ...NOTHING, draft: DRAFT });
    view = await mount(<ExpectedAccess repoId="r1" />, { permissions: [] });
    expect(view.button("Save draft")).toBeUndefined();
    expect(view.byTestId("activate-form")).toBeNull();
    expect(view.byTestId("needs-approver")).not.toBeNull();
  });
});

describe("PolicyEditor", () => {
  it("should accept a seen access only when somebody clicks the suggestion", async () => {
    const changes = [];
    const suggestions = [{ rule: "GET /api/posts/{id}", audience: "signed_in", text: "Another signed-in user reached this." }];
    view = await mount(<PolicyEditor document={DOCUMENT} onChange={(doc) => changes.push(doc)} suggestions={suggestions} />);
    expect(view.byTestId("rule-0-audience").value).toBe("unspecified");
    expect(changes).toEqual([]);
    await view.click(view.byTestId("suggestion-0-signed_in").querySelector("button"));
    expect(changes[0].rules[0].audience).toBe("signed_in");
  });

  it("should render a path from a scan as text", () => {
    const hostile = { ...DOCUMENT, rules: [{ ...RULE, path: "/x\"><img src=x onerror=alert(1)>" }] };
    const html = renderToStaticMarkup(<PolicyEditor document={hostile} onChange={() => {}} />);
    expect(html).not.toContain("<img");
  });
});

describe("ActivateDraft", () => {
  it("should list what the draft newly lets through before the reason", () => {
    const html = renderToStaticMarkup(<ActivateDraft loosens={["Other users may now reach GET /api/posts/{id}"]} revision={2} url="/u" onDone={() => {}} />);
    expect(html).toContain("Other users may now reach GET /api/posts/{id}");
    expect(html).toContain("Someone who did not edit it must approve it");
    expect(html.indexOf("may now reach")).toBeLessThan(html.indexOf("Why this is right"));
  });

  it("should show the refusal of an editor approving a loosening in the server's words", async () => {
    axios.post = () => refused(403, "This change lets more people in, so it must be approved by someone who did not edit the draft.");
    view = await mount(<ActivateDraft loosens={["x"]} revision={2} url="/u" onDone={() => {}} />);
    await view.type(view.container.querySelector("#policy-reason"), "Agreed with the team");
    await view.click("Approve and apply");
    expect(view.byTestId("activate-error").textContent).toContain("someone who did not edit the draft");
  });
});

describe("ExpectedResults", () => {
  it("should show zero unexpected accesses beside what was not tested or decided", async () => {
    serve(NOTHING);
    view = await mount(<ExpectedResults repoId="r1" scanId="s1" />);
    expect(view.byTestId("kind-unexpected_access").textContent).toBe("Unexpected access 0");
    expect(view.byTestId("kind-not_tested").textContent).toBe("Not tested 2");
    expect(view.byTestId("kind-inconclusive").textContent).toBe("Could not be decided 1");
    expect(view.byTestId("results-basis").textContent).toContain("inferred");
  });

  it("should never call an untested lead or tenant isolation refused or safe", async () => {
    serve(NOTHING);
    view = await mount(<ExpectedResults repoId="r1" scanId="s1" />);
    const text = view.text();
    expect(view.byTestId("route-leads").textContent).toContain("Could not be tested");
    expect(view.byTestId("tenant-isolation").textContent).toContain("not tested");
    expect(text).not.toMatch(/\bsafe\b|\bpassed\b/i);
  });

  it("should say a failed load does not mean nothing unexpected was found", async () => {
    axios.get = () => refused(500, "boom");
    view = await mount(<ExpectedResults repoId="r1" scanId="s1" />);
    expect(view.byTestId("page-error").textContent).toContain("This does not mean nothing unexpected was found.");
  });
});
