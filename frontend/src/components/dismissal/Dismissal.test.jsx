import { MemoryRouter } from "react-router-dom";
import FindingDecision from "@/components/FindingDecision";
import { act } from "react";
import { flush, mount } from "@/testing/mount";
import { announceDismissalChange } from "@/lib/dismissalEvents";
import DecideForm from "./DecideForm";
import ReviewsLink from "./ReviewsLink";

jest.mock("axios", () => ({
  __esModule: true,
  default: {
    get: (url) => global.mockGet(url),
    post: (url, body) => global.mockPost(url, body),
    patch: () => Promise.resolve({ data: {} }),
  },
}));

const refusal = (status, detail) => Object.assign(new Error("refused"), { response: { status, data: { detail } } });
const pending = { id: "f1", triage_status: "false_positive", dismissal: { id: "r1", state: "pending", reason: "constant input" } };

describe("deciding a dismissal", () => {
  let view;
  let sent;
  let reloaded;
  const open = (element, permissions) => mount(element, { permissions });
  beforeEach(() => {
    sent = [];
    reloaded = 0;
    global.mockPost = (url, body) => {
      sent.push([url.split("/api")[1], body]);
      return Promise.resolve({ data: {} });
    };
  });
  afterEach(async () => {
    await view?.unmount();
    view = null;
  });

  it("should approve the request the reviewer saw", async () => {
    view = await open(<DecideForm finding={pending} onDecided={() => { reloaded += 1; }} />);
    await view.click("Approve dismissal");
    expect(sent).toEqual([["/findings/f1/dismissal-review", { request_id: "r1", decision: "approve" }]]);
    expect(reloaded).toBe(1);
  });

  it("should need a reason before a dismissal is rejected", async () => {
    view = await open(<DecideForm finding={pending} onDecided={() => { reloaded += 1; }} />);
    await view.click("Reject");
    await view.type(view.container.querySelector("input"), "no");
    await view.click("Reject dismissal");
    expect(sent).toEqual([]);
    expect(view.container.querySelector('[role="alert"]').textContent).toContain("at least 10 characters");
    await view.type(view.container.querySelector("input"), "The input comes from the request");
    await view.click("Reject dismissal");
    expect(sent).toEqual([["/findings/f1/dismissal-review", { request_id: "r1", decision: "reject", reason: "The input comes from the request" }]]);
  });

  it("should show the server's refusal of a self-approval as it came", async () => {
    global.mockPost = () => Promise.reject(refusal(403, "Nobody can decide their own dismissal request"));
    view = await open(<DecideForm finding={pending} onDecided={() => { reloaded += 1; }} />);
    await view.click("Approve dismissal");
    expect(view.container.querySelector('[role="alert"]').textContent).toBe("Nobody can decide their own dismissal request");
    expect(reloaded).toBe(0);
  });

  it("should reload the finding when the request is no longer waiting", async () => {
    global.mockPost = () => Promise.reject(refusal(409, "This request is no longer waiting for review"));
    view = await open(<DecideForm finding={pending} onDecided={() => { reloaded += 1; }} />);
    await view.click("Approve dismissal");
    expect(view.container.querySelector('[role="alert"]').textContent).toBe("This request is no longer waiting for review");
    expect(reloaded).toBe(1);
  });

  it("should offer approve and reject only to holders of the permission", async () => {
    view = await open(<FindingDecision finding={pending} />, ["vuln:update"]);
    expect(view.text()).toContain("Waiting for a second person");
    expect(view.button("Withdraw")).toBeDefined();
    expect(view.button("Approve dismissal")).toBeUndefined();
    await view.unmount();
    view = await open(<FindingDecision finding={pending} />, ["vuln:update", "vuln:dismiss_blocking"]);
    expect(view.button("Approve dismissal")).toBeDefined();
    expect(view.button("Reject")).toBeDefined();
    expect(view.text()).not.toContain("Marked as not an issue");
  });
});

describe("ReviewsLink", () => {
  let view;
  const open = (permissions) => mount(<MemoryRouter><ReviewsLink /></MemoryRouter>, { permissions });
  afterEach(async () => {
    await view?.unmount();
    view = null;
  });

  it("should show how many dismissals are waiting", async () => {
    global.mockGet = () => Promise.resolve({ data: { data: [], meta: { total: 4, mode: "blocking" } } });
    view = await open(["vuln:dismiss_blocking"]);
    expect(view.byTestId("nav-reviews").textContent).toBe("Reviews (4)");
  });

  it("should show no number when the count cannot be read", async () => {
    global.mockGet = () => Promise.reject(new Error("broken"));
    view = await open(["vuln:dismiss_blocking"]);
    expect(view.byTestId("nav-reviews").textContent).toBe("Reviews");
  });

  it("should not appear or ask the server for a caller who cannot decide", async () => {
    let asked = 0;
    global.mockGet = () => { asked += 1; return Promise.resolve({ data: {} }); };
    view = await open(["vuln:update"]);
    expect(view.byTestId("nav-reviews")).toBeNull();
    expect(asked).toBe(0);
  });

  it("should count again after a dismissal is decided, so the number does not lag the list", async () => {
    let total = 3;
    global.mockGet = () => Promise.resolve({ data: { data: [], meta: { total } } });
    view = await open(["vuln:dismiss_blocking"]);
    expect(view.byTestId("nav-reviews").textContent).toBe("Reviews (3)");
    total = 2;
    await act(async () => announceDismissalChange());
    await flush();
    expect(view.byTestId("nav-reviews").textContent).toBe("Reviews (2)");
  });
});
