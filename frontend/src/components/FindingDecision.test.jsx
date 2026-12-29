import { act } from "react";
import { createRoot } from "react-dom/client";
import { AuthContext } from "@/lib/auth";
import FindingDecision from "./FindingDecision";

jest.mock("axios", () => ({
  __esModule: true,
  default: { patch: (url, body) => global.mockPatch(url, body) },
}));

global.IS_REACT_ACT_ENVIRONMENT = true;

describe("FindingDecision", () => {
  let container;
  let root;
  let sent;
  let decided;
  const button = (name) => [...container.querySelectorAll("button")].find((b) => b.textContent === name);
  const click = (name) => act(async () => button(name).click());
  const open = async (finding = {}, permissions = ["vuln:update"]) => {
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => root.render(
      <AuthContext.Provider value={{ permissions }}>
        <FindingDecision finding={{ id: "f1", ...finding }} onDecided={() => { decided += 1; }} />
      </AuthContext.Provider>
    ));
  };
  const reason = (value) => act(async () => {
    const input = container.querySelector("input");
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });

  beforeEach(() => {
    sent = [];
    decided = 0;
    global.mockPatch = (url, body) => {
      sent.push([url.split("/api")[1], body]);
      return Promise.resolve({ data: {} });
    };
  });
  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
  });

  it("should need a reason before a finding is dismissed", async () => {
    await open();
    await click("Not an issue");
    await reason("short");
    await click("Save");
    expect(sent).toEqual([]);
    expect(container.querySelector('[role="alert"]').textContent).toContain("at least 10 characters");
    await reason("The input is a constant");
    await click("Save");
    expect(sent).toEqual([["/findings/f1", { status: "false_positive", reason: "The input is a constant" }]]);
    expect(decided).toBe(1);
  });

  it("should confirm, and undo a dismissal", async () => {
    await open();
    await click("Confirm issue");
    expect(sent[0][1]).toEqual({ status: "confirmed" });
    await act(async () => root.unmount());
    await open({ triage_status: "false_positive" });
    await click("Undo");
    expect(sent[1][1]).toEqual({ status: "open" });
  });

  it("should not claim two people when the requester is only known by a token", async () => {
    await open({ dismissal: { state: "pending", identity: "token" } });
    expect(container.textContent).toContain("a second token, not a second person");
    await act(async () => root.unmount());
    await open({ dismissal: { state: "pending", identity: "person" } });
    expect(container.textContent).not.toContain("second token");
  });

  it("should show why saving failed", async () => {
    global.mockPatch = () => Promise.reject(new Error("offline"));
    await open();
    await click("Confirm issue");
    expect(container.querySelector('[role="alert"]').textContent).toBe("offline");
    expect(decided).toBe(0);
  });

  it("should be hidden from people who can't change findings", async () => {
    await open({}, []);
    expect(container.textContent).toBe("");
  });

  const pending = { id: "dis_1", state: "pending", status: "false_positive", previous_status: "open", reason: "The input is a constant" };

  it("should say a dismissal is waiting, never that the finding is dismissed", async () => {
    await open({ triage_status: "false_positive", dismissal: pending });
    expect(container.textContent).toContain("Waiting for a second person. Still counts in the release gate.");
    expect(container.textContent).toContain("The input is a constant");
    expect(container.textContent).not.toContain("Marked as not an issue");
    expect(button("Undo")).toBeUndefined();
  });

  it("should withdraw a waiting dismissal by reopening the finding", async () => {
    await open({ triage_status: "false_positive", dismissal: pending });
    await click("Withdraw");
    expect(sent).toEqual([["/findings/f1", { status: "open" }]]);
    expect(decided).toBe(1);
  });

  it("should show the server's refusal as it is", async () => {
    global.mockPatch = () => Promise.reject({ response: { data: { detail: "A dismissal is waiting for review" } } });
    await open({ triage_status: "false_positive", dismissal: pending });
    await click("Withdraw");
    expect(container.querySelector('[role="alert"]').textContent).toBe("A dismissal is waiting for review");
  });

  it("should say why a dismissal was rejected and offer the normal choices again", async () => {
    await open({ triage_status: "open", dismissal: { ...pending, state: "rejected", decision_reason: "The input comes from the request" } });
    expect(container.textContent).toContain("Dismissal rejected: The input comes from the request");
    expect(button("Confirm issue")).toBeDefined();
    expect(button("Not an issue")).toBeDefined();
  });

  it("should treat an approved dismissal as dismissed", async () => {
    await open({ triage_status: "false_positive", dismissal: { ...pending, state: "approved" } });
    expect(container.textContent).toContain("Marked as not an issue.");
  });

  it("should tell people who cannot dismiss blocking findings that a second person may be needed", async () => {
    await open();
    expect(container.textContent).toContain("a second person may have to approve");
    await act(async () => root.unmount());
    await open({}, ["vuln:update", "vuln:dismiss_blocking"]);
    expect(container.textContent).not.toContain("second person");
  });

  it("should leave room for the review controls of a waiting dismissal", async () => {
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => root.render(
      <AuthContext.Provider value={{ permissions: ["vuln:update"] }}>
        <FindingDecision finding={{ id: "f1", dismissal: pending }} reviewActions={(f) => <span>review {f.dismissal.id}</span>} />
      </AuthContext.Provider>
    ));
    expect(container.textContent).toContain("review dis_1");
  });
});
