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
});
