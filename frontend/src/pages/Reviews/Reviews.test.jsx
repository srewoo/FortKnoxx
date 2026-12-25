import { mount } from "@/testing/mount";
import Reviews from "./index";

jest.mock("axios", () => ({
  __esModule: true,
  default: { get: (url) => global.mockGet(url), post: () => Promise.resolve({ data: {} }), patch: () => Promise.resolve({ data: {} }) },
}));

const finding = (n) => ({
  id: `f${n}`,
  title: `Finding ${n}`,
  severity: "high",
  file_path: "app/a.py",
  line_start: n,
  description: "<i>described</i>",
  code_snippet: "eval(x)",
  triage_status: "false_positive",
  dismissal: { id: `r${n}`, state: "pending", status: "false_positive", requested_at: "2026-12-01T10:00:00Z", reason: "constant input" },
});
const queue = (rows, meta = {}) => Promise.resolve({ data: { data: rows, meta: { mode: "blocking", total: rows.length, ...meta } } });

describe("Reviews", () => {
  let view;
  const open = (permissions = ["vuln:update", "vuln:dismiss_blocking"]) => mount(<Reviews />, { permissions });
  afterEach(async () => {
    await view?.unmount();
    view = null;
  });

  it("should show a loading state before the first answer", async () => {
    global.mockGet = () => new Promise(() => {});
    view = await open();
    expect(view.byTestId("page-loading")).not.toBeNull();
  });

  it("should not read a failed load as an empty queue", async () => {
    global.mockGet = () => Promise.reject(new Error("broken"));
    view = await open();
    expect(view.byTestId("page-error").textContent).toContain("This does not mean that nothing is waiting.");
    expect(view.byTestId("page-empty")).toBeNull();
  });

  it("should say when nothing is waiting", async () => {
    global.mockGet = () => queue([]);
    view = await open();
    expect(view.byTestId("page-empty").textContent).toContain("No dismissal is waiting for review");
  });

  it("should list requests with how many of the total are shown", async () => {
    global.mockGet = () => queue([finding(1), finding(2)], { total: 9 });
    view = await open();
    expect(view.byTestId("reviews-count").textContent).toContain("Showing 2 of 9 requests, oldest first.");
    expect(view.byTestId("review-row-f1").textContent).toContain("to mark it as not an issue");
    expect(view.button("Show more")).toBeDefined();
  });

  it("should open a row to the finding and the decision", async () => {
    global.mockGet = () => queue([finding(1)]);
    view = await open();
    expect(view.text()).not.toContain("Waiting for a second person");
    await view.click(view.byTestId("review-row-f1").querySelector("button"));
    expect(view.text()).toContain("Waiting for a second person. Still counts in the release gate.");
    expect(view.text()).toContain("Reason given: constant input");
    expect(view.container.querySelector("pre").textContent).toBe("eval(x)");
    expect(view.container.querySelector("li i")).toBeNull();
    expect(view.button("Approve dismissal")).toBeDefined();
  });

  it("should say when second-person review is switched off", async () => {
    global.mockGet = () => queue([], { mode: "off" });
    view = await open();
    expect(view.byTestId("reviews-off").textContent).toContain("Second-person review is switched off on this server");
  });
});
