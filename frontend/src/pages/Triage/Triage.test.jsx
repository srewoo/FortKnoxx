import { MemoryRouter, Route, Routes } from "react-router-dom";
import { mount } from "@/testing/mount";
import Triage from "./index";

jest.mock("axios", () => ({ __esModule: true, default: { get: (url, options) => global.mockGet(url, options) } }));

const answers = (table) => (url) => {
  const key = Object.keys(table).find((part) => url.includes(part));
  if (!key) return Promise.reject(new Error(`unexpected ${url}`));
  const value = table[key];
  return value instanceof Error ? Promise.reject(value) : Promise.resolve({ data: value });
};

const open = () => mount(
  <MemoryRouter initialEntries={["/repository/r1/triage"]}>
    <Routes><Route path="/repository/:repoId/triage" element={<Triage />} /></Routes>
  </MemoryRouter>,
);

describe("Triage", () => {
  let page;
  afterEach(async () => page?.unmount());

  it("should not say PASSED when the repository has no data", async () => {
    global.mockGet = answers({ "/scans/r1": [], "/trends/top-risk": [], "/trends/findings": { series: [] } });
    page = await open();
    expect(page.text()).not.toMatch(/passed/i);
    expect(page.text()).toContain("Not scanned");
    expect(page.byTestId("top-risk-empty")).not.toBeNull();
    expect(page.byTestId("trend-empty")).not.toBeNull();
    expect(page.byTestId("open-latest-scan")).toBeNull();
  });

  it("should not say PASSED or Not scanned when the scan list cannot be read", async () => {
    global.mockGet = answers({ "/scans/r1": new Error("offline"), "/trends/top-risk": [], "/trends/findings": { series: [] } });
    page = await open();
    expect(page.text()).not.toMatch(/passed/i);
    expect(page.text()).not.toContain("Not scanned");
    expect(page.text()).toContain("This is not a pass.");
  });

  it("should show the server's gate for the latest code scan and never compute one", async () => {
    const asked = [];
    const respond = answers({
      "/gate": { outcome: "failed", passed: false, reasons: ["2 finding(s) breach policy"], breach_count: 2, breaches: [] },
      "/scans/r1": [{ id: "new", status: "completed", started_at: "2026-12-24T10:00:00Z" }, { id: "old", status: "completed" }],
      // Nothing here is critical or high: a browser-made gate would have passed.
      "/trends/top-risk": [{ id: "f1", title: "Weak hash", severity: "low", risk_score: 12.4, file_path: "a.py", line_start: 3, scan_id: "new" }],
      "/trends/findings": { series: [{ day: "2026-12-24", introduced_count: 4 }] },
    });
    global.mockGet = (url) => { asked.push(url); return respond(url); };
    page = await open();
    expect(asked.filter((url) => url.includes("/gate"))).toEqual([expect.stringContaining("/scans/detail/new/gate")]);
    expect(page.byTestId("gate-headline").textContent).toBe("Failed");
    expect(page.byTestId("gate-scan-label").textContent).toContain("Latest code scan");
    expect(page.byTestId("open-latest-scan").querySelector("a, [href]") ?? page.byTestId("open-latest-scan")).toBeTruthy();
    expect(page.byTestId("top-risk-caption").textContent).toContain("Across all scans");
    expect(page.byTestId("top-risk-caption").textContent).toContain("Showing all 1.");
    expect(page.text()).toContain("12");
    expect(page.byTestId("trend-chart")).not.toBeNull();
  });

  it("should show the last finished scan's gate while a newer scan runs", async () => {
    const asked = [];
    const respond = answers({
      "/gate": { outcome: "passed", passed: true, reasons: [] },
      "/scans/r1": [{ id: "now", status: "running" }, { id: "done", status: "completed", started_at: "2026-12-24T10:00:00Z" }],
      "/trends/top-risk": [],
      "/trends/findings": { series: [] },
    });
    global.mockGet = (url) => { asked.push(url); return respond(url); };
    page = await open();
    expect(asked.filter((url) => url.includes("/gate"))).toEqual([expect.stringContaining("/scans/detail/done/gate")]);
    expect(page.byTestId("gate-newer-running").textContent).toBe("A newer scan is running.");
    expect(page.byTestId("gate-scan-label").textContent).toContain("Latest finished code scan");
    expect(page.text()).not.toContain("could not be decided");
  });

  it("should say a failed top-risk load is not an empty list", async () => {
    global.mockGet = answers({ "/scans/r1": [], "/trends/top-risk": new Error("boom"), "/trends/findings": { series: [] } });
    page = await open();
    expect(page.byTestId("top-risk-empty")).toBeNull();
    expect(page.text()).toContain("This does not mean there are no risky findings.");
  });

  it("should say when the top-risk list is capped", async () => {
    const many = Array.from({ length: 20 }, (_, n) => ({ id: `f${n}`, title: `F${n}`, severity: "high", risk_score: 90 - n }));
    global.mockGet = answers({ "/scans/r1": [], "/trends/top-risk": many, "/trends/findings": { series: [] } });
    page = await open();
    expect(page.byTestId("top-risk-caption").textContent).toContain("Showing the first 20; there may be more.");
  });

  it("should ask for the chosen period", async () => {
    const asked = [];
    const respond = answers({ "/scans/r1": [], "/trends/top-risk": [], "/trends/findings": { series: [] } });
    global.mockGet = (url) => { asked.push(url); return respond(url); };
    page = await open();
    const select = page.byTestId("trend-period");
    const { act } = require("react");
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value").set.call(select, "90");
      select.dispatchEvent(new Event("change", { bubbles: true }));
    });
    await act(async () => { await new Promise((resolve) => setTimeout(resolve, 0)); });
    expect(asked.some((url) => url.includes("days=90"))).toBe(true);
  });
});
