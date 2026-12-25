import { act } from "react";
import { createRoot } from "react-dom/client";
import ScanDetail from "./index";

jest.mock("axios", () => ({
  __esModule: true,
  default: { get: (url) => global.mockGet(url), post: () => Promise.resolve({ data: {} }) },
}));
jest.mock("react-router-dom", () => ({
  Link: ({ children, to }) => <a href={to}>{children}</a>,
  useNavigate: () => () => {},
  useParams: () => ({ scanId: "s1" }),
  useSearchParams: () => [new URLSearchParams(global.mockSearch ?? ""), () => {}],
}), { virtual: true });
jest.mock("@/components/ReviewFindingsPanel", () => () => null);

global.IS_REACT_ACT_ENVIRONMENT = true;

describe("ScanDetail", () => {
  let container;
  let root;
  let failing;
  const find = (id) => container.querySelector(`[data-testid="${id}"]`);
  const open = async (...parts) => {
    failing = parts;
    global.mockGet = (url) => {
      if (failing.some((part) => url.includes(part))) return Promise.reject(new Error("broken"));
      return Promise.resolve({ data: url.includes("/scans/detail/") ? { id: "s1", vulnerabilities_count: 30 } : [] });
    };
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => root.render(<ScanDetail />));
  };
  beforeEach(() => jest.spyOn(console, "error").mockImplementation(() => {}));
  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
    jest.restoreAllMocks();
  });

  it("should not show zero issues when the vulnerabilities cannot be loaded", async () => {
    await open("/vulnerabilities/");
    expect(find("scan-total-issues")).toBeNull();
    expect(find("scan-load-problem").textContent).toContain("does not mean that no issues were found");
    failing = [];
    await act(async () => find("retry-load-btn").click());
    expect(find("scan-load-problem")).toBeNull();
    expect(find("scan-total-issues").textContent).toBe("30");
  });

  it("should show the release gate as the server sent it, and no pass when it sent none", async () => {
    await open();
    await act(async () => { await new Promise((resolve) => setTimeout(resolve, 0)); });
    expect(find("gate-verdict")).not.toBeNull();
    expect(find("gate-headline").textContent).toBe("Not recorded");
    expect(find("gate-verdict").textContent).not.toMatch(/passed/i);
  });

  it("should keep the results and name the part that is missing", async () => {
    await open("/quality/");
    expect(find("scan-total-issues").textContent).toBe("30");
    expect(find("scan-load-problem").textContent).toContain("Could not load quality issues");
  });

  it("should say how many issues a saved filter hides, and clear it", async () => {
    localStorage.setItem("filterType", "quality");
    await open();
    global.mockGet = (url) => Promise.resolve({
      data: url.includes("/vulnerabilities/") ? [{ id: "v1", title: "Leak", severity: "high" }] : url.includes("/scans/") ? {} : [],
    });
    await act(async () => root.render(<ScanDetail key="again" />));
    expect(find("issues-title").textContent).toContain("Issues (0 of 1)");
    expect(find("no-issues").textContent).toBe("No issues match these filters.");
    await act(async () => find("clear-filters-btn").click());
    expect(find("issues-title").textContent).toBe("All Issues (1)");
    expect(find("vuln-item-v1")).not.toBeNull();
    localStorage.clear();
  });

  const openScan = async (scan) => {
    global.mockGet = (url) => Promise.resolve({ data: url.includes("/scans/detail/s1/coverage") ? {} : url.includes("/scans/detail/") ? scan : [] });
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => root.render(<ScanDetail />));
  };

  it("should show no health or quality cards for a live test, and missing counts as not recorded", async () => {
    await openScan({ id: "s1", scan_type: "dast", status: "completed", vulnerabilities_count: 2, critical_count: null, high_count: 1, medium_count: null, low_count: null, security_score: null });
    expect(find("scan-summary-live")).not.toBeNull();
    expect(find("scan-security-score")).toBeNull();
    expect(find("scan-quality-score")).toBeNull();
    expect(container.textContent).not.toContain("Code Quality");
    expect(find("scan-total-issues").textContent).toBe("2");
    expect(find("scan-critical").textContent).toBe("Not recorded");
    expect(find("scan-high").textContent).toBe("1");
    expect(find("scan-medium").textContent).toBe("Not recorded");
  });

  it("should keep a real zero as zero for a code scan", async () => {
    await openScan({ id: "s1", status: "completed", vulnerabilities_count: 0, critical_count: 0, high_count: 0, medium_count: 0, low_count: 0, security_score: 100 });
    expect(find("scan-critical").textContent).toBe("0");
    expect(find("scan-security-score").textContent).toBe("100");
    // The score is a number on a scale; pass or fail is the gate's word alone.
    expect(document.body.textContent).not.toMatch(/✓ Good|⚠ Fair|✗ Poor/);
    expect([...find("scan-tabs").querySelectorAll("button")].map((b) => b.textContent)).toEqual(expect.arrayContaining(["Findings", "Left out"]));
  });
});
