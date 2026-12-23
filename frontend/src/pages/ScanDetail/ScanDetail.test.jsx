import { act } from "react";
import { createRoot } from "react-dom/client";
import ScanDetail from "./index";

jest.mock("axios", () => ({
  __esModule: true,
  default: { get: (url) => global.mockGet(url), post: () => Promise.resolve({ data: {} }) },
}));
jest.mock("react-router-dom", () => ({ useNavigate: () => () => {}, useParams: () => ({ scanId: "s1" }) }), { virtual: true });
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
});
