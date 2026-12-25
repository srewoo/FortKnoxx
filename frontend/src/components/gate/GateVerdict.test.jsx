import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";
import { mount } from "@/testing/mount";
import GateVerdict, { GateView } from "./GateVerdict";
import { gateHeadline } from "./gateText";

jest.mock("axios", () => ({ __esModule: true, default: { get: (url, options) => global.mockGet(url, options) } }));

const CODE = { id: "s1", status: "completed" };
const LIVE = { id: "s2", status: "completed", scan_type: "dast" };
const idle = { error: "", loading: false, reload: () => {} };
const view = (props) => renderToStaticMarkup(<MemoryRouter><GateView resource={idle} {...props} /></MemoryRouter>);
const text = (html) => html.replace(/<[^>]+>/g, " ");
const POLICY = { fail_on_severities: ["critical", "high"] };

describe("GateView", () => {
  it("should not say Passed while the gate is loading", () => {
    const html = view({ gate: null, resource: { ...idle, loading: true }, scan: CODE });
    expect(html).toContain("Reading the release gate");
    expect(text(html)).not.toMatch(/passed/i);
  });

  it("should say a failed read is not a pass", () => {
    const html = text(view({ gate: null, resource: { ...idle, error: "Network Error" }, scan: CODE }));
    expect(html).toContain("The gate could not be read. This is not a pass.");
    expect(html).toContain("Network Error");
    expect(html).not.toMatch(/\bPassed\b/);
  });

  it("should say Not scanned without a scan", () => {
    const html = text(view({ gate: null, scan: null }));
    expect(html).toContain("Not scanned");
    expect(html).not.toMatch(/\bPassed\b/);
  });

  it("should say Passed for a code scan the server passed, and count the exempt findings", () => {
    const html = text(view({ gate: { outcome: "passed", passed: true, exempted_count: 2, policy: POLICY, evaluated_at: "2026-12-25T10:00:00Z" }, scan: CODE }));
    expect(html).toContain("Passed");
    expect(html).toContain("2 findings are exempt");
    expect(html).toContain("Fails on critical, high.");
  });

  it("should never show the bare word Passed on a live or agent test", () => {
    for (const scan_type of ["dast", "api_schemathesis", "recon_nuclei", "pentest"]) {
      const html = view({ gate: { outcome: "passed", passed: true, policy: POLICY }, scan: { ...LIVE, scan_type } });
      expect(text(html)).toContain("No blocking findings from the checks that ran");
      expect(text(html)).not.toMatch(/\bPassed\b/);
      expect(html).toContain('href="/scan/s2?tab=run"');
    }
    // A server from before `outcome` existed is held to the same rule.
    expect(text(view({ gate: { passed: true }, scan: LIVE }))).not.toMatch(/\bPassed\b/);
  });

  it("should show the reasons and the first five breaches of a failed gate", () => {
    const breaches = Array.from({ length: 7 }, (_, n) => ({ id: `f${n}`, title: `Finding ${n}`, severity: "high", file_path: "a.py", line_start: n + 1, dismissal_pending: n === 0 }));
    const html = text(view({ gate: { outcome: "failed", passed: false, reasons: ["12 finding(s) breach policy"], breach_count: 12, breaches, policy: POLICY }, scan: CODE }));
    expect(html).toContain("Failed");
    expect(html).toContain("12 finding(s) breach policy");
    expect(html).toContain("5 of 12");
    expect(html).toContain("Finding 4");
    expect(html).not.toContain("Finding 5");
    expect(html).toContain("Dismissal waiting for review");
  });

  it("should say undecided is not a pass", () => {
    const html = text(view({ gate: { outcome: "undecided", passed: false, reasons: ["Scan status is partial (trivy:timeout)"] }, scan: CODE }));
    expect(html).toContain("Not passed: could not be decided");
    expect(html).toContain("trivy:timeout");
  });

  it("should fall back to passed / not passed for a server without outcome", () => {
    expect(gateHeadline({ passed: true }, CODE).label).toBe("Passed");
    expect(gateHeadline({ passed: false }, CODE).label).toBe("Not passed");
  });

  it("should print an outcome it does not know as sent, and not record a missing one as a pass", () => {
    expect(gateHeadline({ outcome: "waived" }, CODE).label).toBe("waived");
    expect(gateHeadline({}, CODE).label).toBe("Not recorded");
    expect(text(view({ gate: {}, scan: CODE }))).toContain("The severities it fails on were not recorded.");
  });

  it("should say what counts in a pull request scan", () => {
    const html = text(view({ gate: { outcome: "passed", passed: true, policy: POLICY }, scan: { id: "s3", scan_type: "pull_request" } }));
    expect(html).toContain("Only problems new in this pull request count.");
  });

  it("should render finding text as text", () => {
    const html = view({ gate: { outcome: "failed", breaches: [{ id: "x", title: "<img src=x onerror=alert(1)>", severity: "high" }], breach_count: 1 }, scan: CODE });
    expect(html).not.toContain("<img");
  });
});

describe("GateVerdict", () => {
  let page;
  afterEach(async () => page?.unmount());

  it("should read the gate of the scan from the server", async () => {
    const asked = [];
    global.mockGet = (url) => {
      asked.push(url);
      return Promise.resolve({ data: { outcome: "failed", passed: false, reasons: ["1 finding(s) breach policy"], breach_count: 1, breaches: [] } });
    };
    page = await mount(<MemoryRouter><GateVerdict scan={CODE} /></MemoryRouter>);
    expect(asked).toEqual([expect.stringContaining("/scans/detail/s1/gate")]);
    expect(page.byTestId("gate-headline").textContent).toBe("Failed");
  });

  it("should ask nothing and say Not scanned when there is no scan", async () => {
    global.mockGet = () => { throw new Error("must not be called"); };
    page = await mount(<MemoryRouter><GateVerdict scan={null} /></MemoryRouter>);
    expect(page.text()).toContain("Not scanned");
  });

  it("should offer a retry that asks again after a failed read", async () => {
    let calls = 0;
    global.mockGet = () => {
      calls += 1;
      return calls === 1 ? Promise.reject(new Error("offline")) : Promise.resolve({ data: { outcome: "passed", passed: true } });
    };
    page = await mount(<MemoryRouter><GateVerdict scan={CODE} /></MemoryRouter>);
    expect(page.text()).toContain("This is not a pass.");
    await page.click(page.byTestId("gate-retry"));
    expect(page.byTestId("gate-headline").textContent).toBe("Passed");
  });
});

describe("GateView link to what ran", () => {
  const gate = { outcome: "passed", passed: true, policy: POLICY };
  it("should link a code scan's gate to what ran, on the scan page too", () => {
    const html = view({ gate, scan: CODE });
    expect(html).toContain('href="/scan/s1#what-ran"');
    expect(html).toContain("gate-what-ran-link");
  });

  it("should send a live test to its Run tab instead", () => {
    const html = view({ gate, scan: LIVE });
    expect(html).toContain('href="/scan/s2?tab=run"');
    expect(html).not.toContain("#what-ran");
  });
});
