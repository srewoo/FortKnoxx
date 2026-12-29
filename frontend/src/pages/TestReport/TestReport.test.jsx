import { mount } from "@/testing/mount";
import TestReport from "./index";

jest.mock("react-router-dom", () => ({
  useParams: () => ({ scanId: "scan-1" }),
  Link: ({ to, children }) => <a href={to}>{children}</a>,
}));
jest.mock("axios", () => ({
  __esModule: true,
  default: { get: (url, config) => global.mockGet(url, config), post: (url, body) => global.mockPost(url, body) },
}));

const SCAN = { id: "scan-1", repo_id: "repo-1", status: "completed" };
const row = (version, more = {}) => ({ id: `rep-${version}`, scan_id: "scan-1", version, status: "draft", created_at: "2026-12-25T10:00:00Z", reviewer_name: null, stale: false, ...more });
const DOCUMENT = {
  summary: { incomplete: true },
  findings: [
    { finding_id: "f1", ref: "F-001", severity: "high", title: "<b>Bob reads Alice's order</b>" },
    { finding_id: "f2", ref: "F-002", severity: "low", title: "Header missing" },
  ],
};
const refused = (status, detail) => Promise.reject({ response: { status, data: { detail } }, message: "refused" });
const serve = (rows, extra = {}) => (url) => {
  if (url.includes("/scans/detail/")) return Promise.resolve({ data: SCAN });
  if (url.includes("format=html")) return Promise.resolve({ data: "<html><body><script>alert(1)</script>report</body></html>" });
  if (url.includes("format=json")) return Promise.resolve({ data: { document: DOCUMENT } });
  if (url.includes("/test-reports")) return extra.list ? extra.list() : Promise.resolve({ data: { data: rows, meta: { total: rows.length } } });
  return Promise.reject(new Error(`unexpected ${url}`));
};

describe("TestReport", () => {
  let view;
  const open = (permissions = ["report:view", "report:generate", "report:sign"]) => mount(<TestReport />, { permissions });
  beforeEach(() => {
    global.mockPost = () => Promise.resolve({ data: {} });
  });
  afterEach(async () => {
    await view?.unmount();
    view = null;
  });

  it("should show a loading state before the scan answers", async () => {
    global.mockGet = () => new Promise(() => {});
    view = await open();
    expect(view.byTestId("page-loading")).not.toBeNull();
  });

  it("should not read a failed list as no report", async () => {
    global.mockGet = serve([], { list: () => refused(404, "experimental feature 'test_report' is not enabled") });
    view = await open();
    expect(view.byTestId("page-error").textContent).toContain("This does not mean that no report exists.");
    expect(view.byTestId("page-empty")).toBeNull();
  });

  it("should say when no report was made and never call the scan secure", async () => {
    global.mockGet = serve([]);
    view = await open();
    expect(view.byTestId("page-empty").textContent).toContain("No report has been made for this scan");
    expect(view.text()).toContain("It is not a penetration test");
    expect(view.text()).not.toMatch(/passed/i);
  });

  it("should list versions with their state and how many are shown", async () => {
    global.mockGet = serve([row(2, { status: "signed", reviewer_name: "Dana" }), row(1, { status: "superseded" })]);
    view = await open();
    expect(view.byTestId("report-count").textContent).toContain("Showing 2 of 2");
    expect(view.byTestId("report-row-2").textContent).toContain("Signed");
    expect(view.byTestId("report-row-2").textContent).toContain("Dana");
  });

  it("should print a state it does not know as it was sent", async () => {
    global.mockGet = serve([row(1, { status: "embargoed" })]);
    view = await open();
    expect(view.byTestId("report-row-1").textContent).toContain("embargoed");
  });

  it("should not offer signing for a draft that is out of date", async () => {
    global.mockGet = serve([row(1, { stale: true })]);
    view = await open();
    expect(view.byTestId("report-stale-1")).not.toBeNull();
    expect(view.button("Review and sign")).toBeUndefined();
  });

  it("should hide generate and sign from a caller without the permissions", async () => {
    global.mockGet = serve([row(1)]);
    view = await open(["report:view"]);
    expect(view.byTestId("report-generate")).toBeNull();
    expect(view.button("Review and sign")).toBeUndefined();
  });

  it("should show what blocks signing after a draft is made", async () => {
    global.mockGet = serve([row(1)]);
    global.mockPost = () => Promise.resolve({ data: { version: 1, sign_blockers: ["The engagement was not recorded"], warnings: ["Network layer was not tested."] } });
    view = await open();
    await view.click(view.byTestId("report-generate"));
    expect(view.byTestId("report-made").textContent).toContain("The engagement was not recorded");
    expect(view.byTestId("report-made").textContent).toContain("Network layer was not tested.");
  });

  it("should show the server's refusal when a draft cannot be made", async () => {
    global.mockGet = serve([]);
    global.mockPost = () => refused(409, "The scan has not ended (status: running). A report needs a finished scan.");
    view = await open();
    await view.click(view.byTestId("report-generate"));
    expect(view.byTestId("report-problems").textContent).toContain("A report needs a finished scan.");
  });

  it("should preview the report in a frame that can run nothing", async () => {
    global.mockGet = serve([row(1)]);
    view = await open();
    await view.click("Preview");
    const frame = view.container.querySelector("iframe");
    expect(frame.getAttribute("sandbox")).toBe("");
    expect(frame.getAttribute("srcdoc")).toContain("report");
    expect(view.container.querySelector("script")).toBeNull();
  });

  it("should offer the PDF of every version and show why one could not be made", async () => {
    const asked = [];
    const list = serve([row(1)]);
    global.mockGet = (url, config) => {
      if (!url.includes("format=pdf")) return list(url);
      asked.push([url, config]);
      const body = JSON.stringify({ detail: "PDF renderer unavailable: the Pango libraries are not installed" });
      return Promise.reject({ response: { status: 503, data: { text: () => Promise.resolve(body) } }, message: "refused" });
    };
    view = await open();
    await view.click("PDF");
    expect(asked[0][0]).toContain("/test-reports/rep-1?format=pdf");
    expect(asked[0][1].responseType).toBe("blob");
    expect(view.byTestId("report-problems").textContent).toContain("Pango libraries are not installed");
  });

  it("should say so when a report was signed without a PDF", async () => {
    global.mockGet = serve([row(1)]);
    global.mockPost = () => Promise.resolve({ data: { id: "rep-2", version: 2, status: "signed", pdf_sha256: null, pdf_unavailable: "The PDF took longer than 120 seconds to make and was stopped." } });
    view = await open();
    await view.click("Review and sign");
    const form = view.byTestId("report-sign-form");
    for (const key of ["reviewer_name", "title", "organisation"]) await view.type(form.querySelector(`#sign-${key}`), "Dana Reviewer");
    await view.click("Sign this report");
    const note = view.byTestId("report-signed-without-pdf");
    expect(note.textContent).toContain("Version 2 is signed");
    expect(note.textContent).toContain("longer than 120 seconds");
  });

  it("should ask for every critical and high finding, and list each reason when signing is refused", async () => {
    global.mockGet = serve([row(1)]);
    const sent = [];
    global.mockPost = (url, body) => {
      sent.push(body);
      return refused(409, ["Every critical and high finding must be marked as reviewed; missing: F-001.", "The run is incomplete."]);
    };
    view = await open();
    await view.click("Review and sign");
    const form = view.byTestId("report-sign-form");
    expect(view.byTestId("report-sign-findings").textContent).toContain("F-001");
    expect(view.byTestId("report-sign-findings").textContent).not.toContain("F-002");
    expect(form.querySelector("b")).toBeNull();
    expect(view.byTestId("report-sign-incomplete")).not.toBeNull();
    for (const key of ["reviewer_name", "title", "organisation"]) await view.type(form.querySelector(`#sign-${key}`), "Dana Reviewer");
    await view.click("Sign this report");
    expect(sent[0].reviewed_finding_ids).toEqual([]);
    expect(sent[0].accepted_incomplete).toBe(false);
    const problems = view.byTestId("report-sign-problems");
    expect(problems.querySelectorAll("li")).toHaveLength(2);
    expect(problems.textContent).toContain("The run is incomplete.");
  });
});
