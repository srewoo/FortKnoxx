import { MemoryRouter } from "react-router-dom";
import ReviewFindingsPanel from "@/components/ReviewFindingsPanel";
import { flush, mount } from "@/testing/mount";
import LeftOutLine from "./LeftOutLine";
import LeftOutTab from "./LeftOutTab";
import RemovedTable from "./RemovedTable";
import { describeStage, leftOutSummary, removedTotal } from "./stages";

jest.mock("axios", () => ({ __esModule: true, default: { get: (url, options) => global.mockGet(url, options), patch: () => Promise.resolve({ data: {} }) } }));

const row = (n, stage, extra = {}) => ({ finding_id: `f${n}`, seq: n, title: `Finding ${n}`, severity: "high", detected_by: "semgrep", file_path: "app/a.py", line_start: n, stage, reason: `reason ${n}`, ...extra });
const hidden = (rows, counts, total = rows.length) => ({ data: { data: rows, meta: { total, returned: rows.length, offset: 0, counts_by_stage: counts } } });

describe("left-out stages", () => {
  it("should print a stage it does not know as the server sent it", () => {
    expect(describeStage("quarantine")).toMatchObject({ label: "quarantine", held: false, known: false });
    expect(describeStage(null).label).toBe("Not recorded");
  });

  it("should not count held findings as removed", () => {
    expect(removedTotal({ dataflow: 2, model_review: 5, inline_comment: 1 })).toBe(3);
  });

  it("should say nothing was left out only for a finished code scan that recorded zero", () => {
    expect(leftOutSummary({ status: "completed", hidden_total: 0 }).nothing).toBe(true);
    expect(leftOutSummary({ status: "partial", hidden_total: 0 }).nothing).toBe(false);
    expect(leftOutSummary({ status: "completed", hidden_total: 0, scan_type: "dast" }).nothing).toBe(false);
    expect(leftOutSummary({ status: "completed", hidden_total: 0, review_count: 2 }).nothing).toBe(false);
    expect(leftOutSummary({ status: "completed", hidden_total: null })).toMatchObject({ recorded: false, nothing: false });
    expect(leftOutSummary({ status: "completed" }).recorded).toBe(false);
  });
});

describe("left-out views", () => {
  let view;
  let asked;
  const serve = (answer) => {
    asked = [];
    global.mockGet = (url) => {
      asked.push(url.split("/api")[1]);
      return typeof answer === "function" ? answer(url) : answer;
    };
  };
  afterEach(async () => {
    await view?.unmount();
    view = null;
  });

  it("should show the stage and the reason of every removed finding, and how many of the total are shown", async () => {
    serve(Promise.resolve(hidden([row(1, "dataflow"), row(2, "inline_comment"), row(3, "model_review")], { dataflow: 4, inline_comment: 1, model_review: 1 }, 6)));
    view = await mount(<RemovedTable scanId="s1" />);
    const rows = [...view.container.querySelectorAll('[data-testid="removed-row"]')];
    expect(rows).toHaveLength(2);
    expect(rows[0].textContent).toContain("Data-flow check: reason 1");
    expect(rows[1].textContent).toContain("Comment in the code: reason 2");
    expect(view.byTestId("removed-count").textContent).toContain("Showing 2 of 5 removed findings");
    expect(view.text()).not.toContain("Finding 3");
  });

  it("should mark findings hidden by an ignore file or a comment as hidden by the repository", async () => {
    serve(Promise.resolve(hidden([row(1, "ignore_rule"), row(2, "inline_comment"), row(3, "dataflow")], { ignore_rule: 1, inline_comment: 1, dataflow: 1 })));
    view = await mount(<RemovedTable scanId="s1" />);
    const marks = view.container.querySelectorAll('[data-testid="removed-by-repository"]');
    expect(marks).toHaveLength(2);
    expect(marks[0].textContent).toBe("Hidden by the scanned repository itself");
  });

  it("should render scanned code as text", async () => {
    serve(Promise.resolve(hidden([row(1, "dataflow", { code_snippet: "<img src=x onerror=alert(1)>", reason: "<b>x</b>" })], { dataflow: 1 })));
    view = await mount(<RemovedTable scanId="s1" />);
    expect(view.container.querySelector("img")).toBeNull();
    expect(view.container.querySelector("li b")).toBeNull();
    expect(view.container.querySelector("pre").textContent).toBe("<img src=x onerror=alert(1)>");
  });

  it("should ask the server for one stage and for the next page", async () => {
    serve((url) => Promise.resolve(url.includes("offset=100")
      ? { data: { data: [row(101, "dataflow")], meta: { total: 101, returned: 1, counts_by_stage: { dataflow: 101 } } } }
      : { data: { data: Array.from({ length: 100 }, (_, n) => row(n, "dataflow")), meta: { total: 101, returned: 100, counts_by_stage: { dataflow: 101 } } } }));
    view = await mount(<RemovedTable scanId="s1" />);
    expect(view.byTestId("removed-count").textContent).toContain("Showing 100 of 101");
    await view.click(view.byTestId("removed-more"));
    expect(asked.at(-1)).toBe("/vulnerabilities/s1/hidden?limit=100&offset=100");
    expect(view.byTestId("removed-count").textContent).toContain("Showing 101 of 101");
    expect(view.byTestId("removed-more")).toBeNull();
    await view.click(view.byTestId("removed-stage-dataflow"));
    expect(asked.at(-1)).toBe("/vulnerabilities/s1/hidden?limit=100&offset=0&stage=dataflow");
  });

  it("should not read a failed load as nothing removed", async () => {
    serve(Promise.reject(new Error("broken")));
    view = await mount(<RemovedTable scanId="s1" />);
    expect(view.byTestId("page-error").textContent).toContain("This does not mean that nothing was removed.");
    expect(view.byTestId("page-empty")).toBeNull();
    serve(Promise.resolve(hidden([], {})));
    await view.click(view.byTestId("page-retry"));
    expect(view.byTestId("page-empty").textContent).toContain("No removed findings are recorded");
  });

  it("should show a loading state before the first answer", async () => {
    serve(new Promise(() => {}));
    view = await mount(<RemovedTable scanId="s1" />);
    expect(view.byTestId("page-loading")).not.toBeNull();
  });

  it("should say the release gate still counts findings held by the AI review", async () => {
    serve(Promise.resolve({ data: [{ id: "v1", severity: "high", detected_by: "semgrep", title: "Held", file_path: "a.py", line_start: 3, review_reason: "name match" }] }));
    view = await mount(<ReviewFindingsPanel scanId="s1" />, { permissions: ["vuln:update"] });
    expect(view.text()).toContain("The release gate still counts findings that only the AI review held.");
    expect(view.text()).not.toContain("or reports");
    expect(view.byTestId("review-count").textContent).toBe("1 held for review");
    expect(view.text()).toContain("name match");
  });

  it("should tell an empty held list from one that failed to load", async () => {
    serve(Promise.resolve({ data: [] }));
    view = await mount(<ReviewFindingsPanel scanId="s1" />);
    expect(view.byTestId("page-empty").textContent).toContain("No findings are held for review");
    await view.unmount();
    serve(Promise.reject(new Error("broken")));
    view = await mount(<ReviewFindingsPanel scanId="s1" />);
    expect(view.byTestId("page-error").textContent).toContain("This does not mean that nothing is held.");
    expect(view.byTestId("page-empty")).toBeNull();
  });

  it("should read a missing total as not recorded, never as nothing left out", async () => {
    serve(Promise.resolve({ data: [] }));
    view = await mount(<LeftOutTab scan={{ status: "completed", hidden_total: null }} scanId="s1" />);
    expect(view.byTestId("left-out-summary").textContent).toContain("Not recorded for this scan");
    expect(view.text()).not.toContain("Nothing was left out");
    await view.unmount();
    view = await mount(<LeftOutTab scan={{ status: "completed", hidden_total: 0 }} scanId="s1" />);
    expect(view.byTestId("left-out-summary").textContent).toContain("Nothing was left out");
    await view.unmount();
    view = await mount(<LeftOutTab scan={{ status: "completed", hidden_total: 7 }} scanId="s1" />);
    expect(view.byTestId("left-out-summary").textContent).toContain("7 findings were held or removed");
  });

  it("should switch between held and removed findings", async () => {
    serve((url) => Promise.resolve(url.includes("/hidden") ? hidden([row(1, "dataflow")], { dataflow: 1 }) : { data: [] }));
    view = await mount(<LeftOutTab scan={{ status: "completed", hidden_total: 1 }} scanId="s1" />);
    expect(view.byTestId("review-findings")).not.toBeNull();
    await view.click(view.byTestId("left-out-removed"));
    await flush();
    expect(view.byTestId("removed-findings")).not.toBeNull();
    expect(view.byTestId("review-findings")).toBeNull();
  });

  it("should point from the findings list to what was left out", async () => {
    const line = (scan) => mount(<MemoryRouter><LeftOutLine scan={scan} /></MemoryRouter>);
    view = await line({ status: "completed", hidden_total: 3 });
    expect(view.byTestId("left-out-line").textContent).toContain("3 findings are held or removed and not in this list.");
    await view.unmount();
    view = await line({ status: "completed", hidden_total: 0 });
    expect(view.byTestId("left-out-line")).toBeNull();
    await view.unmount();
    view = await line({ status: "completed" });
    expect(view.byTestId("left-out-line").textContent).toContain("did not record");
  });
});
