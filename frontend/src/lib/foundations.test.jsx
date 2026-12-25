import { renderToStaticMarkup } from "react-dom/server";
import PageState, { EmptyState, ErrorState } from "@/components/states/PageState";
import RouteBoundary from "@/components/RouteBoundary";
import { flush, mount } from "@/testing/mount";
import { hasHealthCards, scanKind } from "./scanType";
import { describeStatus, liveTestSentence, shownCount } from "./status";
import useResource from "./useResource";

jest.mock("axios", () => ({ __esModule: true, default: { get: (url, options) => global.mockGet(url, options) } }));

describe("describeStatus", () => {
  it("should print a status it does not know as the server sent it", () => {
    expect(describeStatus("quarantined")).toMatchObject({ label: "quarantined", tone: "neutral", known: false });
    expect(describeStatus(undefined).label).toBe("Not recorded");
  });

  it("should not call an unfinished scan completed", () => {
    for (const status of ["partial", "cancelled", "timed_out", "failed"]) {
      expect(describeStatus(status).label).not.toMatch(/^completed$/i);
      expect(describeStatus(status).tone).not.toBe("good");
    }
  });
});

describe("liveTestSentence", () => {
  it("should say finished only for a completed test", () => {
    expect(liveTestSentence("completed")).toBe("The test has finished.");
    for (const status of ["partial", "cancelled", "timed_out", "failed", "something_new"]) {
      expect(liveTestSentence(status)).not.toContain("has finished");
    }
    expect(liveTestSentence("partial")).toContain("incomplete");
    expect(liveTestSentence("cancelled")).toContain("cancelled");
    expect(liveTestSentence("timed_out")).toContain("ran out of time");
    expect(liveTestSentence("something_new")).toContain("something_new");
  });
});

describe("shownCount", () => {
  it("should not turn a missing number into zero", () => {
    expect(shownCount(0)).toBe(0);
    expect(shownCount(null)).toBe("Not recorded");
    expect(shownCount(undefined)).toBe("Not recorded");
  });
});

describe("scanKind", () => {
  it("should sort scans into families and give health cards to code scans only", () => {
    expect(scanKind({})).toBe("code");
    expect(scanKind({ scan_type: "pull_request" })).toBe("pull_request");
    expect(["dast", "api_schemathesis", "recon_nuclei"].map((scan_type) => scanKind({ scan_type }))).toEqual(["live", "live", "live"]);
    expect(scanKind({ scan_type: "pentest" })).toBe("agent");
    expect(scanKind({ scan_type: "new_thing" })).toBe("other");
    expect(hasHealthCards({})).toBe(true);
    expect(hasHealthCards({ scan_type: "dast" })).toBe(false);
    expect(hasHealthCards({ scan_type: "new_thing" })).toBe(false);
  });
});

describe("PageState", () => {
  const view = (resource, extra = {}) => renderToStaticMarkup(
    <PageState resource={{ reload: () => {}, stale: false, ...resource }} what="The gate" notClean="This is not a pass." {...extra}>
      {(data) => <p>rows: {data.length}</p>}
    </PageState>
  );

  it("should show a skeleton while loading and no result", () => {
    const html = view({ data: null, error: "", loading: true });
    expect(html).toContain('data-testid="page-loading"');
    expect(html).not.toContain("rows:");
  });

  it("should say a failed load is not a clean result", () => {
    const html = view({ data: null, error: "Network Error", loading: false });
    expect(html).toContain("The gate could not be loaded");
    expect(html).toContain("This is not a pass.");
    expect(html).toContain("Try again");
    expect(html).not.toContain("rows:");
  });

  it("should keep earlier data on screen and mark it out of date when a reload fails", () => {
    const html = view({ data: [1, 2], error: "Network Error", loading: false, stale: true });
    expect(html).toContain("rows: 2");
    expect(html).toContain("may be out of date");
  });

  it("should show the empty explanation only for loaded, empty data", () => {
    const empty = <EmptyState title="Nothing waiting">No dismissal is waiting for review.</EmptyState>;
    expect(view({ data: [], error: "", loading: false }, { empty, isEmpty: (d) => d.length === 0 })).toContain("Nothing waiting");
    expect(view({ data: [1], error: "", loading: false }, { empty, isEmpty: (d) => d.length === 0 })).toContain("rows: 1");
  });

  it("should default to saying a failure is not a clean result", () => {
    expect(renderToStaticMarkup(<ErrorState error="boom" />)).toContain("This is not a clean result.");
  });
});

describe("useResource", () => {
  function Probe({ url, options }) {
    const { data, error, loading, reload, stale } = useResource(url, options);
    return (
      <div>
        <span data-testid="out">{JSON.stringify({ data, error, loading, stale })}</span>
        <button type="button" onClick={reload}>again</button>
      </div>
    );
  }
  const read = (page) => JSON.parse(page.byTestId("out").textContent);
  let page;
  afterEach(() => page.unmount());

  it("should load, then keep the data and say so when a reload fails", async () => {
    global.mockGet = () => Promise.resolve({ data: { n: 1 } });
    page = await mount(<Probe url="/x" />);
    expect(read(page)).toEqual({ data: { n: 1 }, error: "", loading: false, stale: false });
    global.mockGet = () => Promise.reject(new Error("offline"));
    await page.click("again");
    expect(read(page)).toEqual({ data: { n: 1 }, error: "offline", loading: false, stale: true });
  });

  it("should report an error and no data when the first load fails", async () => {
    global.mockGet = () => Promise.reject(new Error("offline"));
    page = await mount(<Probe url="/x" />);
    expect(read(page)).toEqual({ data: null, error: "offline", loading: false, stale: false });
  });

  it("should load nothing without a URL", async () => {
    let calls = 0;
    global.mockGet = () => { calls += 1; return Promise.resolve({ data: 1 }); };
    page = await mount(<Probe url={null} />);
    expect(calls).toBe(0);
    expect(read(page).loading).toBe(false);
  });

  it("should poll while asked to and abort on unmount", async () => {
    const signals = [];
    let calls = 0;
    global.mockGet = (_url, { signal }) => { signals.push(signal); calls += 1; return Promise.resolve({ data: { status: calls < 3 ? "running" : "completed" } }); };
    page = await mount(<Probe url="/x" options={{ pollMs: 1, poll: (d) => d?.status === "running" }} />);
    await flush(12);
    expect(calls).toBe(3);
    await page.unmount();
    expect(signals[signals.length - 1].aborted).toBe(true);
    page = await mount(<div />);
  });
});

describe("RouteBoundary", () => {
  it("should replace a crashed page with a message that it is not a result", async () => {
    jest.spyOn(console, "error").mockImplementation(() => {});
    const Broken = () => { throw new Error("render failed"); };
    const page = await mount(<RouteBoundary><Broken /></RouteBoundary>);
    expect(page.byTestId("page-error").textContent).toContain("Nothing on this page can be read as a result.");
    expect(page.byTestId("page-error").textContent).toContain("render failed");
    await page.unmount();
    jest.restoreAllMocks();
  });
});
