import { downloadError, serverFileName } from "@/lib/download";
import { mount } from "@/testing/mount";
import ExportMenu, { runExport } from "./ExportMenu";
import { EXPORT_CHOICES, exportChoices } from "./exportChoices";
import SendToDefectDojo, { destinationSentence } from "./SendToDefectDojo";

jest.mock("axios", () => ({
  __esModule: true,
  default: { get: (url, options) => global.mockGet(url, options), post: (url, body) => global.mockPost(url, body) },
}));

const SCAN = { id: "s1", repo_id: "r1", status: "completed" };
const refusal = (detail, status = 409) => Object.assign(new Error(`Request failed with status code ${status}`), {
  response: { status, data: { text: () => Promise.resolve(JSON.stringify({ detail })) } },
});

describe("exportChoices", () => {
  it("should offer only what the caller may use", () => {
    const ids = (permissions) => exportChoices(SCAN, (p) => permissions.includes(p)).map((choice) => choice.id);
    expect(ids([])).toEqual([]);
    expect(ids(["report:view"])).toEqual(["sarif", "vex", "html", "sbom"]);
    expect(ids(["report:view", "report:export"])).toEqual(["sarif", "vex", "html", "sbom", "evidence"]);
  });

  it("should leave out repository exports when the scan names no repository", () => {
    expect(exportChoices({ id: "s1" }, () => true).map((choice) => choice.id)).toEqual(["sarif", "vex", "html"]);
    expect(exportChoices(null, () => true)).toEqual([]);
  });

  it("should ask the routes the server has", () => {
    const urls = Object.fromEntries(EXPORT_CHOICES.map((choice) => [choice.id, choice.url(SCAN)]));
    expect(urls.sarif).toMatch(/\/api\/scans\/detail\/s1\/sarif$/);
    expect(urls.vex).toMatch(/\/api\/scans\/detail\/s1\/vex$/);
    expect(urls.html).toMatch(/\/api\/reports\/s1\/html$/);
    expect(urls.sbom).toMatch(/\/api\/sbom\/r1\/cyclonedx$/);
    expect(urls.evidence).toMatch(/\/api\/reports\/evidence-pack$/);
    expect(EXPORT_CHOICES.find((choice) => choice.id === "evidence").params(SCAN)).toEqual({ repo_id: "r1", scan_id: "s1" });
  });
});

describe("download", () => {
  it("should keep the file name the server chose, without any path", () => {
    expect(serverFileName({ "content-disposition": 'attachment; filename="fortknoxx-evidence-r1-s1-INCOMPLETE.zip"' }, "x.zip")).toBe("fortknoxx-evidence-r1-s1-INCOMPLETE.zip");
    expect(serverFileName({ "content-disposition": 'attachment; filename="../../etc/passwd"' }, "x.zip")).toBe(".._.._etc_passwd");
    expect(serverFileName({}, "x.zip")).toBe("x.zip");
  });

  it("should read the server's sentence out of a refused download", async () => {
    expect(await downloadError(refusal("The scan is still running"))).toBe("The scan is still running");
    expect(await downloadError(new Error("Network Error"))).toBe("Network Error");
  });
});

describe("runExport", () => {
  const evidence = EXPORT_CHOICES.find((choice) => choice.id === "evidence");
  beforeEach(() => {
    URL.createObjectURL = () => "blob:x";
    URL.revokeObjectURL = () => {};
    // jsdom cannot follow the link that saves the file.
    jest.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  });
  afterEach(() => jest.restoreAllMocks());

  it("should show a refusal as a sentence and save nothing", async () => {
    global.mockGet = () => Promise.reject(refusal("This scan has no results to put in an evidence pack"));
    const result = await runExport(evidence, SCAN);
    expect(result).toEqual({ ok: false, text: "Evidence pack was not downloaded. This scan has no results to put in an evidence pack" });
  });

  it("should ask for a blob and report the saved name", async () => {
    let seen;
    global.mockGet = (url, options) => {
      seen = options;
      return Promise.resolve({ data: new Blob(["zip"]), headers: { "content-disposition": 'attachment; filename="pack-INCOMPLETE.zip"' } });
    };
    const result = await runExport(evidence, SCAN);
    expect(seen).toEqual({ params: { repo_id: "r1", scan_id: "s1" }, responseType: "blob" });
    expect(result).toEqual({ ok: true, text: "Saved pack-INCOMPLETE.zip." });
  });
});

describe("ExportMenu", () => {
  let page;
  afterEach(async () => page?.unmount());

  it("should not appear for a caller who can export nothing", async () => {
    page = await mount(<ExportMenu scan={SCAN} />);
    expect(page.byTestId("export-menu")).toBeNull();
  });

  it("should show one Export button for a caller who can", async () => {
    page = await mount(<ExportMenu scan={SCAN} />, { permissions: ["report:view"] });
    expect(page.byTestId("export-menu-button").textContent).toContain("Export");
  });
});

describe("SendToDefectDojo", () => {
  let page;
  afterEach(async () => page?.unmount());
  const dialog = () => document.body.querySelector('[data-testid="defectdojo-confirm"]');
  const within = (id) => document.body.querySelector(`[data-testid="${id}"]`);

  it("should name the destination before anything is sent", async () => {
    const posts = [];
    global.mockGet = () => Promise.resolve({ data: { configured: true, base_url: "https://dojo.internal", engagement_id: 7 } });
    global.mockPost = (url) => { posts.push(url); return Promise.resolve({ data: { sent: 3 } }); };
    const notes = [];
    page = await mount(<SendToDefectDojo open scanId="s1" onClose={() => {}} onSent={(text) => notes.push(text)} />, { permissions: ["settings:view", "report:export"] });
    expect(within("defectdojo-destination").textContent).toBe("The findings go to https://dojo.internal, engagement 7.");
    expect(posts).toEqual([]);
    await page.click(within("defectdojo-send"));
    expect(posts).toEqual([expect.stringContaining("/scans/s1/exports/defectdojo")]);
    expect(notes).toEqual(["Sent 3 findings to DefectDojo."]);
  });

  it("should not let a send start when DefectDojo is not set up", async () => {
    global.mockGet = () => Promise.resolve({ data: { configured: false } });
    page = await mount(<SendToDefectDojo open scanId="s1" onClose={() => {}} onSent={() => {}} />, { permissions: ["settings:view"] });
    expect(within("defectdojo-destination").textContent).toContain("not set up");
    expect(within("defectdojo-send").disabled).toBe(true);
  });

  it("should keep the dialog open and show the server's words when sending fails", async () => {
    global.mockGet = () => Promise.resolve({ data: { configured: true, base_url: "https://dojo.internal", engagement_id: 7 } });
    global.mockPost = () => Promise.reject(Object.assign(new Error("502"), { response: { data: { detail: "DefectDojo could not be reached" } } }));
    let closed = false;
    page = await mount(<SendToDefectDojo open scanId="s1" onClose={() => { closed = true; }} onSent={() => {}} />, { permissions: ["settings:view"] });
    await page.click(within("defectdojo-send"));
    expect(within("defectdojo-problem").textContent).toBe("Nothing was confirmed as sent. DefectDojo could not be reached");
    expect(closed).toBe(false);
    expect(dialog()).not.toBeNull();
  });

  it("should say so when the caller cannot see the destination", () => {
    expect(destinationSentence({ canRead: false })).toContain("You cannot see which one");
  });
});
