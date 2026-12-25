import { MemoryRouter } from "react-router-dom";
import { mount } from "@/testing/mount";
import RepositoryHeader from "./RepositoryHeader";

jest.mock("axios", () => ({ __esModule: true, default: { get: (url, options) => global.mockGet(url, options) } }));

const REPO = { id: "r1", name: "shop", url: "https://example.test/shop.git" };
const open = (scans) => mount(
  <MemoryRouter><RepositoryHeader navigate={() => {}} repository={REPO} scanning={false} scans={scans} startScan={() => {}} /></MemoryRouter>,
);

describe("RepositoryHeader gate line", () => {
  let page;
  afterEach(async () => page?.unmount());

  it("should show no gate at all while the scans could not be read", async () => {
    global.mockGet = () => { throw new Error("must not be called"); };
    page = await open(undefined);
    expect(page.byTestId("repo-gate")).toBeNull();
    expect(page.text()).not.toMatch(/passed|not scanned/i);
  });

  it("should say Not scanned for a repository without a code scan", async () => {
    global.mockGet = () => { throw new Error("must not be called"); };
    page = await open([]);
    expect(page.byTestId("repo-gate").textContent).toContain("Not scanned");
  });

  it("should show the server's gate of the newest code scan, with its date and a link", async () => {
    const asked = [];
    global.mockGet = (url) => {
      asked.push(url);
      return Promise.resolve({ data: { outcome: "undecided", passed: false, reasons: ["Scan status is partial"] } });
    };
    page = await open([{ id: "new", status: "partial", started_at: "2026-12-24T10:00:00Z" }, { id: "old", status: "completed" }]);
    expect(asked).toEqual([expect.stringContaining("/scans/detail/new/gate")]);
    expect(page.byTestId("gate-headline").textContent).toBe("Not passed: could not be decided");
    expect(page.byTestId("gate-scan-label").textContent).toContain("Release gate of the latest code scan");
    expect(page.byTestId("gate-scan-link").getAttribute("href")).toBe("/scan/new#what-ran");
  });

  it("should show the gate of the latest finished scan while a newer one runs", async () => {
    const asked = [];
    global.mockGet = (url) => {
      asked.push(url);
      return Promise.resolve({ data: { outcome: "failed", passed: false, reasons: ["1 finding at high severity blocks this gate"] } });
    };
    page = await open([{ id: "now", status: "running" }, { id: "done", status: "completed", started_at: "2026-12-24T10:00:00Z" }]);
    expect(asked).toEqual([expect.stringContaining("/scans/detail/done/gate")]);
    expect(page.byTestId("gate-headline").textContent).toBe("Failed");
    expect(page.byTestId("gate-newer-running").textContent).toBe("A newer scan is running.");
    expect(page.text()).not.toContain("could not be decided");
  });

  it("should never read a running scan as passed or as undecided when nothing has finished", async () => {
    global.mockGet = () => { throw new Error("a running scan has no gate to read"); };
    page = await open([{ id: "now", status: "queued" }]);
    expect(page.byTestId("repo-gate").textContent).toContain("Not scanned yet. A scan is running.");
    expect(page.text()).not.toMatch(/passed|could not be decided/i);
  });
});
