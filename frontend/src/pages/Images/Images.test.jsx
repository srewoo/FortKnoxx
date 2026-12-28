import axios from "axios";
import { flush, mount } from "@/testing/mount";
import PackagesTab from "@/pages/ScanDetail/image/PackagesTab";
import { tabsFor } from "@/pages/ScanDetail/scanTabs";
import Images from "./index";
import { byPackage, failureText, shortDigest } from "./imageText";

jest.mock("axios", () => ({ __esModule: true, default: { get: () => Promise.resolve({ data: {} }), post: () => Promise.resolve({ data: {} }) } }));
jest.mock("react-router-dom", () => ({
  Link: ({ children, to }) => <a href={to}>{children}</a>,
  useParams: () => ({ repoId: "r1" }),
}));

const DIGEST = `sha256:${"d".repeat(64)}`;
const image = (extra = {}) => ({ reference: "ghcr.io/owner/app:1", registry: "ghcr.io", repository: "owner/app", tag: "1", digest: null, image_id: null, failure: null, ...extra });
const DONE = { id: "s1", status: "completed", started_at: "2026-12-26T10:00:00Z", image: image({ digest: DIGEST }), vulnerabilities_count: 4, critical_count: 1, high_count: 2 };
const FAILED = { id: "s2", status: "failed", started_at: "2026-12-26T09:00:00Z", error_message: "x", image: image({ failure: "auth_needed" }), vulnerabilities_count: null, critical_count: null, high_count: null };
const listing = (rows, total = rows.length) => () => Promise.resolve({ data: { data: rows, meta: { total, returned: rows.length, offset: 0, registries: ["ghcr.io", "quay.io"] } } });
const START = { permissions: ["scan:start"] };

let view;
afterEach(async () => {
  await view?.unmount();
  view = null;
});

describe("Images", () => {
  it("should show a skeleton while it loads", async () => {
    axios.get = () => new Promise(() => {});
    view = await mount(<Images />, START);
    expect(view.byTestId("page-loading")).not.toBeNull();
  });

  it("should say plainly that image scanning is switched off", async () => {
    axios.get = () => Promise.reject({ response: { status: 404, data: { detail: "Not Found" } } });
    view = await mount(<Images />, START);
    await flush();
    expect(view.byTestId("images-off").textContent).toContain("switched off on this server");
    expect(view.byTestId("scan-image")).toBeNull();
  });

  it("should say that a failed load does not mean no image has findings", async () => {
    axios.get = () => Promise.reject({ response: { status: 500, data: { detail: "down" } } });
    view = await mount(<Images />, START);
    await flush();
    expect(view.text()).toContain("This does not mean that no image has findings.");
  });

  it("should explain an empty list and name the registries this server asks", async () => {
    axios.get = listing([]);
    view = await mount(<Images />, START);
    await flush();
    expect(view.byTestId("page-empty").textContent).toContain("No image has been scanned");
    expect(view.text()).toContain("ghcr.io, quay.io");
    expect(view.text()).toContain("nothing in it is run");
  });

  it("should list the digest, the counts and a link to the results", async () => {
    axios.get = listing([DONE], 7);
    view = await mount(<Images />, START);
    await flush();
    const row = view.byTestId("image-s1");
    expect(row.textContent).toContain("ghcr.io/owner/app:1");
    expect(row.querySelector(`[title="${DIGEST}"]`)).not.toBeNull();
    expect(row.querySelector("a").getAttribute("href")).toBe("/scan/s1");
    expect([...row.querySelectorAll("td.text-right")].map((cell) => cell.textContent)).toEqual(["1", "2", "4"]);
    expect(view.byTestId("images-shown").textContent).toBe("Showing the newest 1 of 7.");
  });

  it("should show a failed scan with its reason and no zero counts", async () => {
    axios.get = listing([FAILED]);
    view = await mount(<Images />, START);
    await flush();
    const row = view.byTestId("image-s2");
    expect(row.textContent).toContain("The registry asked for a login");
    expect(row.textContent).toContain("This says nothing about the image.");
    expect(row.textContent).toContain("Not scanned");
    expect([...row.querySelectorAll("td.text-right")].map((cell) => cell.textContent)).toEqual(["Not recorded", "Not recorded", "Not recorded"]);
  });

  it("should send the reference and show the server's refusal as it came", async () => {
    const sent = [];
    axios.get = listing([]);
    axios.post = (url, body) => {
      sent.push([url, body]);
      return Promise.reject({ response: { status: 400, data: { detail: "The registry evil.example.com is not on this server's list." } } });
    };
    view = await mount(<Images />, START);
    await flush();
    expect(view.byTestId("scan-image").disabled).toBe(true);
    await view.type(view.byTestId("image-reference"), " evil.example.com/a/b ");
    await view.click(view.byTestId("scan-image"));
    expect(sent).toEqual([[expect.stringContaining("/repositories/r1/images/scans"), { reference: "evil.example.com/a/b" }]]);
    expect(view.byTestId("image-error").textContent).toContain("not on this server's list");
  });

  it("should not offer the form to a role that cannot start scans", async () => {
    axios.get = listing([DONE]);
    view = await mount(<Images />);
    await flush();
    expect(view.byTestId("scan-image")).toBeNull();
    expect(view.byTestId("image-s1")).not.toBeNull();
  });
});

describe("image words", () => {
  it("should print an unknown failure code as received", () => {
    expect(failureText("auth_needed")).toContain("asked for a login");
    expect(failureText("new_code")).toBe("new_code");
    expect(shortDigest(DIGEST)).toBe("sha256:dddddddddddd…");
  });
});

const finding = (id, pkg, version, origin, severity, fixed) => ({ id, package: pkg, installed_version: version, package_origin: origin, severity, fixed_version: fixed, cve_id: `CVE-${id}`, file_path: "p" });
const FOUND = [
  finding("1", "musl", "1.1", "system", "medium", "1.2"),
  finding("2", "flask", "0.12", "application", "high", "0.12.3"),
  finding("3", "flask", "0.12", "application", "critical", "1.0"),
  finding("4", "odd", "1", undefined, "low", null),
];

describe("PackagesTab", () => {
  it("should group by package and version, worst first, and filter by kind", () => {
    const groups = byPackage(FOUND);
    expect(groups.map((g) => [g.package, g.findings.length, g.origin])).toEqual([["flask", 2, "application"], ["musl", 1, "system"], ["odd", 1, "unknown"]]);
    expect(groups[0].fixed).toEqual(["0.12.3", "1.0"]);
    expect(groups[0].findings[0].severity).toBe("critical");
    expect(byPackage(FOUND, "system").map((g) => g.package)).toEqual(["musl"]);
    expect(byPackage(FOUND, "unknown").map((g) => g.package)).toEqual(["odd"]);
  });

  it("should be the first view of an image scan only", () => {
    expect(tabsFor({ scan_type: "image" })[0].id).toBe("packages");
    expect(tabsFor({ scan_type: null }).map((tab) => tab.id)).not.toContain("packages");
    expect(tabsFor({ scan_type: "dast" }).map((tab) => tab.id)).not.toContain("packages");
  });

  it("should show installed and fixed versions beside the digest that was scanned", async () => {
    const scan = { status: "completed", scan_type: "image", image: image({ digest: DIGEST, os: "alpine 3.10.0", os_end_of_life: true }) };
    view = await mount(<PackagesTab detail={{ vulnerabilities: FOUND }} scan={scan} />);
    expect(view.byTestId("image-facts").textContent).toContain(DIGEST);
    expect(view.byTestId("image-facts").textContent).toContain("no longer gets security fixes");
    expect(view.byTestId("package-flask").textContent).toContain("0.12.3 or 1.0");
    expect(view.byTestId("package-odd").textContent).toContain("No fixed version reported");
    await view.click(view.byTestId("origin-system"));
    expect(view.byTestId("package-flask")).toBeNull();
    expect(view.byTestId("package-musl")).not.toBeNull();
  });

  it("should not call a failed scan clean", async () => {
    const scan = { status: "failed", scan_type: "image", image: image({ failure: "registry_unreachable" }) };
    view = await mount(<PackagesTab detail={{ vulnerabilities: [] }} scan={scan} />);
    expect(view.byTestId("image-failed").textContent).toContain("This is not a clean result.");
    expect(view.byTestId("packages-none").textContent).toContain("did not end with a report");
  });

  it("should say what a scan with nothing reported does not cover", async () => {
    const scan = { status: "completed", scan_type: "image", image: image({ digest: DIGEST }) };
    view = await mount(<PackagesTab detail={{ vulnerabilities: [] }} scan={scan} />);
    expect(view.byTestId("packages-none").textContent).toContain("software installed without a package manager, are not covered");
  });
});
