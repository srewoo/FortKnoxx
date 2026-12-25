import { renderToStaticMarkup } from "react-dom/server";
import FirstRunGuide from "./FirstRunGuide";
import { currentStep, firstRunSteps } from "./firstRun";

const TARGET = { target: { target_url: "https://staging.a.io" }, users: [] };
const TWO_USERS = { ...TARGET, users: [{ role: "user" }, { role: "user" }, { role: "admin" }] };
const code = (status) => ({ id: "c1", status });
const liveScan = (status) => ({ id: "l1", scan_type: "dast", status });
const next = (state) => currentStep(firstRunSteps({ scans: [], live: { target: {}, users: [] }, canManage: true, scanning: false, ...state }));

describe("firstRunSteps", () => {
  it("should start with the code scan and show it as running while it runs", () => {
    expect(next({}).id).toBe("code");
    expect(next({ scanning: true })).toMatchObject({ id: "code", busy: true });
    expect(next({ scans: [code("failed")] }).id).toBe("code"); // a failed scan produced no route list
  });

  it("should walk through the target, the two users and the live test in order", () => {
    expect(next({ scans: [code("completed")] }).id).toBe("target");
    expect(next({ scans: [code("partial")], live: TARGET }).id).toBe("users");
    expect(next({ scans: [code("completed")], live: { ...TARGET, users: [{ role: "user" }, { role: "admin" }] } }).id).toBe("users");
    expect(next({ scans: [code("completed")], live: TWO_USERS }).id).toBe("live");
    expect(next({ scans: [code("completed"), liveScan("running")], live: TWO_USERS })).toMatchObject({ id: "live", busy: true });
  });

  it("should end at the results of the live test that produced some", () => {
    expect(next({ scans: [code("completed"), liveScan("failed")], live: TWO_USERS }).id).toBe("live");
    expect(next({ scans: [code("completed"), liveScan("partial")], live: TWO_USERS })).toMatchObject({ id: "results", to: "/scan/l1" });
  });

  it("should not block someone who may not manage test users", () => {
    const step = next({ scans: [code("completed")], live: TARGET, canManage: false });
    expect(step.id).toBe("live");
    const users = firstRunSteps({ scans: [], live: TARGET, canManage: false, scanning: false })[2];
    expect(users.detail).toContain("Only an admin or a security lead");
    expect(users.action).toBeUndefined();
  });
});

describe("FirstRunGuide", () => {
  const render = (props) =>
    renderToStaticMarkup(<FirstRunGuide canManage repoId="r1" scanning={false} scans={[]} live={{ target: {}, users: [] }} {...props} />);

  it("should offer one action, for the next step only", () => {
    const html = render({ scans: [code("completed")], live: TARGET });
    expect(html.match(/data-testid="first-run-action"/g)).toHaveLength(1);
    expect(html).toContain("Add test users");
    expect(html).toContain('aria-current="step"');
    expect(html).toContain("(Done)"); // state is in the text, not only in an icon
  });

  it("should stay out of the way until the live-testing data is loaded", () => {
    expect(render({ live: null })).toBe("");
  });
});
