import axios from "axios";
import { flush, mount } from "@/testing/mount";
import NotificationsCard from "./NotificationsCard";
import { draftOf, emptyDraft, eventLabel, eventsFor, probeText, requestOf } from "./notifyText";

jest.mock("axios", () => ({ __esModule: true, default: { get: () => Promise.resolve({ data: {} }), post: () => Promise.resolve({ data: {} }), put: () => Promise.resolve({ data: {} }), delete: () => Promise.resolve({ data: {} }) } }));

const EVENTS = ["gate.failed", "finding.new_high", "scan.incomplete", "risk.expiring", "dismissal.review_requested", "dismissal.decided", "approval.granted", "approval.revoked"];
const SLACK = { id: "d1", name: "Security channel", kind: "slack", enabled: true, config: { url_host: "hooks.slack.com" }, state: "ok", has_secret: true,
  last_error: null, last_success_at: null, dead_count: 0, rules: [{ repo_id: null, events: ["gate.failed"], min_severity: "high", include_pull_requests: false, detail: null, jira: null }] };
const META = { worker_running: true, public_url_set: true, events_available: EVENTS };
const ADMIN = { permissions: ["secrets:update", "webhook:manage"] };

const serve = (routes) => {
  axios.get = (url) => {
    const hit = Object.keys(routes).find((part) => url.includes(part));
    return hit ? routes[hit]() : Promise.resolve({ data: [] });
  };
};
const listing = (rows = [SLACK], meta = META) => () => Promise.resolve({ data: { data: rows, meta } });
const deliveries = (rows = []) => () => Promise.resolve({ data: { data: rows, meta: { next_cursor: null } } });

let view;
afterEach(async () => {
  await view?.unmount();
  view = null;
});

describe("notification request shapes", () => {
  it("should leave the secret out when the box is empty, so the stored one is kept", () => {
    const body = requestOf(draftOf(SLACK));
    expect(body).not.toHaveProperty("secret");
    expect(body.config).toEqual({});
    expect(body.rules[0]).toEqual({ repo_id: null, events: ["gate.failed"], min_severity: "high", include_pull_requests: false, detail: "titles" });
  });

  it("should never put a stored secret into a form", () => {
    expect(draftOf({ ...SLACK, secret: "leaked" }).secret).toBe("");
  });

  it("should send e-mail settings in the server's shape", () => {
    const draft = { ...emptyDraft("email"), name: "Mail", host: "smtp.example.com", port: "587", from_addr: "a@example.com", to: "b@example.com, c@example.com", secret: " pw " };
    expect(requestOf(draft)).toMatchObject({ secret: "pw", config: { host: "smtp.example.com", port: 587, security: "starttls", username: null, to: ["b@example.com", "c@example.com"] } });
  });

  it("should keep the Jira fields the form does not edit", () => {
    const stored = { ...SLACK, kind: "jira", config: { flavour: "cloud", api_base: "https://x.atlassian.net", browse_url: "https://x.atlassian.net", email: "a@example.com" },
      rules: [{ repo_id: "r1", events: ["finding.new_high"], min_severity: "high", include_pull_requests: false, detail: "full", jira: { project_key: "SEC", issue_type: "Bug", labels: ["sec"], max_new_per_scan: 5 } }] };
    expect(requestOf(draftOf(stored)).rules[0].jira).toEqual({ project_key: "SEC", issue_type: "Bug", labels: ["sec"], max_new_per_scan: 5 });
  });

  it("should offer Jira only the event it can act on, and print unknown events as received", () => {
    expect(eventsFor("jira", EVENTS)).toEqual(["finding.new_high"]);
    expect(eventsFor("slack", EVENTS)).toEqual(EVENTS);
    expect(eventLabel("dismissal.decided")).toBe("A dismissal was approved or rejected");
    expect(eventLabel("something.new")).toBe("something.new");
  });

  it("should print a test answer in the server's words", () => {
    expect(probeText({ ok: false, code: "http_error", http_status: 403, problems: [] })).toBe("Not accepted (code: http_error, HTTP 403).");
    expect(probeText({ ok: false, code: "ok", http_status: null, problems: ["Project SEC not found"] })).toContain("Problems: Project SEC not found");
  });
});

describe("NotificationsCard", () => {
  it("should show a skeleton while it loads", async () => {
    axios.get = () => new Promise(() => {});
    view = await mount(<NotificationsCard />, ADMIN);
    expect(view.byTestId("page-loading")).not.toBeNull();
  });

  it("should say plainly that the feature is switched off", async () => {
    serve({ "/notifications/destinations": () => Promise.reject({ response: { status: 404, data: { detail: "Not Found" } } }) });
    view = await mount(<NotificationsCard />, ADMIN);
    await flush();
    expect(view.byTestId("notify-off").textContent).toContain("Switched off on this server");
    expect(view.byTestId("add-destination")).toBeNull();
  });

  it("should say that a failed load does not mean nothing is set up", async () => {
    serve({ "/notifications/destinations": () => Promise.reject({ response: { status: 500, data: { detail: "Database is down" } } }) });
    view = await mount(<NotificationsCard />, ADMIN);
    await flush();
    expect(view.text()).toContain("This does not mean that none is set up.");
    expect(view.byTestId("notify-off")).toBeNull();
  });

  it("should explain an empty list and offer to add one", async () => {
    serve({ "/notifications/destinations": listing([]), "/notifications/deliveries": deliveries() });
    view = await mount(<NotificationsCard />, ADMIN);
    await flush();
    expect(view.byTestId("page-empty").textContent).toContain("No destination yet");
    expect(view.byTestId("add-destination")).not.toBeNull();
  });

  it("should warn when the sender is not running", async () => {
    serve({ "/notifications/destinations": listing([SLACK], { ...META, worker_running: false }), "/notifications/deliveries": deliveries() });
    view = await mount(<NotificationsCard />, ADMIN);
    await flush();
    expect(view.byTestId("notify-warnings").textContent).toContain("nothing is sent until it starts");
  });

  it("should list a destination without its secret and show a test answer as it came", async () => {
    serve({ "/notifications/destinations": listing(), "/notifications/deliveries": deliveries() });
    axios.post = () => Promise.resolve({ data: { ok: false, code: "http_error", http_status: 404, problems: [] } });
    view = await mount(<NotificationsCard />, ADMIN);
    await flush();
    expect(view.byTestId("destination-d1").textContent).toContain("Secret: stored, never shown");
    await view.click("Send test");
    expect(view.byTestId("probe-answer").textContent).toBe("Not accepted (code: http_error, HTTP 404).");
  });

  it("should open the change form with an empty secret box and every event the server offers", async () => {
    const sent = [];
    serve({ "/notifications/destinations": listing(), "/notifications/deliveries": deliveries() });
    axios.put = (url, body) => {
      sent.push([url, body]);
      return Promise.resolve({ data: SLACK });
    };
    view = await mount(<NotificationsCard />, ADMIN);
    await flush();
    await view.click("Change");
    expect(view.byTestId("dest-secret").value).toBe("");
    for (const name of EVENTS) expect(view.byTestId(`rule-0-event-${name}`)).not.toBeNull();
    await view.click("Save changes");
    expect(sent[0][0]).toContain("/notifications/destinations/d1");
    expect(sent[0][1]).not.toHaveProperty("secret");
  });

  it("should show the server's refusal under the form", async () => {
    serve({ "/notifications/destinations": listing([]), "/notifications/deliveries": deliveries() });
    axios.post = () => Promise.reject({ response: { status: 400, data: { detail: "A slack destination needs its secret" } } });
    view = await mount(<NotificationsCard />, ADMIN);
    await flush();
    await view.click(view.byTestId("add-destination"));
    await view.type(view.byTestId("dest-name"), "Channel");
    await view.click("Add destination");
    expect(view.byTestId("destination-error").textContent).toBe("A slack destination needs its secret");
  });

  it("should not offer changes to a role that can only view", async () => {
    serve({ "/notifications/destinations": listing() });
    view = await mount(<NotificationsCard />);
    await flush();
    expect(view.button("Send test")).toBeUndefined();
    expect(view.text()).toContain("can see these destinations but not change them");
    expect(view.byTestId("delivery-log")).toBeNull();
  });

  it("should offer a retry only for a message that could not be delivered", async () => {
    const rows = [
      { id: "x1", destination_id: "d1", events: ["gate.failed"], op: "notify", state: "dead", attempts: 5, last_error: { code: "http_error" }, created_at: "2026-12-26T10:00:00Z" },
      { id: "x2", destination_id: "gone", events: [], op: "notify", state: "delivered", attempts: 1, last_error: null, created_at: "2026-12-26T09:00:00Z" },
    ];
    serve({ "/notifications/destinations": listing(), "/notifications/deliveries": deliveries(rows) });
    view = await mount(<NotificationsCard />, ADMIN);
    await flush();
    expect(view.byTestId("delivery-x1").textContent).toContain("could not be delivered");
    expect(view.byTestId("delivery-x1").querySelector("button")).not.toBeNull();
    expect(view.byTestId("delivery-x2").textContent).toContain("accepted");
    expect(view.byTestId("delivery-x2").textContent).toContain("deleted destination");
    expect(view.byTestId("delivery-x2").querySelector("button")).toBeNull();
  });
});
