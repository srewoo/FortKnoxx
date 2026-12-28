import axios from "axios";
import { flush, mount } from "@/testing/mount";
import NotificationsLine, { notificationsText } from "./NotificationsLine";
import { FindingTickets, TicketsProvider } from "./ScanTickets";

jest.mock("axios", () => ({ __esModule: true, default: { get: () => Promise.resolve({ data: {} }), post: () => Promise.resolve({ data: {} }), delete: () => Promise.resolve({ data: {} }) } }));

const TICKET = { link_id: "l1", destination_id: "d1", destination_name: "Jira", issue_key: "SEC-7", url: "https://x.atlassian.net/browse/SEC-7",
  state: "open", status_name: "In Progress", status_category: "indeterminate", resolution: null, synced_at: "2026-12-26T10:00:00Z", sync_error: null, still_detected: true };
const meta = (extra = {}) => ({ can_create: false, destinations: [], queued: [], ...extra });
const tickets = (data, m = meta()) => () => Promise.resolve({ data: { data, meta: m } });
const show = (permissions = []) => mount(<TicketsProvider scanId="s1"><FindingTickets findingId="f1" /></TicketsProvider>, { permissions });

let view;
afterEach(async () => {
  await view?.unmount();
  view = null;
});

describe("FindingTickets", () => {
  it("should show nothing when the feature is switched off", async () => {
    axios.get = () => Promise.reject({ response: { status: 404, data: { detail: "Not Found" } } });
    view = await show();
    await flush();
    expect(view.text()).toBe("");
  });

  it("should say that a failed load does not mean there are no tickets", async () => {
    axios.get = () => Promise.reject({ response: { status: 500, data: { detail: "boom" } } });
    view = await show();
    await flush();
    expect(view.text()).toContain("This does not mean that there are none.");
  });

  it("should show nothing for a finding without a ticket when none can be created", async () => {
    axios.get = tickets({});
    view = await show(["ticket:write"]);
    await flush();
    expect(view.byTestId("finding-tickets")).toBeNull();
  });

  it("should show the issue key, its Jira status and a link the server gave", async () => {
    axios.get = tickets({ f1: [TICKET] });
    view = await show();
    await flush();
    const chip = view.byTestId("ticket-l1");
    expect(chip.textContent).toContain("SEC-7");
    expect(chip.textContent).toContain("In Progress");
    expect(chip.querySelector("a").getAttribute("href")).toBe("https://x.atlassian.net/browse/SEC-7");
    expect(view.button("Unlink")).toBeUndefined();
  });

  it("should not make a link from an address that is not http", async () => {
    axios.get = tickets({ f1: [{ ...TICKET, url: "javascript:alert(1)" }] });
    view = await show();
    await flush();
    expect(view.byTestId("ticket-l1").querySelector("a")).toBeNull();
  });

  it("should warn when the issue is done but the finding is still detected", async () => {
    axios.get = tickets({ f1: [{ ...TICKET, status_name: "Done", status_category: "done" }] });
    view = await show();
    await flush();
    expect(view.text()).toContain("Done in Jira, but the latest scan still reports this finding.");
  });

  it("should say a ticket is queued instead of offering a second one", async () => {
    axios.get = tickets({}, meta({ can_create: true, destinations: [{ id: "d1", name: "Jira", project_key: "SEC" }], queued: ["f1"] }));
    view = await show(["ticket:write"]);
    await flush();
    expect(view.text()).toContain("A ticket is queued for this finding.");
    expect(view.byTestId("create-ticket")).toBeNull();
  });

  it("should create a ticket and show the server's refusal as it came", async () => {
    const sent = [];
    axios.get = tickets({}, meta({ can_create: true, destinations: [{ id: "d1", name: "Jira", project_key: "SEC" }] }));
    axios.post = (url, body) => {
      sent.push([url, body]);
      return Promise.reject({ response: { status: 409, data: { detail: { message: "No Jira rule covers this repository", destinations: [] } } } });
    };
    view = await show(["ticket:write"]);
    await flush();
    expect(view.byTestId("create-ticket").textContent).toContain("Create ticket in SEC");
    await view.click(view.byTestId("create-ticket"));
    expect(sent).toEqual([[expect.stringContaining("/findings/f1/ticket"), { destination_id: "d1" }]]);
    expect(view.byTestId("ticket-error").textContent).toBe("No Jira rule covers this repository");
  });
});

describe("NotificationsLine", () => {
  it("should use the word accepted, never delivered or seen", () => {
    const text = notificationsText({ accepted: 2, pending: 1, dead: 1, skipped: [{ reason: "destination_off", count: 3 }] });
    expect(text).toBe("2 accepted, 1 waiting, 1 could not be delivered, 3 skipped (destination_off)");
  });

  it("should show nothing when the feature is switched off", async () => {
    axios.get = () => Promise.reject({ response: { status: 404, data: {} } });
    view = await mount(<NotificationsLine scanId="s1" />);
    await flush();
    expect(view.text()).toBe("");
  });

  it("should say that a failed read does not mean nothing was sent", async () => {
    axios.get = () => Promise.reject({ response: { status: 500, data: {} } });
    view = await mount(<NotificationsLine scanId="s1" />);
    await flush();
    expect(view.text()).toContain("This does not mean that none was sent.");
  });

  it("should tell a scan nobody looked at yet from one with nothing due", async () => {
    axios.get = () => Promise.resolve({ data: { accepted: 0, pending: 0, dead: 0, skipped: [], processed_at: null, error: null } });
    view = await mount(<NotificationsLine scanId="s1" />);
    await flush();
    expect(view.text()).toContain("not looked at yet");
    await view.unmount();
    axios.get = () => Promise.resolve({ data: { accepted: 0, pending: 0, dead: 0, skipped: [], processed_at: "2026-12-26T10:00:00Z", error: null } });
    view = await mount(<NotificationsLine scanId="s1" />);
    await flush();
    expect(view.text()).toContain("none were due for this scan");
  });
});
