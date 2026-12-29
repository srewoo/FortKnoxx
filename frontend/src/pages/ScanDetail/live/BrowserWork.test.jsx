import { renderToStaticMarkup } from "react-dom/server";
import BrowserWork from "./BrowserWork";

const CRAWL = {
  identities: [
    { name: "anonymous", loaded: true, pages: 4, ui_signed_in: "unknown", stopped_by: null, reason: null },
    { name: "primary", loaded: false, pages: 0, ui_signed_in: "no", stopped_by: null, reason: "credentials_rejected" },
    { name: "admin", loaded: true, pages: 20, ui_signed_in: "yes", stopped_by: "max_pages", reason: null },
  ],
  requests_seen: 31, routes: 12, held_writes: 3, held_by_name: 0, blocked_hosts: { "<b>cdn</b>.example": 2 }, clicked: false,
};
const page = (...runs) => renderToStaticMarkup(<BrowserWork ledger={{ scanners_executed: runs, scanners_failed_or_skipped: [] }} />);

describe("BrowserWork", () => {
  it("should show nothing when no check used the browser", () => {
    expect(page({ name: "ZAP", status: "completed" })).toBe("");
  });

  it("should say for each user what was seen and why it fell short", () => {
    const html = page({ name: "BrowserCrawl", status: "partial", crawl: CRAWL });
    expect(html).toContain("A visitor: 4 pages");
    expect(html).toContain("First test user, could not sign in: 0 pages");
    expect(html).toContain("credentials_rejected");
    expect(html).toContain("stopped at the limit max_pages");
    expect(html).toContain("Nothing was clicked");
  });

  it("should print hosts as text", () => {
    expect(page({ name: "BrowserCrawl", crawl: CRAWL })).toContain("&lt;b&gt;cdn&lt;/b&gt;.example");
  });

  it("should never show a missing count as zero", () => {
    const html = page({ name: "ClientXss", client_xss: { candidates: 2, tried: null } });
    expect(html).toContain("Not recorded");
    expect(html).toContain("not the same as safe");
    expect(html).not.toMatch(/>0</);
  });
});
