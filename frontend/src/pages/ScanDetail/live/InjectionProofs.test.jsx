import { renderToStaticMarkup } from "react-dom/server";
import SAMPLE from "@/testing/contracts/coverage_live.json";
import InjectionProofs from "./InjectionProofs";

const html = (injection) => renderToStaticMarkup(<InjectionProofs injection={injection} />);

describe("InjectionProofs", () => {
  it("should show nothing when the scan did not ask for the proofs", () => {
    expect(html(null)).toBe("");
    expect(html(undefined)).toBe("");
  });

  it("should say why the proofs did not run, in the server's words", () => {
    const page = html({ status: "not_run", reason: "The injection proofs are an experimental feature that is switched off on this server.", classes: null });
    expect(page).toContain("switched off on this server");
    expect(page).not.toContain("allowed requests sent");
  });

  it("should list every class with its status, its reason and its counts", () => {
    const page = html(SAMPLE.injection);
    expect(page).toContain("SQL injection");
    expect(page).toContain("Ran");
    expect(page).toContain("Server-side request forgery");
    expect(page).toContain("no callback address: callbacks are switched off");
    expect(page.match(/data-testid="run-injection-class"/g)).toHaveLength(3);
  });

  it("should never show a missing count as zero", () => {
    const page = html({ status: "completed", classes: { sqli: { status: "ran", reason: "", confirmed: null } }, requests_sent: null, request_allowance: null });
    expect(page).toContain("Not recorded");
    expect(page).not.toMatch(/>0</);
  });

  it("should say that the allowance ran out, that no body was sent, and that not reproduced is not safe", () => {
    const page = html(SAMPLE.injection);
    expect(page).toContain("3000 of 3000 allowed requests sent.");
    expect(page).toContain("The allowance was used up");
    expect(page).toContain("No request with a body was sent");
    expect(page).toContain("not the same as safe");
  });

  it("should list what could not be decided, as text", () => {
    const page = html({ ...SAMPLE.injection, undecided: [{ class: "xss", test_id: "FK-INJ070", target: "/s", parameter: "<b>q</b>", reason: "no answer" }] });
    expect(page).toContain("Could not decide either way (1)");
    expect(page).toContain("&lt;b&gt;q&lt;/b&gt;");
  });

  it("should print a class or a status it does not know as the server sent it", () => {
    const page = html({ status: "completed", classes: { ldap: { status: "paused", reason: "" } } });
    expect(page).toContain("ldap");
    expect(page).toContain("paused");
  });
});
