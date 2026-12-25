import { emptyFindings, isStillGoing } from "./scanState";

describe("emptyFindings", () => {
  it("should say no issues only for a scan that finished", () => {
    expect(emptyFindings("completed")).toEqual({ text: "This scan found no issues.", clean: true });
  });

  it.each(["queued", "running", "normalizing"])("should say a %s scan is still running", (status) => {
    expect(emptyFindings(status).text).toContain("still running");
    expect(emptyFindings(status).clean).toBe(false);
    expect(isStillGoing(status)).toBe(true);
  });

  it.each(["failed", "cancelled", "timed_out"])("should not call a %s scan clean", (status) => {
    expect(emptyFindings(status).text).toContain("says nothing about issues");
    expect(emptyFindings(status).clean).toBe(false);
  });

  it("should say that a partial scan left checks out", () => {
    expect(emptyFindings("partial").text).toContain("Some checks did not run");
  });
});
