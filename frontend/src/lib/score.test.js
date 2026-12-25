import { hasScore, SCORE_LABEL, scoreTone } from "./score";

describe("scoreTone", () => {
  it("should give 62 the same tone wherever it is shown, and not the tone of 95", () => {
    expect(scoreTone(62)).toBe(scoreTone(48));
    expect(scoreTone(62)).not.toBe(scoreTone(95));
    expect(scoreTone(62).text).toContain("red");
    expect(scoreTone(80).text).toContain("amber");
    expect(scoreTone(90).text).toContain("green");
  });

  it("should treat 0 as a score and a missing value as unknown", () => {
    expect(hasScore(0)).toBe(true);
    expect(scoreTone(0).text).toContain("red");
    for (const missing of [null, undefined, "80", NaN]) {
      expect(hasScore(missing)).toBe(false);
      expect(scoreTone(missing).text).toBe("text-muted-foreground");
    }
  });

  it("should label a score without a verdict word", () => {
    expect(SCORE_LABEL).not.toMatch(/good|fair|poor|pass|fail|safe|✓|✗/i);
  });
});
