import { OWASP_CATEGORIES, formatScannerName, getOwaspCategoryName, truncateText } from "@/lib/format";
import { getErrorMessage } from "@/lib/errors";

describe("getOwaspCategoryName", () => {
  it("should prefix the code with its category name when the code is known", () => {
    expect(getOwaspCategoryName("A03")).toBe("A03: Injection");
  });

  it("should return the raw code when the code is unknown", () => {
    expect(getOwaspCategoryName("A99")).toBe("A99");
  });

  it("should cover A01 through A10", () => {
    expect(Object.keys(OWASP_CATEGORIES)).toHaveLength(10);
  });
});

describe("formatScannerName", () => {
  it("should use the display override when one exists", () => {
    expect(formatScannerName("zero_day")).toBe("ML Pattern Detector (experimental)");
    expect(formatScannerName("npm_audit")).toBe("NPM Audit");
  });

  it("should title-case snake_case names without an override", () => {
    expect(formatScannerName("trivy_fs_scan")).toBe("Trivy Fs Scan");
  });
});

describe("truncateText", () => {
  it("should return an empty string when text is empty or missing", () => {
    expect(truncateText("", 5)).toBe("");
    expect(truncateText(undefined, 5)).toBe("");
  });

  it("should leave text at or under the limit unchanged", () => {
    expect(truncateText("abcde", 5)).toBe("abcde");
  });

  it("should cut longer text and append an ellipsis", () => {
    expect(truncateText("abcdef", 5)).toBe("abcde...");
  });
});

describe("getErrorMessage", () => {
  it("should fall back to the error message when the response has no detail", () => {
    expect(getErrorMessage({ message: "Network Error" })).toBe("Network Error");
    expect(getErrorMessage({})).toBe("An error occurred");
  });

  it("should return string details as-is", () => {
    expect(getErrorMessage({ response: { data: { detail: "nope" } } })).toBe("nope");
  });

  it("should join pydantic validation messages", () => {
    const error = { response: { data: { detail: [{ msg: "bad url" }, { msg: "bad branch" }] } } };
    expect(getErrorMessage(error)).toBe("bad url, bad branch");
  });

  it("should read msg from object details", () => {
    expect(getErrorMessage({ response: { data: { detail: { msg: "boom" } } } })).toBe("boom");
  });
});
