import { act } from "react";
import { createRoot } from "react-dom/client";
import HealthScoresCard from "./HealthScoresCard";

global.IS_REACT_ACT_ENVIRONMENT = true;

const SCAN = { security_score: 44, quality_score: 0, compliance_score: 0 };

describe("HealthScoresCard", () => {
  let container;
  let root;
  const tile = (name) => container.querySelector(`[data-testid="scan-${name}-score"]`);
  const show = async (props) => {
    container = document.createElement("div");
    root = createRoot(container);
    await act(async () => root.render(<HealthScoresCard {...props} />));
  };
  afterEach(() => act(async () => root.unmount()));

  it("should show a score of 0 as 0, not as 100", async () => {
    await show({ scan: SCAN, complianceIssues: [{ license_risk: "high" }, { license_risk: "unknown" }] });
    expect(tile("quality").textContent).toBe("0");
    expect(tile("compliance").textContent).toBe("0");
  });

  it("should not grade licenses that could not be read", async () => {
    await show({ scan: SCAN, complianceIssues: [{ license_risk: "unknown" }] });
    expect(tile("compliance").textContent).toBe("–");
    expect(container.textContent).toContain("Licenses not detected");
  });

  it("should show no compliance score when the scan has none", async () => {
    const summary = { license_risk: "unknown", unreadable: 5, packages: 5 };
    await show({ scan: { ...SCAN, compliance_score: null }, complianceIssues: [summary] });
    expect(tile("compliance").textContent).toBe("–");
    await act(async () => root.unmount());
    await show({ scan: { ...SCAN, compliance_score: 100 }, complianceIssues: [{ ...summary, packages: 9 }] });
    expect(tile("compliance").textContent).toBe("100");
  });

  it("should not invent scores that are missing", async () => {
    await show({ scan: {} });
    expect(tile("security").textContent).toBe("–");
  });
});
