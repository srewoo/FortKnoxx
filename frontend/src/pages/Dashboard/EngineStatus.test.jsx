import { renderToStaticMarkup } from "react-dom/server";
import EngineStatus, { engines } from "./EngineStatus";

const state = (aiStatus) => Object.fromEntries(engines(aiStatus).map((engine) => [engine.id, engine.state]));

describe("EngineStatus", () => {
  it("should show the experimental LLM scanner as off unless it was switched on", () => {
    expect(state({ configured: true, hasApiKeys: true, scannerSettings: {} })).toEqual({ ai: "on", logic: "on", auth: "on", llm: "off" });
    expect(state({ configured: true, hasApiKeys: true, scannerSettings: { enable_llm_security_scanner: true } }).llm).toBe("on");
    expect(state({ configured: true, hasApiKeys: false, scannerSettings: { enable_llm_security_scanner: true } })).toMatchObject({ ai: "key", llm: "key" });
  });

  it("should not describe a source-code check as testing a running application", () => {
    const html = renderToStaticMarkup(<EngineStatus aiStatus={{ configured: true, providers: ["Custom API"], hasApiKeys: true, scannerSettings: {} }} />);
    expect(html).toContain("Sends no requests");
    expect(html).not.toContain("security testing");
    expect(html).toContain("Custom API");
  });
});
