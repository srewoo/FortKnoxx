import { renderToStaticMarkup } from "react-dom/server";
import AiScannersCard from "./AiScannersCard";

const render = (apiKeyStatus) =>
  renderToStaticMarkup(
    <AiScannersCard aiScannerSettings={{ enable_llm_security_scanner: true }} apiKeyStatus={apiKeyStatus} />
  );

describe("AiScannersCard", () => {
  it.each(["openai_api_key", "custom_llm_endpoint"])("should not ask for a key when %s is saved", (name) => {
    expect(render({ [name]: true })).not.toContain("Needs API Key");
  });

  it("should ask for a key when no LLM is saved", () => {
    expect(render({ snyk_token: true, github_token: true })).toContain("Needs API Key");
  });
});
