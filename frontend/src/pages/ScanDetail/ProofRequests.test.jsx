import { renderToStaticMarkup } from "react-dom/server";
import { EVIDENCE } from "./evidence";
import ProofRequests from "./ProofRequests";

it("should show who sent which request and what came back", () => {
  const chain = [{ label: "attack", identity: "secondary", method: "GET", url: "https://a.io/orders/1", status: 200 }];
  const html = renderToStaticMarkup(<ProofRequests bundle={{ chain, reproduce: "curl $TOKEN_SECONDARY" }} />);
  expect(html).toContain("Attack as secondary");
  expect(html).toContain("curl $TOKEN_SECONDARY");
  expect(renderToStaticMarkup(<ProofRequests bundle={null} />)).toBe("");
});

it("should describe every level the server uses", () => {
  expect(Object.keys(EVIDENCE)).toEqual(["proven", "tested", "traced", "matched"]);
});
