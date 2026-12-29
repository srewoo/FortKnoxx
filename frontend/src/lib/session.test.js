import { retryAfterCsrf, rememberCsrf } from "./session";

// Plain functions (not jest.fn): CRA sets resetMocks, which would wipe jest.fn
// implementations before each test.
jest.mock("axios", () => {
  const axios = (config) => {
    axios.sent.push(config);
    return Promise.resolve({ retried: config });
  };
  axios.sent = [];
  axios.defaults = { headers: { common: {} } };
  axios.get = () => Promise.resolve({ data: { csrf_token: "fresh" } });
  return { __esModule: true, default: axios };
});

const axios = require("axios").default;
const refusal = (code, config = { headers: {} }) => ({ response: { status: 403, data: { detail: { code } } }, config });

describe("session", () => {
  it("should send the session's CSRF token with every request, and stop when there is none", () => {
    rememberCsrf("abc");
    expect(axios.defaults.headers.common["X-CSRF-Token"]).toBe("abc");
    rememberCsrf(null);
    expect(axios.defaults.headers.common).not.toHaveProperty("X-CSRF-Token");
  });

  it("should fetch a fresh token and retry once when a change is refused for CSRF", async () => {
    const result = await retryAfterCsrf(refusal("csrf"));
    expect(result.retried.headers["X-CSRF-Token"]).toBe("fresh");
    await expect(retryAfterCsrf(refusal("csrf", result.retried))).rejects.toBeDefined();
  });

  it("should leave every other refusal alone", async () => {
    axios.sent.length = 0;
    await expect(retryAfterCsrf(refusal("other"))).rejects.toBeDefined();
    expect(axios.sent).toHaveLength(0);
  });
});
