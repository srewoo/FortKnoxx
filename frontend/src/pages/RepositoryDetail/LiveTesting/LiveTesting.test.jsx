import { renderToStaticMarkup } from "react-dom/server";
import AccessMatrix, { openedSince } from "./AccessMatrix";
import { EMPTY, toRequest } from "./recipe";
import TestUsers from "./TestUsers";

jest.mock("axios", () => ({ __esModule: true, default: {} }));
jest.mock("@/lib/auth", () => ({ Can: ({ children }) => children }));

const matrix = (roles) => ({ scan_id: "s", created_at: "2026-12-23", cells: [{ endpoint: "GET /orders/{id}", roles }] });

describe("toRequest", () => {
  it("should leave out what does not belong to the chosen login", () => {
    const form = { ...EMPTY, name: " alice ", login_url: "https://a.io/login", username: "a@a.io", password: " secret ", cookie: "x" };
    expect(toRequest(form)).toEqual({
      name: "alice", role: "user",
      recipe: { kind: "json_login", login_url: "https://a.io/login", username: "a@a.io", password: " secret ",
        username_field: "email", password_field: "password", token_path: "token" },
    });
    expect(toRequest({ ...form, kind: "cookie" }).recipe).toEqual({ kind: "cookie", cookie: "x" });
  });

  it("should send two-factor details only with a secret", () => {
    const form = { ...EMPTY, name: "a", totp_url: "https://a.io/2fa", totp_token_path: "data.tmp", totp_token_field: "tmp" };
    expect(toRequest(form).recipe).not.toHaveProperty("totp_url");
    expect(toRequest({ ...form, totp_secret: "ABCDEFGH" }).recipe).toMatchObject({ totp_secret: "ABCDEFGH", totp_field: "code", totp_token_field: "tmp" });
    expect(toRequest({ ...form, totp_secret: "ABCDEFGH", kind: "form_login" }).recipe).not.toHaveProperty("totp_token_field");
  });
});

describe("AccessMatrix", () => {
  it("should mark only access that opened since the approval", () => {
    const before = matrix({ anonymous: "denied", other_user: "allowed", admin: "denied" });
    const now = matrix({ anonymous: "allowed", other_user: "allowed", admin: "allowed" });
    expect([...openedSince(now, before)]).toEqual(["GET /orders/{id} anonymous"]);
    expect(openedSince(now, null).size).toBe(0);
    expect(renderToStaticMarkup(<AccessMatrix latest={now} baseline={before} />)).toContain("(new)");
  });

  it("should not call something refused that was not tested", () => {
    const latest = { ...matrix({ anonymous: "denied" }), cells: [...matrix({ anonymous: "denied" }).cells, { endpoint: "GET /b", roles: { other_user: "denied" } }] };
    expect(renderToStaticMarkup(<AccessMatrix latest={latest} baseline={null} />)).toContain("Not tested");
  });
});

it("should list test users without any secret", () => {
  const users = [{ id: "1", name: "alice", role: "user", recipe: { kind: "json_login", totp_secret: "****" } }];
  const html = renderToStaticMarkup(<TestUsers users={users} targetUrl="https://a.io" url="/x" />);
  expect(html).toContain("alice");
  expect(html).toContain("two-factor");
  expect(html).not.toContain("****");
});
