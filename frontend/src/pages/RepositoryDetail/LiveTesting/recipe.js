// How a test user signs in, and what the server needs to know for each way.
export const KINDS = [
  { id: "json_login", label: "JSON API (answers with a token)" },
  { id: "form_login", label: "Login form (sets a cookie)" },
  { id: "static_header", label: "Fixed header, such as an API key" },
  { id: "cookie", label: "Fixed cookie" },
];

export const EMPTY = {
  name: "", role: "user", user_id: "", kind: "json_login", login_url: "", username: "", password: "",
  username_field: "email", password_field: "password", token_path: "token", csrf_field: "",
  header_name: "Authorization", value: "", cookie: "",
  totp_secret: "", totp_field: "code", totp_url: "", totp_token_path: "", totp_token_field: "",
};

const FIELDS = {
  json_login: ["login_url", "username", "password", "username_field", "password_field", "token_path"],
  form_login: ["login_url", "username", "password", "username_field", "password_field", "csrf_field"],
  static_header: ["header_name", "value"],
  cookie: ["cookie"],
};
const TOTP = ["totp_secret", "totp_field", "totp_url"];

const filled = (form, names) => Object.fromEntries(names.map((n) => [n, form[n].trim()]).filter(([, v]) => v));

export const signsIn = (kind) => kind === "json_login" || kind === "form_login";

// The request body for a new test user. Empty optional fields are left out.
export function toRequest(form) {
  const names = [...FIELDS[form.kind]];
  if (signsIn(form.kind) && form.totp_secret.trim()) {
    names.push(...TOTP, ...(form.kind === "json_login" ? ["totp_token_path", "totp_token_field"] : []));
  }
  const recipe = { kind: form.kind, ...filled(form, names) };
  if (names.includes("password")) recipe.password = form.password; // spaces can be part of a password
  return { name: form.name.trim(), role: form.role, ...filled(form, ["user_id"]), recipe };
}
