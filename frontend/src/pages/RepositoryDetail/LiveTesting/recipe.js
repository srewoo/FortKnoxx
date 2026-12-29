// How a test user signs in, and what the server needs to know for each way.
export const KINDS = [
  { id: "json_login", label: "JSON API (answers with a token)" },
  { id: "form_login", label: "Login form (sets a cookie)" },
  { id: "static_header", label: "Fixed header, such as an API key" },
  { id: "cookie", label: "Fixed cookie" },
  { id: "browser_login", label: "Browser (for logins that need JavaScript)" },
];

// What can be offered here: the browser is an experimental feature the server may have switched off.
export const kindsFor = (browser) => KINDS.filter((kind) => kind.id !== "browser_login" || browser?.login);

export const STEP_ACTIONS = [
  { id: "fill_username", label: "Type the user name" },
  { id: "fill_password", label: "Type the password" },
  { id: "fill_totp", label: "Type the two-factor code" },
  { id: "fill", label: "Type a fixed text" },
  { id: "click", label: "Click" },
  { id: "press_enter", label: "Press Enter" },
  { id: "wait_for", label: "Wait until it is shown" },
];
export const MAX_STEPS = 20;

export const EMPTY = {
  name: "", role: "user", user_id: "", kind: "json_login", login_url: "", username: "", password: "",
  username_field: "email", password_field: "password", token_path: "token", csrf_field: "",
  header_name: "Authorization", value: "", cookie: "",
  totp_secret: "", totp_field: "code", totp_url: "", totp_token_path: "", totp_token_field: "",
  check_url: "", identity_hosts: "", resource_hosts: "", steps: [],
};

const FIELDS = {
  json_login: ["login_url", "username", "password", "username_field", "password_field", "token_path"],
  form_login: ["login_url", "username", "password", "username_field", "password_field", "csrf_field"],
  static_header: ["header_name", "value"],
  cookie: ["cookie"],
  browser_login: ["login_url", "check_url", "username", "password"],
};
const TOTP = ["totp_secret", "totp_field", "totp_url"];

const filled = (form, names) => Object.fromEntries(names.map((n) => [n, form[n].trim()]).filter(([, v]) => v));

export const signsIn = (kind) => kind === "json_login" || kind === "form_login";

const hosts = (text) => text.toLowerCase().split(/[\s,]+/).filter(Boolean);

// A list that was left empty is left out, so the server's own default applies.
function browserLists(form) {
  const steps = form.steps.map(({ action, selector, value }) => ({
    action, ...(selector.trim() ? { selector: selector.trim() } : {}), ...(action === "fill" ? { value } : {}),
  }));
  const lists = { steps, identity_hosts: hosts(form.identity_hosts), resource_hosts: hosts(form.resource_hosts) };
  return Object.fromEntries(Object.entries(lists).filter(([, list]) => list.length > 0));
}

// The request body for a new test user. Empty optional fields are left out.
export function toRequest(form) {
  const names = [...FIELDS[form.kind]];
  if (signsIn(form.kind) && form.totp_secret.trim()) {
    names.push(...TOTP, ...(form.kind === "json_login" ? ["totp_token_path", "totp_token_field"] : []));
  }
  const recipe = { kind: form.kind, ...filled(form, names) };
  if (form.kind === "browser_login") {
    if (form.totp_secret.trim()) recipe.totp_secret = form.totp_secret.trim();
    Object.assign(recipe, browserLists(form));
  }
  if (names.includes("password")) recipe.password = form.password; // spaces can be part of a password
  return { name: form.name.trim(), role: form.role, ...filled(form, ["user_id"]), recipe };
}
