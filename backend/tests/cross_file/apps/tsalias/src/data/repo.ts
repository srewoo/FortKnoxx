import db from "./db";

export function byName(name: string) {
  return db.query("SELECT * FROM users WHERE name = '" + name + "'"); // VULN:CWE-89
}
