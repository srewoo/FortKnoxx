import db from "./db";

export function byName(name: string) {
  // A real flaw the engine does not see: it builds one graph per language.
  return db.query("SELECT * FROM users WHERE name = '" + name + "'");
}
