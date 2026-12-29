import { byName } from "./repo";

export function handler(req, res) {
  res.send(byName(req.query.name));
}
