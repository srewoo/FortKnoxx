import { byName } from "@data/repo";

export function handler(req: any, res: any) {
  res.send(byName(req.query.name));
}
