import { describeStatus } from "@/lib/status";

/**
 * Which scan a repository's gate line shows. A scan that is still running has
 * no verdict yet, so the line shows the newest one that ended and says that a
 * newer one is under way. `scans` is newest first.
 */
export function gateScan(scans) {
  const list = Array.isArray(scans) ? scans : [];
  const ended = list.find((scan) => !describeStatus(scan?.status).running) ?? null;
  const newerRunning = list.length > 0 && list[0] !== ended;
  return { scan: ended, newerRunning };
}
