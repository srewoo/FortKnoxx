// The path from a new repository to a first proven finding, worked out from what the server already returns.

export const ENDED = ["completed", "partial", "failed", "cancelled", "timed_out"];
const HAS_RESULT = ["completed", "partial"];
const isLive = (scan) => scan.scan_type === "dast";

/**
 * @param {{ scans: object[], live: { target?: object, users?: object[] } | null, canManage: boolean, scanning: boolean }} state
 * @returns {{ id: string, title: string, detail: string, done: boolean, busy?: boolean, action?: string, to?: string }[]}
 */
export function firstRunSteps({ scans, live, canManage, scanning }) {
  const codeScans = scans.filter((scan) => !scan.scan_type);
  const liveScans = scans.filter(isLive);
  const finishedLive = liveScans.find((scan) => HAS_RESULT.includes(scan.status));
  const runningLive = liveScans.some((scan) => !ENDED.includes(scan.status));
  const users = (live?.users ?? []).filter((user) => user.role !== "admin").length;
  const hasTarget = Boolean(live?.target?.target_url);

  return [
    {
      id: "code",
      title: "Scan the code",
      detail: "Finds flaws in the source and lists the routes the application has. The live test needs that list.",
      done: codeScans.some((scan) => HAS_RESULT.includes(scan.status)),
      busy: scanning || codeScans.some((scan) => !ENDED.includes(scan.status)),
      action: "Start the scan",
    },
    {
      id: "target",
      title: "Say where the application runs",
      detail: "The address of a test or staging copy. Live tests only ever go to this address.",
      done: hasTarget,
      action: "Set the address",
    },
    {
      id: "users",
      title: "Add two test users",
      detail: canManage
        ? "Two normal accounts in that application. The test checks whether one can reach what belongs to the other."
        : "Two normal accounts in that application. Only an admin or a security lead can add them: ask one of them.",
      // Someone who cannot manage test users cannot see them either, so this step never blocks the next one for them.
      done: canManage ? users >= 2 : hasTarget,
      action: canManage ? "Add test users" : undefined,
    },
    {
      id: "live",
      title: "Test the running application",
      detail: "Sends real requests as the two test users. It creates its own data and deletes it again.",
      done: Boolean(finishedLive),
      busy: runningLive,
      action: "Open live testing",
    },
    {
      id: "results",
      title: "Read what was proven",
      detail: "Proven findings come with the requests that show them. Anything not proven is listed separately for review.",
      done: false,
      action: "Open the results",
      to: finishedLive ? `/scan/${finishedLive.id}` : undefined,
    },
  ];
}

/** The step to do next: the first one that is not done. */
export const currentStep = (steps) => steps.find((step) => !step.done) ?? steps[steps.length - 1];
