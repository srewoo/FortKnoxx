/**
 * How a 0-100 score is coloured, everywhere. The colour only places the number
 * on its scale: whether a scan passes is the release gate's answer, never this.
 */
const BANDS = [
  { from: 90, text: "text-green-600 dark:text-green-400", dot: "bg-green-500", wash: "bg-green-500/10" },
  { from: 70, text: "text-amber-600 dark:text-amber-400", dot: "bg-amber-500", wash: "bg-amber-500/10" },
  { from: 0, text: "text-red-600 dark:text-red-400", dot: "bg-red-500", wash: "bg-red-500/10" },
];
const UNKNOWN = { text: "text-muted-foreground", dot: "bg-muted-foreground", wash: "bg-muted/50" };

export const SCORE_LABEL = "out of 100";

export const hasScore = (score) => typeof score === "number" && Number.isFinite(score);

/** Classes for one score; a missing score gets the neutral set. */
export function scoreTone(score) {
  if (!hasScore(score)) return UNKNOWN;
  return BANDS.find((band) => score >= band.from) ?? BANDS[BANDS.length - 1];
}
