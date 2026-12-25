import { useEffect, useState } from "react";
import axios from "axios";
import { API } from "@/lib/api";

const LABELS = { failed: "Failed", unavailable: "Not installed", skipped: "Skipped", timeout: "Timed out", timed_out: "Timed out" };

/** `{ scanner: { label, reason } }` for scanners that did not run to the end, from the scan's coverage ledger. */
export function notRunFrom(ledger) {
  const out = {};
  for (const run of ledger?.scanners_failed_or_skipped ?? []) {
    if (run?.name) out[String(run.name).toLowerCase()] = { label: LABELS[run.status] ?? "Did not run", reason: run.error ?? "" };
  }
  return out;
}

export default function useNotRun(scanId) {
  const [notRun, setNotRun] = useState({});
  useEffect(() => {
    if (!scanId) return undefined;
    let live = true;
    axios
      .get(`${API}/scans/detail/${scanId}/coverage`)
      .then(({ data }) => live && setNotRun(notRunFrom(data)))
      .catch(() => live && setNotRun({})); // Without the ledger the counts are shown as they are.
    return () => {
      live = false;
    };
  }, [scanId]);
  return notRun;
}
