import { useEffect, useState } from "react";
import axios from "axios";
import { API } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";
import { describeStage } from "./stages";

const PAGE = 100;
const START = { rows: [], counts: null, fetched: 0, serverTotal: 0, loading: true, error: "" };

const merge = (old, data, offset) => {
  const all = data?.data ?? [];
  // The record also lists held findings; those are shown, and decided, under "Held for review".
  const page = all.filter((row) => !describeStage(row.stage).held);
  return {
    rows: offset === 0 ? page : [...old.rows, ...page],
    counts: data?.meta?.counts_by_stage ?? {},
    fetched: offset + (data?.meta?.returned ?? all.length),
    serverTotal: data?.meta?.total ?? 0,
    loading: false,
    error: "",
  };
};

/** Pages through the removed findings of one scan, optionally one stage at a time. */
export default function useRemoved(scanId, stage) {
  const [state, setState] = useState(START);
  const [more, setMore] = useState(0);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    setState(START);
    setMore(0);
  }, [scanId, stage]);

  useEffect(() => {
    const controller = new AbortController();
    const offset = more * PAGE;
    const query = `limit=${PAGE}&offset=${offset}${stage ? `&stage=${encodeURIComponent(stage)}` : ""}`;
    (async () => {
      try {
        const { data } = await axios.get(`${API}/vulnerabilities/${scanId}/hidden?${query}`, { signal: controller.signal });
        if (!controller.signal.aborted) setState((old) => merge(old, data, offset));
      } catch (err) {
        if (!controller.signal.aborted) setState((old) => ({ ...old, loading: false, error: getErrorMessage(err) }));
      }
    })();
    return () => controller.abort();
  }, [scanId, stage, more, attempt]);

  return { state, loadMore: () => setMore((n) => n + 1), retry: () => setAttempt((n) => n + 1) };
}
