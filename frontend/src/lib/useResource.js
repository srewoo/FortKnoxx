import { useCallback, useEffect, useRef, useState } from "react";
import axios from "axios";
import { getErrorMessage } from "@/lib/errors";

/**
 * Loads one URL. On a failed reload the earlier data is kept and marked stale,
 * so a network blip never reads as an empty (clean) result.
 *
 * @param {string|null} url          null loads nothing.
 * @param {{ pollMs?: number, poll?: (data: unknown) => boolean }} [options]
 *        `poll` says whether to ask again after `pollMs`; polling stops on unmount.
 */
export default function useResource(url, { pollMs = 0, poll } = {}) {
  const [state, setState] = useState({ data: null, error: "", loading: Boolean(url), stale: false });
  const [tick, setTick] = useState(0);
  const pollRef = useRef(poll);
  pollRef.current = poll;

  useEffect(() => {
    if (!url) {
      setState({ data: null, error: "", loading: false, stale: false });
      return undefined;
    }
    const controller = new AbortController();
    let timer;
    const again = (data) => {
      if (pollMs > 0 && (pollRef.current ? pollRef.current(data) : true)) {
        timer = setTimeout(() => setTick((n) => n + 1), pollMs);
      }
    };
    (async () => {
      try {
        const { data } = await axios.get(url, { signal: controller.signal });
        if (controller.signal.aborted) return;
        setState({ data, error: "", loading: false, stale: false });
        again(data);
      } catch (error) {
        if (controller.signal.aborted) return;
        setState((old) => ({ data: old.data, error: getErrorMessage(error), loading: false, stale: old.data !== null }));
        again(null);
      }
    })();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [url, tick, pollMs]);

  const reload = useCallback(() => setTick((n) => n + 1), []);
  return { ...state, reload };
}
