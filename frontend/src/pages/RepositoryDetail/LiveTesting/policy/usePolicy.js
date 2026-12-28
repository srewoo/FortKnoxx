import { useCallback, useEffect, useState } from "react";
import axios from "axios";
import { API } from "@/lib/api";
import { getErrorMessage } from "@/lib/errors";

/**
 * The repository's declaration. `off` is true when the server has the feature switched off
 * (it answers 404 for the whole route), which is not the same as "nothing declared".
 */
export default function usePolicy(repoId) {
  const url = `${API}/repositories/${repoId}/access-policy`;
  const [state, setState] = useState({ view: null, error: "", loading: true, off: false });

  const load = useCallback(async () => {
    try {
      const { data } = await axios.get(url);
      setState({ view: data, error: "", loading: false, off: false });
    } catch (error) {
      const off = error?.response?.status === 404 && /not enabled/i.test(String(error.response.data?.detail ?? ""));
      setState((old) => ({ view: old.view, error: off ? "" : getErrorMessage(error), loading: false, off }));
    }
  }, [url]);

  useEffect(() => {
    load();
  }, [load]);

  return { ...state, reload: load, url };
}
